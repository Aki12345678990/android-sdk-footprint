import argparse
import csv
import gzip
import ipaddress
import json
import os
import re
import sys
import time
from collections import defaultdict
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config_v2 import ANDROID_NS, APK_DIR, RAW_CALLS_DIR, RAW_DIR

URL_RE = re.compile(r"""(?i)\b(?:https?|wss?)://[^\s"'<>\\]+""")
HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
NSC_TAGS = ("base-config", "domain-config")


def ensure_dirs():
    os.makedirs(RAW_DIR, exist_ok=True)
    os.makedirs(RAW_CALLS_DIR, exist_ok=True)


def write_json_atomic(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def write_calls_atomic(path, rows):
    tmp = path + ".tmp"
    with gzip.open(tmp, "wt", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["caller_package", "target_class", "target_method", "n_callsites"],
        )
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    os.replace(tmp, path)


def record_error(errors, section, exc):
    errors.append({
        "section": section,
        "exception_class": type(exc).__name__,
        "message": str(exc),
    })


def to_int_or_none(val):
    if val is None:
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def dotted_class(raw):
    if raw is None:
        return ""
    name = str(raw)
    if name.startswith("L") and name.endswith(";"):
        name = name[1:-1]
    return name.replace("/", ".")


def package_of_class(dotted):
    if not dotted:
        return ""
    parts = dotted.split(".")
    final = parts[-1]
    if "$" in final:
        parts[-1] = final.split("$", 1)[0]
    if len(parts) <= 1:
        return ""
    return ".".join(parts[:-1])


def is_ip_literal(host):
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def host_keep(host):
    if not host:
        return False, False
    host = host.lower().rstrip(".")
    if is_ip_literal(host):
        return True, True
    if HOST_RE.match(host) is None:
        return False, False
    return True, False


def android_attr(elem, name):
    return elem.get("{%s}%s" % (ANDROID_NS, name))


def resolve_component_name(raw, application_id):
    if raw is None:
        return None
    name = str(raw)
    if name.startswith("."):
        return (application_id or "") + name
    return name


def parse_nsc_cleartext(root):
    found_true = False
    for tag in NSC_TAGS:
        nodes = list(root.findall(".//" + tag)) + list(root.findall(".//{*}" + tag))
        for el in nodes:
            val = android_attr(el, "cleartextTrafficPermitted")
            if val is None:
                val = el.get("cleartextTrafficPermitted")
            if val == "true":
                found_true = True
    return found_true


def resolve_nsc_path(a, ref):
    if not ref:
        return None, None
    if ref.startswith("@xml/"):
        base = ref[len("@xml/"):]
        names = list(a.zip.namelist())
        stems = [base + ".xml", base]
        for stem in stems:
            if stem in names:
                return stem, "zip_name_@xml"
            suffix = "/" + os.path.basename(stem if stem.endswith(".xml") else stem + ".xml")
            matches = [n for n in names if n.endswith(suffix) and n.startswith("res/")]
            if matches:
                xmlish = [n for n in matches if "/xml" in n]
                return (xmlish[0] if xmlish else matches[0]), "zip_name_@xml"
        raise RuntimeError("could not resolve @xml/ name %r" % (ref,))
    if ref.startswith("@"):
        hexpart = ref[1:]
        if hexpart.lower().startswith("0x"):
            hexpart = hexpart[2:]
        rid = int(hexpart, 16)
        arsc = a.get_android_resources()
        if arsc is None:
            raise RuntimeError("get_android_resources() returned None")
        cfgs = arsc.get_resolved_res_configs(rid)
        if not cfgs:
            raise RuntimeError("get_resolved_res_configs empty for %s" % ref)
        path = cfgs[0][1]
        if not path:
            raise RuntimeError("get_resolved_res_configs returned empty path for %s" % ref)
        return path, "ARSCParser.get_resolved_res_configs"
    raise RuntimeError("unrecognized networkSecurityConfig ref %r" % (ref,))


def extract_one(sha256):
    from androguard.misc import AnalyzeAPK
    from androguard.core.bytecodes.axml import AXMLPrinter
    import androguard

    t0 = time.time()
    errors = []
    sha256 = sha256.upper()
    apk_path = os.path.join(APK_DIR, sha256 + ".apk")
    out = {
        "sha256": sha256,
        "package": None,
        "min_sdk": None,
        "target_sdk": None,
        "dex_files": None,
        "total_dex_bytes": None,
        "classes_dex_bytes": None,
        "n_classes": None,
        "n_methods_defined": None,
        "packages": None,
        "native_libs": None,
        "permissions_requested": None,
        "hosts": None,
        "n_urls_unparseable": 0,
        "debuggable_explicit": None,
        "allowBackup_explicit": None,
        "usesCleartextTraffic_explicit": None,
        "networkSecurityConfig": None,
        "nsc_parsed": None,
        "nsc_error": None,
        "nsc_cleartextTrafficPermitted_true": None,
        "nsc_resolve_call": None,
        "components": None,
        "n_call_rows": None,
        "errors": errors,
        "elapsed_seconds": None,
        "python_version": sys.version,
        "androguard_version": getattr(androguard, "__version__", None),
    }

    try:
        a, d, dx = AnalyzeAPK(apk_path)
    except Exception as e:
        record_error(errors, "AnalyzeAPK", e)
        out["elapsed_seconds"] = time.time() - t0
        write_json_atomic(os.path.join(RAW_DIR, sha256 + ".error.json"), {
            "sha256": sha256,
            "exception_class": type(e).__name__,
            "message": str(e),
            "elapsed_seconds": out["elapsed_seconds"],
        })
        return 2

    try:
        out["package"] = a.get_package()
        out["min_sdk"] = to_int_or_none(a.get_min_sdk_version())
        out["target_sdk"] = to_int_or_none(a.get_target_sdk_version())
        out["permissions_requested"] = list(a.get_permissions())
    except Exception as e:
        record_error(errors, "apk_meta", e)

    application_id = out["package"] or ""

    try:
        dex_files = []
        for name in list(a.get_dex_names()):
            data = a.get_file(name)
            dex_files.append({"name": name, "bytes": len(data)})
        out["dex_files"] = dex_files
        out["total_dex_bytes"] = sum(x["bytes"] for x in dex_files)
        classes = [x for x in dex_files if x["name"] == "classes.dex"]
        out["classes_dex_bytes"] = classes[0]["bytes"] if classes else None
    except Exception as e:
        record_error(errors, "dex_files", e)

    try:
        so_bases = set()
        for n in a.zip.namelist():
            parts = n.replace("\\", "/").split("/")
            if len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so"):
                so_bases.add(parts[2])
        out["native_libs"] = sorted(so_bases)
    except Exception as e:
        record_error(errors, "native_libs", e)

    pkg_class_counts = defaultdict(int)
    try:
        n_classes = 0
        n_methods = 0
        for dex in d:
            for cls in dex.get_classes():
                n_classes += 1
                dotted = dotted_class(cls.get_name())
                pkg = package_of_class(dotted)
                pkg_class_counts[pkg] += 1
                for meth in cls.get_methods():
                    if meth.get_code() is not None:
                        n_methods += 1
        out["n_classes"] = n_classes
        out["n_methods_defined"] = n_methods
        out["packages"] = dict(pkg_class_counts)
    except Exception as e:
        record_error(errors, "class_scan", e)

    try:
        n_unparseable = 0
        host_recs = set()
        for dex in d:
            for cls in dex.get_classes():
                caller_pkg = package_of_class(dotted_class(cls.get_name()))
                for meth in cls.get_methods():
                    code = meth.get_code()
                    if code is None:
                        continue
                    for instr in code.get_bc().get_instructions():
                        if instr.get_name() not in ("const-string", "const-string/jumbo"):
                            continue
                        raw = instr.get_raw_string()
                        if not raw:
                            continue
                        for m in URL_RE.finditer(raw):
                            try:
                                parsed = urlsplit(m.group(0))
                                host = (parsed.hostname or "").lower()
                            except ValueError:
                                n_unparseable += 1
                                continue
                            keep, ip_lit = host_keep(host)
                            if not keep:
                                continue
                            host = host.lower().rstrip(".")
                            host_recs.add((host, caller_pkg, ip_lit))
        out["n_urls_unparseable"] = n_unparseable
        out["hosts"] = [
            {"host": h, "caller_package": pkg, "ip_literal": ip_lit}
            for (h, pkg, ip_lit) in sorted(host_recs, key=lambda x: (x[0], x[1] or "", x[2]))
        ]
    except Exception as e:
        record_error(errors, "network", e)

    try:
        manifest = a.get_android_manifest_xml()
        app = manifest.find("application")
        if app is None:
            out["debuggable_explicit"] = None
            out["allowBackup_explicit"] = None
            out["usesCleartextTraffic_explicit"] = None
            out["networkSecurityConfig"] = None
        else:
            out["debuggable_explicit"] = android_attr(app, "debuggable")
            out["allowBackup_explicit"] = android_attr(app, "allowBackup")
            out["usesCleartextTraffic_explicit"] = android_attr(app, "usesCleartextTraffic")
            out["networkSecurityConfig"] = android_attr(app, "networkSecurityConfig")
        components = []
        for tag in COMPONENT_TAGS:
            for el in manifest.findall(".//" + tag):
                raw_name = android_attr(el, "name")
                resolved = resolve_component_name(raw_name, application_id)
                filters = list(el.findall("intent-filter"))
                is_launcher = False
                for inf in filters:
                    actions = {android_attr(x, "name") for x in inf.findall("action")}
                    cats = {android_attr(x, "name") for x in inf.findall("category")}
                    if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                        is_launcher = True
                components.append({
                    "type": tag,
                    "name": resolved,
                    "exported_explicit": android_attr(el, "exported"),
                    "has_intent_filter": len(filters) > 0,
                    "permission": android_attr(el, "permission"),
                    "readPermission": android_attr(el, "readPermission"),
                    "writePermission": android_attr(el, "writePermission"),
                    "is_launcher": is_launcher,
                })
        out["components"] = components
    except Exception as e:
        record_error(errors, "manifest", e)

    try:
        ref = out.get("networkSecurityConfig")
        if ref:
            path, call = resolve_nsc_path(a, ref)
            out["nsc_resolve_call"] = call
            data = a.get_file(path)
            root = AXMLPrinter(data).get_xml_obj()
            out["nsc_parsed"] = True
            out["nsc_error"] = None
            out["nsc_cleartextTrafficPermitted_true"] = parse_nsc_cleartext(root)
    except Exception as e:
        if out.get("networkSecurityConfig"):
            out["nsc_parsed"] = False
            out["nsc_error"] = "%s: %s" % (type(e).__name__, e)
            record_error(errors, "networkSecurityConfig", e)

    try:
        call_counts = defaultdict(int)
        for ma in dx.get_methods():
            if ma.is_external():
                continue
            caller_pkg = package_of_class(dotted_class(ma.get_method().get_class_name()))
            for _ca, target, _off in ma.get_xref_to():
                tclass = dotted_class(target.get_class_name())
                if not tclass.startswith("android."):
                    continue
                call_counts[(caller_pkg, tclass, target.get_name())] += 1
        call_rows = [
            {
                "caller_package": k[0],
                "target_class": k[1],
                "target_method": k[2],
                "n_callsites": n,
            }
            for k, n in sorted(call_counts.items())
        ]
        out["n_call_rows"] = len(call_rows)
        write_calls_atomic(os.path.join(RAW_CALLS_DIR, sha256 + ".csv.gz"), call_rows)
    except Exception as e:
        record_error(errors, "raw_calls", e)

    out["elapsed_seconds"] = time.time() - t0
    write_json_atomic(os.path.join(RAW_DIR, sha256 + ".json"), out)
    if out["n_call_rows"] is None:
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sha", required=True)
    args = parser.parse_args()
    ensure_dirs()
    sys.exit(extract_one(args.sha))


if __name__ == "__main__":
    main()
