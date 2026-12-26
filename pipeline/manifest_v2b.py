import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed

from tqdm import tqdm

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config_v2 import ANDROID_NS, APK_DIR, RAW_DIR, RESULTS_V2, SAMPLE_CSV

RAW_MANIFEST_DIR = os.path.join(RESULTS_V2, "raw_manifest")
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
NSC_TAGS = ("base-config", "domain-config")


def write_json_atomic(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def record_error(errors, section, exc):
    errors.append({
        "section": section,
        "exception_class": type(exc).__name__,
        "message": str(exc),
    })


def resolve_component_name(raw, application_id):
    if raw is None:
        return None
    name = str(raw)
    if name.startswith("."):
        return (application_id or "") + name
    return name


def android_attr(elem, name, stats):
    value = elem.get("{%s}%s" % (ANDROID_NS, name))
    if value is None:
        value = elem.get(name)
        if value is not None:
            stats["count"] += 1
            stats["attrs"].add(name)
    return value


def nsc_attr(elem, name):
    value = elem.get(name)
    if value is None:
        value = elem.get("{%s}%s" % (ANDROID_NS, name))
    return value


def parse_nsc_cleartext(root):
    found_true = False
    for tag in NSC_TAGS:
        nodes = list(root.findall(".//" + tag)) + list(root.findall(".//{*}" + tag))
        for el in nodes:
            val = nsc_attr(el, "cleartextTrafficPermitted")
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


def parse_one(sha256):
    from androguard.core.bytecodes.apk import APK
    from androguard.core.bytecodes.axml import AXMLPrinter

    t0 = time.time()
    errors = []
    sha256 = sha256.upper()
    stats = {"count": 0, "attrs": set()}
    out = {
        "sha256": sha256,
        "package": None,
        "debuggable_explicit": None,
        "allowBackup_explicit": None,
        "usesCleartextTraffic_explicit": None,
        "networkSecurityConfig": None,
        "nsc_parsed": None,
        "nsc_error": None,
        "nsc_cleartextTrafficPermitted_true": None,
        "nsc_resolve_call": None,
        "components": None,
        "ns_fallback_manifest_count": 0,
        "ns_fallback_manifest_attrs": [],
        "errors": errors,
        "elapsed_seconds": None,
    }
    apk_path = os.path.join(APK_DIR, sha256 + ".apk")
    try:
        a = APK(apk_path)
    except Exception as e:
        record_error(errors, "APK", e)
        out["elapsed_seconds"] = time.time() - t0
        write_json_atomic(os.path.join(RAW_MANIFEST_DIR, sha256 + ".json"), out)
        return 2

    try:
        out["package"] = a.get_package()
    except Exception as e:
        record_error(errors, "apk_meta", e)
    application_id = out["package"] or ""

    try:
        manifest = a.get_android_manifest_xml()
        app = manifest.find("application")
        if app is None:
            out["debuggable_explicit"] = None
            out["allowBackup_explicit"] = None
            out["usesCleartextTraffic_explicit"] = None
            out["networkSecurityConfig"] = None
        else:
            out["debuggable_explicit"] = android_attr(app, "debuggable", stats)
            out["allowBackup_explicit"] = android_attr(app, "allowBackup", stats)
            out["usesCleartextTraffic_explicit"] = android_attr(app, "usesCleartextTraffic", stats)
            out["networkSecurityConfig"] = android_attr(app, "networkSecurityConfig", stats)
        components = []
        for tag in COMPONENT_TAGS:
            for el in manifest.findall(".//" + tag):
                raw_name = android_attr(el, "name", stats)
                resolved = resolve_component_name(raw_name, application_id)
                filters = list(el.findall("intent-filter"))
                is_launcher = False
                for inf in filters:
                    actions = {android_attr(x, "name", stats) for x in inf.findall("action")}
                    cats = {android_attr(x, "name", stats) for x in inf.findall("category")}
                    if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                        is_launcher = True
                components.append({
                    "type": tag,
                    "name": resolved,
                    "exported_explicit": android_attr(el, "exported", stats),
                    "has_intent_filter": len(filters) > 0,
                    "permission": android_attr(el, "permission", stats),
                    "readPermission": android_attr(el, "readPermission", stats),
                    "writePermission": android_attr(el, "writePermission", stats),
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

    out["ns_fallback_manifest_count"] = stats["count"]
    out["ns_fallback_manifest_attrs"] = sorted(stats["attrs"])
    out["elapsed_seconds"] = time.time() - t0
    write_json_atomic(os.path.join(RAW_MANIFEST_DIR, sha256 + ".json"), out)
    return 0 if not errors else 1


def process_one(sha, timeout, python_exe, script, overwrite):
    sha = str(sha).upper()
    done = os.path.join(RAW_MANIFEST_DIR, sha + ".json")
    meta = {"sha256": sha, "status": "", "elapsed_s": ""}
    if os.path.exists(done) and not overwrite:
        meta["status"] = "skipped_done"
        return meta
    t0 = time.time()
    try:
        proc = subprocess.run(
            [python_exe, script, "--sha", sha],
            timeout=timeout,
        )
        meta["elapsed_s"] = time.time() - t0
        if proc.returncode == 0 and os.path.exists(done):
            meta["status"] = "ok"
        else:
            meta["status"] = "error"
    except subprocess.TimeoutExpired:
        meta["elapsed_s"] = time.time() - t0
        meta["status"] = "timeout"
    return meta


def shas_with_raw(role):
    import pandas as pd
    sample = pd.read_csv(SAMPLE_CSV)
    sample["sha256"] = sample["sha256"].astype(str).str.upper()
    sample["role"] = sample["role"].astype(str)
    if role != "all":
        sample = sample[sample["role"] == role]
    shas = []
    for sha in sample["sha256"].tolist():
        if os.path.exists(os.path.join(RAW_DIR, sha + ".json")):
            shas.append(sha)
    return shas


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sha", default=None)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument(
        "--role",
        choices=["primary", "reserve", "all"],
        default="primary",
    )
    args = parser.parse_args()
    os.makedirs(RAW_MANIFEST_DIR, exist_ok=True)
    if args.sha:
        sys.exit(parse_one(args.sha))

    shas = shas_with_raw(args.role)
    print("n_selected =", len(shas), flush=True)
    script = os.path.abspath(__file__)
    python_exe = sys.executable
    results = []
    with ProcessPoolExecutor(max_workers=args.workers) as ex:
        futs = [
            ex.submit(process_one, sha, args.timeout, python_exe, script, args.overwrite)
            for sha in shas
        ]
        pbar = tqdm(total=len(futs), desc="manifest_v2b", unit="apk")
        for fut in as_completed(futs):
            results.append(fut.result())
            pbar.update(1)
        pbar.close()
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("counts_by_status =", counts)
    print("n_processed =", len(results))


if __name__ == "__main__":
    main()
