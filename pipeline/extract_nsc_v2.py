import argparse
import csv
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config_v2 import ANDROID_NS, APK_DIR, RESULTS_V2

JAVA_EXE = r"C:\Program Files\Android\Android Studio\jbr\bin\java.exe"
APKTOOL_DIR = r"E:\AndroZoo\tools\apktool"
APKTOOL_JAR_NAME = "apktool_2.12.1.jar"
APKTOOL_JAR = os.path.join(APKTOOL_DIR, APKTOOL_JAR_NAME)
APKTOOL_URL = "https://github.com/iBotPeaches/Apktool/releases/download/v2.12.1/apktool_2.12.1.jar"

ANALYTIC_SAMPLE = os.path.join(RESULTS_V2, "analytic_sample.csv")
APK_LEVEL = os.path.join(RESULTS_V2, "apk_level.csv")
ERRORS_LONG = os.path.join(RESULTS_V2, "errors_long.csv")
COMPONENTS_LONG = os.path.join(RESULTS_V2, "components_long.csv")
RAW_FREEZE = os.path.join(RESULTS_V2, "raw_freeze.json")
SUPP_DIR = os.path.join(RESULTS_V2, "supp")
SUPP_FREEZE = os.path.join(SUPP_DIR, "supp_freeze.json")
APP_ATTRS = os.path.join(SUPP_DIR, "application_attrs.csv")
PERM_LONG = os.path.join(SUPP_DIR, "permissions_full_long.csv")

SUPP2 = os.path.join(RESULTS_V2, "supp2")
APKTOOL_TMP = os.path.join(SUPP2, "apktool_tmp")
NSC_XML_DIR = os.path.join(SUPP2, "nsc_xml")
NSC_RECOVERY_LOG = os.path.join(SUPP2, "nsc_recovery_log.csv")
NSC_EXPORT_LOG = os.path.join(SUPP2, "nsc_export_log.csv")
NSC_FACTS = os.path.join(SUPP2, "nsc_facts.csv")
FREEZE_JSON = os.path.join(SUPP2, "supp2_freeze.json")
EXTRACT_NSC_PY = os.path.abspath(__file__)

INCLUDED_VALUES = ("True", "true", "1")
PARSED_TRUE = ("True", "true", "1")
NSC_FACT_FIELDS = [
    "sha256",
    "source",
    "base_config_present",
    "base_config_cleartext",
    "n_domain_config",
    "n_domain_config_cleartext_true",
    "n_domain_config_cleartext_false",
    "n_domain_config_cleartext_absent",
    "parse_error",
]


def local_name(tag):
    if tag is None:
        return ""
    s = tag if isinstance(tag, str) else str(tag)
    if "}" in s:
        return s.rsplit("}", 1)[1]
    if s.startswith("android:"):
        return s[len("android:"):]
    return s


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def csv_data_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)
        return sum(1 for _ in reader)


def write_csv(path, fieldnames, rows):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            out = {}
            for k in fieldnames:
                v = row.get(k, "")
                if v is None:
                    v = ""
                elif isinstance(v, bool):
                    v = "True" if v else "False"
                else:
                    v = str(v)
                out[k] = v
            writer.writerow(out)
    os.replace(tmp, path)


def load_included_shas():
    shas = []
    with open(ANALYTIC_SAMPLE, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if str(row["included"]) in INCLUDED_VALUES:
                shas.append(str(row["sha256"]).upper())
    return shas


def load_apk_level():
    rows = {}
    with open(APK_LEVEL, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            rows[str(row["sha256"]).upper()] = row
    return rows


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


def nsc_failed_included(included_set):
    rows = []
    seen = set()
    with open(ERRORS_LONG, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sha = str(row["sha256"]).upper()
            if sha in included_set and str(row.get("section", "")) == "networkSecurityConfig":
                if sha in seen:
                    continue
                seen.add(sha)
                rows.append(sha)
    return rows


def ensure_apktool():
    os.makedirs(APKTOOL_DIR, exist_ok=True)
    downloaded = False
    if not os.path.isfile(APKTOOL_JAR):
        subprocess.run(
            ["curl.exe", "-L", "--fail", "--retry", "3", "-o", APKTOOL_JAR, APKTOOL_URL],
            check=True,
        )
        downloaded = True
    proc = subprocess.run(
        [JAVA_EXE, "-jar", APKTOOL_JAR, "--version"],
        capture_output=True,
        text=True,
    )
    version = (proc.stdout or proc.stderr or "").strip()
    if proc.returncode != 0:
        raise RuntimeError("apktool --version failed rc=%s %s" % (proc.returncode, version))
    return {
        "downloaded_this_run": downloaded,
        "version_string": version,
        "jar_file_name": APKTOOL_JAR_NAME,
        "download_url": APKTOOL_URL,
        "jar_sha256": file_sha256(APKTOOL_JAR),
        "jar_path": APKTOOL_JAR,
        "java_exe": JAVA_EXE,
        "version_returncode": proc.returncode,
    }


def find_application(root):
    app = None
    n = 0
    for el in root.iter():
        if local_name(el.tag) == "application":
            n += 1
            if app is None:
                app = el
    return app, n


def attr_by_local(el, name):
    if el is None:
        return None
    val = el.get("{%s}%s" % (ANDROID_NS, name))
    if val is not None:
        return val
    val = el.get(name)
    if val is not None:
        return val
    for k, v in el.attrib.items():
        if local_name(k) == name:
            return v
    return None


def cleartext_of(el):
    val = attr_by_local(el, "cleartextTrafficPermitted")
    if val is None:
        return "absent"
    if val == "true":
        return "true"
    if val == "false":
        return "false"
    return val


def parse_nsc_xml(path):
    out = {
        "base_config_present": False,
        "base_config_cleartext": "absent",
        "n_domain_config": 0,
        "n_domain_config_cleartext_true": 0,
        "n_domain_config_cleartext_false": 0,
        "n_domain_config_cleartext_absent": 0,
        "parse_error": "",
    }
    errors = []
    try:
        tree = ET.parse(path)
        root = tree.getroot()
    except Exception as e:
        out["parse_error"] = "%s: %s" % (type(e).__name__, e)
        return out
    bases = []
    domains = []
    for el in root.iter():
        t = local_name(el.tag)
        if t == "base-config":
            bases.append(el)
        elif t == "domain-config":
            domains.append(el)
    out["base_config_present"] = len(bases) > 0
    if len(bases) == 0:
        out["base_config_cleartext"] = "absent"
    elif len(bases) == 1:
        out["base_config_cleartext"] = cleartext_of(bases[0])
    else:
        vals = [cleartext_of(el) for el in bases]
        if len(set(vals)) == 1:
            out["base_config_cleartext"] = vals[0]
            errors.append("multiple base-config tags n=%s same_cleartext=%s" % (len(bases), vals[0]))
        else:
            out["base_config_cleartext"] = "ambiguous"
            errors.append("multiple base-config tags n=%s values=%s" % (len(bases), vals))
    out["n_domain_config"] = len(domains)
    other_domain = []
    for el in domains:
        v = cleartext_of(el)
        if v == "true":
            out["n_domain_config_cleartext_true"] += 1
        elif v == "false":
            out["n_domain_config_cleartext_false"] += 1
        elif v == "absent":
            out["n_domain_config_cleartext_absent"] += 1
        else:
            other_domain.append(v)
    if other_domain:
        errors.append("domain-config cleartextTrafficPermitted not true/false/absent: %s" % other_domain)
    if out["base_config_cleartext"] not in ("true", "false", "absent", "ambiguous"):
        errors.append("base_config_cleartext not true/false/absent: %s" % out["base_config_cleartext"])
    out["parse_error"] = " | ".join(errors)
    return out


def apktool_decode(sha):
    apk_path = os.path.join(APK_DIR, sha + ".apk")
    out_dir = os.path.join(APKTOOL_TMP, sha)
    if not os.path.isfile(apk_path):
        raise FileNotFoundError("APK not found: %s" % apk_path)
    proc = subprocess.run(
        [JAVA_EXE, "-jar", APKTOOL_JAR, "d", "-s", "-f", "-o", out_dir, apk_path],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        msg = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
        raise RuntimeError("apktool decode failed rc=%s %s" % (proc.returncode, msg[:800]))
    return out_dir


def nsc_ref_from_decoded_manifest(decoded_dir):
    man = os.path.join(decoded_dir, "AndroidManifest.xml")
    if not os.path.isfile(man):
        return None, "AndroidManifest.xml missing"
    try:
        tree = ET.parse(man)
        root = tree.getroot()
    except Exception as e:
        return None, "AndroidManifest.xml parse failed: %s: %s" % (type(e).__name__, e)
    app, n_app = find_application(root)
    if app is None:
        return None, "no application element"
    ref = attr_by_local(app, "networkSecurityConfig")
    extra = ""
    if n_app > 1:
        extra = " | multiple application elements n=%s" % n_app
    if not ref:
        return None, "networkSecurityConfig absent on application" + extra
    return ref, extra.lstrip(" |")


def copy_apktool_nsc_xml(decoded_dir, dest_xml):
    ref, note = nsc_ref_from_decoded_manifest(decoded_dir)
    if not ref:
        return None, "", note
    ref_s = str(ref).strip()
    if not ref_s.startswith("@xml/"):
        return None, ref_s, "resolved_reference is not @xml/: %r" % (ref_s,)
    name = ref_s[len("@xml/"):]
    if name.endswith(".xml"):
        stem = name[:-4]
    else:
        stem = name
    src = os.path.join(decoded_dir, "res", "xml", stem + ".xml")
    if not os.path.isfile(src):
        cands = []
        res = os.path.join(decoded_dir, "res")
        if os.path.isdir(res):
            for root, _dirs, files in os.walk(res):
                for fn in files:
                    if fn == stem + ".xml":
                        cands.append(os.path.join(root, fn))
        return None, ref_s, "res/xml/%s.xml not found; candidates=%s" % (stem, cands)
    os.makedirs(os.path.dirname(dest_xml), exist_ok=True)
    shutil.copy2(src, dest_xml)
    msg = "copied %s" % src
    if note:
        msg = msg + " | " + note
    return src, ref_s, msg


def recover_one(sha):
    sha = sha.upper()
    dest = os.path.join(NSC_XML_DIR, sha + ".xml")
    try:
        decoded = apktool_decode(sha)
        src, ref, msg = copy_apktool_nsc_xml(decoded, dest)
        if src is None:
            return {
                "sha256": sha,
                "status": "failed",
                "resolved_reference": ref,
                "message": msg,
            }
        return {
            "sha256": sha,
            "status": "recovered",
            "resolved_reference": ref,
            "message": msg,
        }
    except Exception as e:
        return {
            "sha256": sha,
            "status": "failed",
            "resolved_reference": "",
            "message": "%s: %s" % (type(e).__name__, e),
        }


def export_one(sha, ref):
    import logging
    from androguard.core.bytecodes.apk import APK
    from androguard.core.bytecodes.axml import AXMLPrinter

    logging.getLogger("androguard").setLevel(logging.ERROR)
    sha = sha.upper()
    dest = os.path.join(NSC_XML_DIR, sha + ".xml")
    try:
        apk_path = os.path.join(APK_DIR, sha + ".apk")
        if not os.path.isfile(apk_path):
            raise FileNotFoundError("APK not found: %s" % apk_path)
        a = APK(apk_path)
        path, call = resolve_nsc_path(a, ref)
        data = a.get_file(path)
        printer = AXMLPrinter(data)
        xml = printer.get_xml()
        if xml is None:
            raise RuntimeError("AXMLPrinter.get_xml() returned None path=%s call=%s" % (path, call))
        if isinstance(xml, bytes):
            text = xml.decode("utf-8")
        else:
            text = str(xml)
        os.makedirs(NSC_XML_DIR, exist_ok=True)
        with open(dest, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            if not text.endswith("\n"):
                f.write("\n")
        return {
            "sha256": sha,
            "status": "exported",
            "message": "path=%s call=%s bytes=%s" % (path, call, len(data)),
        }
    except Exception as e:
        return {
            "sha256": sha,
            "status": "failed",
            "message": "%s: %s" % (type(e).__name__, e),
        }


def agreement_one(sha):
    sha = sha.upper()
    try:
        decoded = apktool_decode(sha)
        ref, note = nsc_ref_from_decoded_manifest(decoded)
        if not ref:
            return {"sha256": sha, "ok": False, "facts": None, "message": note, "resolved_reference": ""}
        name = str(ref).strip()
        if not name.startswith("@xml/"):
            return {
                "sha256": sha,
                "ok": False,
                "facts": None,
                "message": "resolved_reference is not @xml/: %r" % (name,),
                "resolved_reference": name,
            }
        stem = name[len("@xml/"):]
        if stem.endswith(".xml"):
            stem = stem[:-4]
        src = os.path.join(decoded, "res", "xml", stem + ".xml")
        if not os.path.isfile(src):
            return {
                "sha256": sha,
                "ok": False,
                "facts": None,
                "message": "res/xml/%s.xml not found" % stem,
                "resolved_reference": name,
            }
        facts = parse_nsc_xml(src)
        facts["sha256"] = sha
        facts["source"] = "apktool"
        msg = "parsed %s" % src
        if note:
            msg = msg + " | " + note
        return {
            "sha256": sha,
            "ok": True,
            "facts": facts,
            "message": msg,
            "resolved_reference": name,
        }
    except Exception as e:
        return {
            "sha256": sha,
            "ok": False,
            "facts": None,
            "message": "%s: %s" % (type(e).__name__, e),
            "resolved_reference": "",
        }


def derived_cleartext_true(row):
    n_true = int(row.get("n_domain_config_cleartext_true") or 0)
    return (row.get("base_config_cleartext") == "true") or (n_true > 0)


def run_task4_parse(source_by_sha):
    rows = []
    files = sorted(fn for fn in os.listdir(NSC_XML_DIR) if fn.lower().endswith(".xml")) if os.path.isdir(NSC_XML_DIR) else []
    for fn in files:
        sha = os.path.splitext(fn)[0].upper()
        path = os.path.join(NSC_XML_DIR, fn)
        facts = parse_nsc_xml(path)
        facts["sha256"] = sha
        facts["source"] = source_by_sha.get(sha, "")
        if facts["source"] == "":
            facts["parse_error"] = (facts["parse_error"] + " | " if facts["parse_error"] else "") + "source unknown"
        rows.append(facts)
    write_csv(NSC_FACTS, NSC_FACT_FIELDS, rows)
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=3)
    args = parser.parse_args()

    if os.path.exists(FREEZE_JSON):
        print("TASK 6 STOP: supp2_freeze.json already exists at", FREEZE_JSON)
        return

    os.makedirs(SUPP2, exist_ok=True)
    os.makedirs(NSC_XML_DIR, exist_ok=True)
    os.makedirs(APKTOOL_TMP, exist_ok=True)

    included = load_included_shas()
    included_set = set(included)
    apk_level = load_apk_level()
    print("inclusion_column=included n_included", len(included))

    meta = ensure_apktool()
    print("TASK 1 version_string", meta["version_string"])
    print("TASK 1 jar_file_name", meta["jar_file_name"])
    print("TASK 1 download_url", meta["download_url"])
    print("TASK 1 jar_sha256", meta["jar_sha256"])
    print("TASK 1 jar_path", meta["jar_path"])
    print("TASK 1 java_exe", meta["java_exe"])
    print("TASK 1 downloaded_this_run", meta["downloaded_this_run"])

    failed57 = nsc_failed_included(included_set)
    print("TASK 2a n_included_networkSecurityConfig_errors", len(failed57))
    for sha in failed57:
        print("TASK 2a sha256", sha)

    recovery_rows = []
    n_rec = 0
    n_fail = 0
    source_by_sha = {}
    from concurrent.futures import ThreadPoolExecutor, as_completed
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(recover_one, sha): sha for sha in failed57}
        done = 0
        for fut in as_completed(futs):
            row = fut.result()
            recovery_rows.append(row)
            done += 1
            if row["status"] == "recovered":
                n_rec += 1
                source_by_sha[row["sha256"]] = "apktool"
            else:
                n_fail += 1
            print("TASK 2 progress %s/%s %s %s" % (done, len(failed57), row["status"], row["sha256"]), flush=True)
    recovery_by = {r["sha256"]: r for r in recovery_rows}
    recovery_ordered = [recovery_by[s] for s in failed57]
    write_csv(
        NSC_RECOVERY_LOG,
        ["sha256", "status", "resolved_reference", "message"],
        recovery_ordered,
    )
    print("TASK 2 n_recovered", n_rec)
    print("TASK 2 n_failed", n_fail)
    print("TASK 2 wrote", NSC_RECOVERY_LOG)

    task3_shas = []
    for sha in included:
        row = apk_level.get(sha)
        if row is None:
            continue
        ref = row.get("networkSecurityConfig", "")
        if ref is None or str(ref).strip() == "":
            continue
        if str(row.get("nsc_parsed", "")) not in PARSED_TRUE:
            continue
        task3_shas.append(sha)
    print("TASK 3 n_candidates", len(task3_shas))

    export_rows = []
    n_exp = 0
    n_exp_fail = 0
    from concurrent.futures import ProcessPoolExecutor
    with ProcessPoolExecutor(max_workers=args.workers) as ex:
        futs = {
            ex.submit(export_one, sha, apk_level[sha].get("networkSecurityConfig", "")): sha
            for sha in task3_shas
        }
        done = 0
        for fut in as_completed(futs):
            row = fut.result()
            export_rows.append(row)
            done += 1
            if row["status"] == "exported":
                n_exp += 1
                source_by_sha[row["sha256"]] = "androguard"
            else:
                n_exp_fail += 1
            if done % 20 == 0 or done == len(task3_shas):
                print("TASK 3 progress %s/%s exported=%s fail=%s" % (done, len(task3_shas), n_exp, n_exp_fail), flush=True)
    export_by = {r["sha256"]: r for r in export_rows}
    export_ordered = [export_by[s] for s in task3_shas]
    write_csv(NSC_EXPORT_LOG, ["sha256", "status", "message"], export_ordered)
    print("TASK 3 n_exported", n_exp)
    print("TASK 3 n_failed", n_exp_fail)
    print("TASK 3 wrote", NSC_EXPORT_LOG)

    fact_rows = run_task4_parse(source_by_sha)
    print("TASK 4a n_nsc_xml_files", len(fact_rows))
    print("TASK 4a wrote", NSC_FACTS)
    facts_by_sha = {r["sha256"]: r for r in fact_rows}

    task3_exported = [s for s in task3_shas if export_by.get(s, {}).get("status") == "exported"]
    rng = random.Random(42)
    if len(task3_exported) < 10:
        chosen = list(task3_exported)
        print("TASK 4b ambiguous: fewer than 10 TASK 3 exported apps; n=", len(chosen))
    else:
        chosen = rng.sample(sorted(task3_exported), 10)
    print("TASK 4b seed 42 n_chosen", len(chosen))
    for sha in chosen:
        print("TASK 4b chosen", sha)

    print("TASK 4b method_agreement")
    for sha in chosen:
        ag = agreement_one(sha)
        andro = facts_by_sha.get(sha)
        print("TASK 4b sha256", sha)
        print("TASK 4b apktool_ok", ag.get("ok"), "resolved_reference", ag.get("resolved_reference"), "message", ag.get("message"))
        if andro is None:
            print("TASK 4b mismatch missing androguard nsc_facts row")
            continue
        if not ag.get("ok") or ag.get("facts") is None:
            print("TASK 4b mismatch apktool parse failed")
            continue
        apk_facts = ag["facts"]
        mismatches = []
        matches = []
        for col in NSC_FACT_FIELDS:
            a = str(andro.get(col, ""))
            b = str(apk_facts.get(col, ""))
            if col in ("base_config_present",):
                a = "True" if str(andro.get(col)) in ("True", "true", "1") else str(andro.get(col))
                b = "True" if str(apk_facts.get(col)) in ("True", "true", "1") else ("False" if str(apk_facts.get(col)) in ("False", "false", "0") else str(apk_facts.get(col)))
            if a == b:
                matches.append(col)
            else:
                mismatches.append((col, a, b))
        print("TASK 4b matching_columns", ",".join(matches))
        if not mismatches:
            print("TASK 4b result MATCH")
        else:
            print("TASK 4b result MISMATCH")
            for col, a, b in mismatches:
                print("TASK 4b mismatch_col", col, "androguard", a, "apktool", b)

    if os.path.isdir(APKTOOL_TMP):
        shutil.rmtree(APKTOOL_TMP)
        print("TASK 2e deleted", APKTOOL_TMP)

    print("TASK 4c consistency")
    stored_vals = Counter()
    derived_vals = Counter()
    table = Counter()
    disagree = []
    for sha in task3_exported:
        facts = facts_by_sha.get(sha)
        if facts is None:
            disagree.append((sha, "missing nsc_facts", apk_level.get(sha, {}).get("nsc_cleartextTrafficPermitted_true", "")))
            continue
        derived = derived_cleartext_true(facts)
        stored = apk_level.get(sha, {}).get("nsc_cleartextTrafficPermitted_true", "")
        stored_vals[stored] += 1
        derived_vals[str(derived)] += 1
        table[(str(derived), str(stored))] += 1
        stored_true = str(stored) in PARSED_TRUE
        if derived != stored_true:
            disagree.append((sha, derived, stored))
    print("TASK 4c derived_counts", dict(derived_vals))
    print("TASK 4c stored_counts", dict(stored_vals))
    print("TASK 4c table_keys derived,stored")
    for (d, s), n in sorted(table.items(), key=lambda x: (x[0][0], x[0][1])):
        print("TASK 4c table derived=%s stored=%s count=%s" % (d, s, n))
    print("TASK 4c n_disagree", len(disagree))
    for item in disagree:
        print("TASK 4c disagree sha256=%s derived=%s stored=%s" % (item[0], item[1], item[2]))

    nonempty_nsc = []
    for sha in included:
        row = apk_level.get(sha, {})
        ref = row.get("networkSecurityConfig", "")
        if ref is not None and str(ref).strip() != "":
            nonempty_nsc.append(sha)
    parsed_ok = []
    unresolved = []
    for sha in nonempty_nsc:
        facts = facts_by_sha.get(sha)
        path = os.path.join(NSC_XML_DIR, sha + ".xml")
        if facts is not None and os.path.isfile(path) and str(facts.get("parse_error", "")) == "":
            parsed_ok.append(sha)
        else:
            unresolved.append(sha)
    print("TASK 5a n_included_networkSecurityConfig_nonempty", len(nonempty_nsc))
    print("TASK 5a n_nsc_xml_successfully_parsed", len(parsed_ok))
    print("TASK 5a n_still_unresolved", len(unresolved))
    for sha in unresolved:
        facts = facts_by_sha.get(sha)
        print(
            "TASK 5a unresolved sha256=%s has_xml=%s source=%s parse_error=%s nsc_parsed=%s"
            % (
                sha,
                os.path.isfile(os.path.join(NSC_XML_DIR, sha + ".xml")),
                facts.get("source") if facts else "",
                facts.get("parse_error") if facts else "",
                apk_level.get(sha, {}).get("nsc_parsed", ""),
            )
        )

    app_nonempty = Counter()
    n_app_nonempty = 0
    with open(APP_ATTRS, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sha = str(row.get("sha256", "")).upper()
            if sha not in included_set:
                continue
            val = row.get("application_permission", "")
            if val is None:
                val = ""
            if str(val) != "":
                n_app_nonempty += 1
                app_nonempty[str(val)] += 1
    print("TASK 5b n_included_nonempty_application_permission", n_app_nonempty)
    print("TASK 5b top10_application_permission")
    for val, n in app_nonempty.most_common(10):
        print("TASK 5b value=%r count=%s" % (val, n))

    print("TASK 5c exported_explicit_resource_refs")
    n_ref = 0
    with open(COMPONENTS_LONG, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sha = str(row.get("sha256", "")).upper()
            if sha not in included_set:
                continue
            exp = row.get("exported_explicit", "")
            if exp is None:
                exp = ""
            if str(exp).startswith("@"):
                n_ref += 1
                print(
                    "TASK 5c sha256=%s type=%s name=%s exported_explicit=%s"
                    % (sha, row.get("type", ""), row.get("name", ""), exp)
                )
    print("TASK 5c n", n_ref)

    n_read_media = set()
    with open(PERM_LONG, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sha = str(row.get("sha256", "")).upper()
            if sha not in included_set:
                continue
            if row.get("name", "") == "android.permission.READ_MEDIA_VISUAL_USER_SELECTED":
                if row.get("tag") in ("uses-permission", "uses-permission-sdk-23"):
                    n_read_media.add(sha)
    print("TASK 5d n_included_apps_READ_MEDIA_VISUAL_USER_SELECTED", len(n_read_media))

    freeze_files = {
        NSC_RECOVERY_LOG: csv_data_rows(NSC_RECOVERY_LOG) if os.path.isfile(NSC_RECOVERY_LOG) else None,
        NSC_EXPORT_LOG: csv_data_rows(NSC_EXPORT_LOG) if os.path.isfile(NSC_EXPORT_LOG) else None,
        NSC_FACTS: csv_data_rows(NSC_FACTS) if os.path.isfile(NSC_FACTS) else None,
    }
    file_sha = {}
    row_count = {}
    for path, n in freeze_files.items():
        if os.path.isfile(path):
            file_sha[path] = file_sha256(path)
            row_count[path] = n
    nsc_xml_sha = {}
    if os.path.isdir(NSC_XML_DIR):
        for name in sorted(os.listdir(NSC_XML_DIR)):
            p = os.path.join(NSC_XML_DIR, name)
            if os.path.isfile(p):
                nsc_xml_sha[p] = file_sha256(p)
    payload = {
        "freeze_timestamp_iso": datetime.now(timezone.utc).isoformat(),
        "apktool": {
            "version": meta["version_string"],
            "jar_file_name": meta["jar_file_name"],
            "download_url": meta["download_url"],
            "jar_sha256": meta["jar_sha256"],
        },
        "file_sha256": file_sha,
        "row_count": row_count,
        "extract_nsc_v2_sha256": file_sha256(EXTRACT_NSC_PY),
        "nsc_xml_sha256": nsc_xml_sha,
        "statement": "Network security configuration facts extracted and hashed before the M rules were frozen or applied.",
    }
    tmp = FREEZE_JSON + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, FREEZE_JSON)
    print("TASK 6 wrote", FREEZE_JSON)
    print("TASK 6 freeze_timestamp_iso", payload["freeze_timestamp_iso"])
    print("TASK 6 apktool", json.dumps(payload["apktool"], sort_keys=True))
    print("TASK 6 file_sha256", json.dumps(payload["file_sha256"], sort_keys=True))
    print("TASK 6 row_count", json.dumps(payload["row_count"], sort_keys=True))
    print("TASK 6 extract_nsc_v2_sha256", payload["extract_nsc_v2_sha256"])
    print("TASK 6 n_nsc_xml_hashed", len(nsc_xml_sha))
    print("TASK 6 statement", payload["statement"])

    def check_freeze(path):
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
        hashes = obj.get("file_sha256") or {}
        all_match = True
        print("TASK 6 rehash", path)
        for p, expected in hashes.items():
            if not os.path.isfile(p):
                print("TASK 6 missing", p)
                all_match = False
                continue
            actual = file_sha256(p)
            match = actual.lower() == str(expected).lower()
            if not match:
                all_match = False
            print("TASK 6 file", p, "expected", expected, "actual", actual, "match", match)
        print("TASK 6 all_match", path, all_match)
        return all_match

    m1 = check_freeze(RAW_FREEZE)
    m2 = check_freeze(SUPP_FREEZE)
    print("TASK 6 raw_freeze_all_match", m1)
    print("TASK 6 supp_freeze_all_match", m2)


if __name__ == "__main__":
    main()
