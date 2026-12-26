import argparse
import csv
import hashlib
import json
import os
import shutil
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from xml.etree import ElementTree

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config_v2 import ANDROID_NS, APK_DIR, RESULTS_V2

ANALYTIC_SAMPLE = os.path.join(RESULTS_V2, "analytic_sample.csv")
APK_LEVEL = os.path.join(RESULTS_V2, "apk_level.csv")
ERRORS_LONG = os.path.join(RESULTS_V2, "errors_long.csv")
COMPONENTS_LONG = os.path.join(RESULTS_V2, "components_long.csv")
RAW_JSON_DIR = os.path.join(RESULTS_V2, "raw")
SUPP_DIR = os.path.join(RESULTS_V2, "supp")
PERM_CSV = os.path.join(SUPP_DIR, "permissions_full_long.csv")
APP_CSV = os.path.join(SUPP_DIR, "application_attrs.csv")
ERR_CSV = os.path.join(SUPP_DIR, "supp_errors.csv")
NSC_LOG_CSV = os.path.join(SUPP_DIR, "nsc_recovery_log.csv")
APKTOOL_TMP = os.path.join(SUPP_DIR, "apktool_tmp")
NSC_RECOVERED = os.path.join(SUPP_DIR, "nsc_recovered")
FREEZE_JSON = os.path.join(SUPP_DIR, "supp_freeze.json")
EXTRACT_SUPP_PY = os.path.abspath(__file__)
ODD_SHA = "863E1EFDFCEA002CFF6214E906533CAC06788B939F642C930829E5ABA70EDBFD"
PERM_TAGS = ("uses-permission", "uses-permission-sdk-23")
INCLUDED_VALUES = ("True", "true", "1")


def local_name(tag):
    if tag is None:
        return ""
    s = tag if isinstance(tag, str) else str(tag)
    if "}" in s:
        return s.rsplit("}", 1)[1]
    return s


def android_attr(elem, name):
    if elem is None:
        return ""
    val = elem.get("{%s}%s" % (ANDROID_NS, name))
    if val is None:
        return ""
    return val


def load_included_shas():
    shas = []
    with open(ANALYTIC_SAMPLE, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if str(row["included"]) in INCLUDED_VALUES:
                shas.append(str(row["sha256"]).upper())
    return shas


def extract_one(sha256):
    import logging
    from androguard.core.bytecodes.apk import APK

    logging.getLogger("androguard").setLevel(logging.ERROR)
    sha256 = sha256.upper()
    apk_path = os.path.join(APK_DIR, sha256 + ".apk")
    perm_rows = []
    app_row = None
    error = None
    try:
        if not os.path.isfile(apk_path):
            raise FileNotFoundError("APK not found: %s" % apk_path)
        a = APK(apk_path)
        manifest = a.get_android_manifest_xml()
        if manifest is None:
            raise RuntimeError("get_android_manifest_xml() returned None")
        for el in manifest.iter():
            tag = local_name(el.tag)
            if tag in PERM_TAGS:
                perm_rows.append({
                    "sha256": sha256,
                    "tag": tag,
                    "name": android_attr(el, "name"),
                    "max_sdk_version": android_attr(el, "maxSdkVersion"),
                })
        app = manifest.find("application")
        if app is None:
            for el in manifest.iter():
                if local_name(el.tag) == "application":
                    app = el
                    break
        app_row = {
            "sha256": sha256,
            "application_permission": android_attr(app, "permission"),
        }
    except Exception as e:
        error = {"sha256": sha256, "error": "%s: %s" % (type(e).__name__, e)}
        return [], None, error
    return perm_rows, app_row, error


def write_csv(path, fieldnames, rows):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: "" if row.get(k) is None else row.get(k) for k in fieldnames})
    os.replace(tmp, path)


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def csv_data_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        n = 0
        for _ in reader:
            n += 1
        return header, n


def find_apktool():
    for name in ("apktool", "apktool.bat", "apktool.cmd"):
        found = shutil.which(name)
        if found:
            return found
    return None


def nsc_failed_included(included_set):
    rows = []
    with open(ERRORS_LONG, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sha = str(row["sha256"]).upper()
            if sha in included_set and str(row.get("section", "")) == "networkSecurityConfig":
                rows.append({
                    "sha256": sha,
                    "section": row.get("section", ""),
                    "exception": row.get("exception", ""),
                    "message": row.get("message", ""),
                })
    return rows


def load_nsc_refs():
    refs = {}
    with open(APK_LEVEL, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            refs[str(row["sha256"]).upper()] = row.get("networkSecurityConfig", "")
    return refs


def resolve_decoded_nsc_xml(decoded_dir, ref):
    if ref is None:
        return None, "networkSecurityConfig ref is empty"
    ref = str(ref).strip()
    if not ref:
        return None, "networkSecurityConfig ref is empty"
    if ref.startswith("@xml/"):
        base = ref[len("@xml/"):]
        name = os.path.basename(base)
        if name.endswith(".xml"):
            stem = name[:-4]
        else:
            stem = name
        matches = []
        res_dir = os.path.join(decoded_dir, "res")
        if os.path.isdir(res_dir):
            for root, _dirs, files in os.walk(res_dir):
                for fn in files:
                    if fn == stem + ".xml":
                        matches.append(os.path.join(root, fn))
        if not matches:
            return None, "no decoded xml file for ref %r" % (ref,)
        if len(matches) > 1:
            xmlish = [p for p in matches if os.path.basename(os.path.dirname(p)).startswith("xml")]
            if len(xmlish) == 1:
                return xmlish[0], "ok"
            return None, "ambiguous decoded xml files for ref %r: %s" % (ref, matches)
        return matches[0], "ok"
    if ref.startswith("@"):
        hexpart = ref[1:]
        if hexpart.lower().startswith("0x"):
            hexpart = hexpart[2:]
        try:
            rid = int(hexpart, 16)
        except ValueError:
            return None, "unrecognized networkSecurityConfig ref %r" % (ref,)
        public_xml = os.path.join(decoded_dir, "res", "values", "public.xml")
        if not os.path.isfile(public_xml):
            return None, "public.xml missing for ref %r" % (ref,)
        try:
            tree = ElementTree.parse(public_xml)
        except Exception as e:
            return None, "public.xml parse failed for ref %r: %s: %s" % (ref, type(e).__name__, e)
        names = []
        for el in tree.iter():
            if local_name(el.tag) != "public":
                continue
            if el.get("type") != "xml":
                continue
            rid_s = el.get("id") or ""
            try:
                if int(rid_s, 16) == rid:
                    names.append(el.get("name") or "")
            except ValueError:
                continue
        names = [n for n in names if n]
        if not names:
            return None, "no public.xml xml name for ref %r" % (ref,)
        if len(set(names)) > 1:
            return None, "ambiguous public.xml names for ref %r: %s" % (ref, names)
        return resolve_decoded_nsc_xml(decoded_dir, "@xml/" + names[0])
    return None, "unrecognized networkSecurityConfig ref %r" % (ref,)


def run_task1(shas, workers):
    from concurrent.futures import ProcessPoolExecutor, as_completed

    os.makedirs(SUPP_DIR, exist_ok=True)
    perm_rows = []
    app_rows = []
    err_rows = []
    n_ok = 0
    n_fail = 0
    with ProcessPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(extract_one, sha): sha for sha in shas}
        done = 0
        for fut in as_completed(futs):
            sha = futs[fut]
            done += 1
            try:
                p_rows, a_row, error = fut.result()
            except Exception as e:
                err_rows.append({"sha256": sha, "error": "%s: %s" % (type(e).__name__, e)})
                n_fail += 1
                print("TASK1 progress %s/%s fail %s" % (done, len(shas), sha), flush=True)
                continue
            if error is not None:
                err_rows.append(error)
                n_fail += 1
            else:
                perm_rows.extend(p_rows)
                if a_row is not None:
                    app_rows.append(a_row)
                n_ok += 1
            if done % 50 == 0 or done == len(shas):
                print("TASK1 progress %s/%s ok=%s fail=%s" % (done, len(shas), n_ok, n_fail), flush=True)

    app_by_sha = {r["sha256"]: r for r in app_rows}
    app_rows_ordered = [app_by_sha[s] for s in shas if s in app_by_sha]
    perm_by_sha = defaultdict(list)
    for r in perm_rows:
        perm_by_sha[r["sha256"]].append(r)
    perm_rows_ordered = []
    for s in shas:
        perm_rows_ordered.extend(perm_by_sha.get(s, []))
    err_rows_ordered = []
    seen = set()
    for r in err_rows:
        if r["sha256"] in seen:
            continue
        seen.add(r["sha256"])
        err_rows_ordered.append(r)

    write_csv(PERM_CSV, ["sha256", "tag", "name", "max_sdk_version"], perm_rows_ordered)
    write_csv(APP_CSV, ["sha256", "application_permission"], app_rows_ordered)
    write_csv(ERR_CSV, ["sha256", "error"], err_rows_ordered)
    return {
        "n_included": len(shas),
        "n_ok": n_ok,
        "n_fail": n_fail,
        "n_permission_rows": len(perm_rows_ordered),
        "n_application_rows": len(app_rows_ordered),
        "n_error_rows": len(err_rows_ordered),
    }


def run_task2(included_shas):
    included_set = set(included_shas)
    failed = nsc_failed_included(included_set)
    print("TASK 2a n_included_networkSecurityConfig_errors", len(failed))
    for row in failed:
        print("TASK 2a sha256=%s exception=%s message=%s" % (
            row["sha256"], row["exception"], row["message"]
        ))
    apktool = find_apktool()
    print("TASK 2b apktool_path", apktool if apktool else "")
    if not apktool:
        print("TASK 2 STOP: apktool is not available")
        return {
            "n_candidates": len(failed),
            "apktool": None,
            "stopped": True,
            "n_recovered": 0,
            "n_failed": 0,
        }
    os.makedirs(APKTOOL_TMP, exist_ok=True)
    os.makedirs(NSC_RECOVERED, exist_ok=True)
    refs = load_nsc_refs()
    log_rows = []
    n_recovered = 0
    n_failed = 0
    import subprocess
    for row in failed:
        sha = row["sha256"]
        apk_path = os.path.join(APK_DIR, sha + ".apk")
        out_dir = os.path.join(APKTOOL_TMP, sha)
        dest_xml = os.path.join(NSC_RECOVERED, sha + ".xml")
        try:
            if not os.path.isfile(apk_path):
                raise FileNotFoundError("APK not found: %s" % apk_path)
            proc = subprocess.run(
                [apktool, "d", "-s", "-f", "-o", out_dir, apk_path],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                msg = (proc.stderr or proc.stdout or "").strip()
                raise RuntimeError("apktool decode failed rc=%s %s" % (proc.returncode, msg[:500]))
            ref = refs.get(sha, "")
            src, why = resolve_decoded_nsc_xml(out_dir, ref)
            if src is None:
                raise RuntimeError(why)
            shutil.copy2(src, dest_xml)
            log_rows.append({"sha256": sha, "status": "recovered", "message": "copied %s ref=%s" % (src, ref)})
            n_recovered += 1
        except Exception as e:
            log_rows.append({
                "sha256": sha,
                "status": "failed",
                "message": "%s: %s" % (type(e).__name__, e),
            })
            n_failed += 1
    write_csv(NSC_LOG_CSV, ["sha256", "status", "message"], log_rows)
    if n_failed == 0 and n_recovered == len(failed):
        shutil.rmtree(APKTOOL_TMP)
        print("TASK 2d deleted", APKTOOL_TMP)
    else:
        print("TASK 2d apktool_tmp retained because not all copies succeeded")
    return {
        "n_candidates": len(failed),
        "apktool": apktool,
        "stopped": False,
        "n_recovered": n_recovered,
        "n_failed": n_failed,
    }


def quote_extract_v2_nsc():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "extract_v2.py")
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    wanted = set(range(21, 22))
    wanted.update(range(108, 110))
    wanted.update(range(121, 166))
    wanted.update(range(347, 362))
    print("TASK 3a file", path)
    for i in sorted(wanted):
        print("%s:%s" % (i, lines[i - 1].rstrip("\n")))
    print("TASK 3a distinguish_base_config_from_domain_config: no")
    print("TASK 3a detect_base_config_that_omits_cleartextTrafficPermitted: no")


def run_task3(included_shas):
    included_set = set(included_shas)
    quote_extract_v2_nsc()

    type_counts = Counter()
    exported_counts = Counter()
    n_3c = 0
    target_by_sha = {}
    min_by_sha = {}
    with open(APK_LEVEL, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sha = str(row["sha256"]).upper()
            if sha in included_set:
                target_by_sha[sha] = row.get("target_sdk", "")
                min_by_sha[sha] = row.get("min_sdk", "")

    def to_float_or_none(val):
        if val is None:
            return None
        s = str(val).strip()
        if s == "":
            return None
        try:
            return float(s)
        except ValueError:
            return None

    with open(COMPONENTS_LONG, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sha = str(row["sha256"]).upper()
            if sha not in included_set:
                continue
            type_counts[row.get("type", "")] += 1
            exported_counts[row.get("exported_explicit", "")] += 1
            exported = row.get("exported_explicit", "")
            has_if = row.get("has_intent_filter", "")
            tsdk = to_float_or_none(target_by_sha.get(sha, ""))
            if exported == "" and has_if == "True" and tsdk is not None and tsdk >= 31:
                n_3c += 1

    print("TASK 3b type_counts")
    for k, n in sorted(type_counts.items(), key=lambda x: (-x[1], x[0])):
        print("TASK 3b type=%r count=%s" % (k, n))
    print("TASK 3b exported_explicit_counts")
    for k, n in sorted(exported_counts.items(), key=lambda x: (-x[1], x[0])):
        print("TASK 3b exported_explicit=%r count=%s" % (k, n))
    print("TASK 3c count", n_3c)

    target_counts = Counter(target_by_sha.get(s, "") for s in included_shas)
    min_counts = Counter(min_by_sha.get(s, "") for s in included_shas)
    print("TASK 3d target_sdk")
    for k, n in sorted(target_counts.items(), key=lambda x: (-x[1], str(x[0]))):
        print("TASK 3d target_sdk=%r count=%s" % (k, n))
    print("TASK 3d min_sdk")
    for k, n in sorted(min_counts.items(), key=lambda x: (-x[1], str(x[0]))):
        print("TASK 3d min_sdk=%r count=%s" % (k, n))
    print("TASK 3d n_included_with_target_sdk_row", sum(1 for s in included_shas if s in target_by_sha))
    print("TASK 3d n_included_with_min_sdk_row", sum(1 for s in included_shas if s in min_by_sha))

    sdk23_apps = set()
    n_maxsdk = 0
    sdk23_names = Counter()
    odd_rows = []
    with open(PERM_CSV, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row.get("tag") == "uses-permission-sdk-23":
                sdk23_apps.add(row.get("sha256", ""))
                sdk23_names[row.get("name", "")] += 1
            if str(row.get("max_sdk_version", "")) != "":
                n_maxsdk += 1
            if str(row.get("sha256", "")).upper() == ODD_SHA:
                odd_rows.append(row)
    print("TASK 3e n_apps_with_at_least_one_uses-permission-sdk-23", len(sdk23_apps))
    print("TASK 3e n_rows_nonempty_max_sdk_version", n_maxsdk)
    print("TASK 3e top10_uses-permission-sdk-23_names")
    for name, n in sdk23_names.most_common(10):
        print("TASK 3e name=%r count=%s" % (name, n))

    odd_included = ODD_SHA in included_set
    print("TASK 3f sha256", ODD_SHA)
    print("TASK 3f in_included_1260", odd_included)
    odd_json = os.path.join(RAW_JSON_DIR, ODD_SHA + ".json")
    with open(odd_json, "r", encoding="utf-8") as f:
        raw = json.load(f)
    perms = raw.get("permissions_requested") or []
    odd_strings = [p for p in perms if isinstance(p, str) and "maxSdkVersion" in p]
    print("TASK 3f permissions_requested_strings_containing_maxSdkVersion")
    for s in odd_strings:
        print("TASK 3f string=%s" % json.dumps(s, ensure_ascii=False))
    print("TASK 3f permissions_full_long_rows_for_sha256")
    for row in odd_rows:
        print("TASK 3f row sha256=%s tag=%s name=%s max_sdk_version=%s" % (
            row.get("sha256", ""),
            json.dumps(row.get("tag", ""), ensure_ascii=False),
            json.dumps(row.get("name", ""), ensure_ascii=False),
            json.dumps(row.get("max_sdk_version", ""), ensure_ascii=False),
        ))
    matching = [
        row for row in odd_rows
        if any(str(row.get("name", "")) == s for s in odd_strings)
        or "maxSdkVersion" in str(row.get("name", ""))
    ]
    print("TASK 3f matching_rows_count", len(matching))
    for row in matching:
        print("TASK 3f matching_row sha256=%s tag=%s name=%s max_sdk_version=%s" % (
            row.get("sha256", ""),
            json.dumps(row.get("tag", ""), ensure_ascii=False),
            json.dumps(row.get("name", ""), ensure_ascii=False),
            json.dumps(row.get("max_sdk_version", ""), ensure_ascii=False),
        ))


def run_task4():
    if os.path.exists(FREEZE_JSON):
        print("TASK 4 STOP: supp_freeze.json already exists at", FREEZE_JSON)
        return
    files = [
        PERM_CSV,
        APP_CSV,
        ERR_CSV,
        NSC_LOG_CSV,
        EXTRACT_SUPP_PY,
    ]
    file_sha = {}
    row_count = {}
    missing = []
    for path in files:
        if not os.path.isfile(path):
            missing.append(path)
            continue
        file_sha[path] = file_sha256(path)
        if path.endswith(".csv"):
            _header, n = csv_data_rows(path)
            row_count[path] = n
        else:
            row_count[path] = None
    nsc_files = {}
    if os.path.isdir(NSC_RECOVERED):
        for name in sorted(os.listdir(NSC_RECOVERED)):
            p = os.path.join(NSC_RECOVERED, name)
            if os.path.isfile(p):
                nsc_files[p] = file_sha256(p)
    payload = {
        "freeze_timestamp_iso": datetime.now(timezone.utc).isoformat(),
        "file_sha256": file_sha,
        "row_count": row_count,
        "extract_supp_v2_sha256": file_sha.get(EXTRACT_SUPP_PY),
        "nsc_recovered_sha256": nsc_files,
        "missing_files": missing,
        "statement": "Supplementary manifest facts extracted and hashed before P and M rules were frozen or applied.",
    }
    tmp = FREEZE_JSON + ".tmp"
    os.makedirs(SUPP_DIR, exist_ok=True)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, FREEZE_JSON)
    print("TASK 4 wrote", FREEZE_JSON)
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    shas = load_included_shas()
    print("TASK 1 inclusion_column=included")
    print("TASK 1 included_values_accepted", list(INCLUDED_VALUES))
    print("TASK 1 n_included", len(shas))
    print("TASK 1 apk_path_resolution os.path.join(APK_DIR, sha256.upper() + '.apk')")
    print("TASK 1 APK_DIR", APK_DIR)
    t1 = run_task1(shas, args.workers)
    print("TASK 1 result", json.dumps(t1, sort_keys=True))
    print("TASK 1 wrote", PERM_CSV)
    print("TASK 1 wrote", APP_CSV)
    print("TASK 1 wrote", ERR_CSV)

    t2 = run_task2(shas)
    print("TASK 2 result", json.dumps(t2, sort_keys=True))

    run_task3(shas)
    run_task4()


if __name__ == "__main__":
    main()
