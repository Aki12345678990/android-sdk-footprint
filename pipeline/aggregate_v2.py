import argparse
import csv
import gzip
import json
import os
import sys
from collections import defaultdict

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_v2 as cfg
from classify_v2 import (
    classify_package,
    frameworks_detected,
    host_denied,
    load_catalog,
    package_of_class,
)

CATS = (
    "toolchain",
    "framework",
    "sdk",
    "first_party",
    "obfuscated",
    "unattributed_third_party",
)


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def join_fw(val):
    if not val:
        return ""
    if isinstance(val, list):
        return ";".join(str(x) for x in val)
    return str(val)


def unattrib_root(package):
    parts = str(package).split(".")
    if len(parts) <= 3:
        return str(package)
    return ".".join(parts[:3])


def pct(num, den):
    if den is None or den == 0:
        return None
    return 100.0 * float(num) / float(den)


def load_api_map(path):
    mapping = {}
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            mapping[(row["class"], row["method"])] = row["permissions"]
    return mapping


def load_raw_calls(path):
    rows = []
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            rows.append({
                "caller_package": row["caller_package"],
                "target_class": row["target_class"],
                "target_method": row["target_method"],
                "n_callsites": int(row["n_callsites"]),
            })
    return rows


def classify_cached(package, app_id, catalog, cache):
    key = (package or "", app_id or "")
    hit = cache.get(key)
    if hit is None:
        cat, sdk_name, sdk_cat, fw, _rule = classify_package(package, app_id, catalog, cfg)
        hit = (cat, sdk_name, sdk_cat, fw)
        cache[key] = hit
    return hit


MANIFEST_KEYS = (
    "debuggable_explicit",
    "allowBackup_explicit",
    "usesCleartextTraffic_explicit",
    "networkSecurityConfig",
    "nsc_parsed",
    "nsc_error",
    "nsc_cleartextTrafficPermitted_true",
    "nsc_resolve_call",
    "components",
)
RAW_MANIFEST_DIR = os.path.join(cfg.RESULTS_V2, "raw_manifest")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--api-map",
        default=cfg.SENSITIVE_API_MAP_CSV,
        help="path to sensitive API map CSV",
    )
    parser.add_argument(
        "--role",
        choices=["primary", "reserve", "all"],
        default="primary",
    )
    args = parser.parse_args()

    os.makedirs(cfg.RESULTS_V2, exist_ok=True)
    catalog = load_catalog(cfg.SDK_CATALOG_CSV)
    api_map = load_api_map(args.api_map)
    api_map_filename = os.path.basename(args.api_map)

    sample = pd.read_csv(cfg.SAMPLE_CSV)
    sample["sha256"] = sample["sha256"].astype(str).str.upper()
    sample["role"] = sample["role"].astype(str)
    if args.role != "all":
        wanted = set(sample.loc[sample["role"] == args.role, "sha256"])
    else:
        wanted = set(sample["sha256"])

    json_files = []
    error_files = []
    if os.path.isdir(cfg.RAW_DIR):
        for name in os.listdir(cfg.RAW_DIR):
            path = os.path.join(cfg.RAW_DIR, name)
            sha = name.split(".")[0].upper()
            if sha not in wanted:
                continue
            if name.endswith(".error.json"):
                error_files.append(path)
            elif name.endswith(".json") and not name.endswith(".tmp"):
                json_files.append(path)

    apk_rows = []
    sdk_rows = []
    api_rows = []
    host_rows = []
    comp_rows = []
    una_rows = []
    err_rows = []
    assign_n = defaultdict(int)

    for path in sorted(json_files):
        obj = load_json(path)
        sha = str(obj.get("sha256", os.path.basename(path).replace(".json", ""))).upper()
        ns_fallback_manifest_count = None
        mf_path = os.path.join(RAW_MANIFEST_DIR, sha + ".json")
        if os.path.exists(mf_path):
            mf = load_json(mf_path)
            for k in MANIFEST_KEYS:
                if k in mf:
                    obj[k] = mf.get(k)
            ns_fallback_manifest_count = mf.get("ns_fallback_manifest_count")
        app_id = obj.get("package") or ""
        cache = {}
        packages = obj.get("packages") or {}
        native_libs = obj.get("native_libs") or []

        counts = {c: 0 for c in CATS}
        n_service = 0
        sdk_names = set()
        for pkg, n_classes in packages.items():
            cat, sdk_name, sdk_cat, fw = classify_cached(pkg, app_id, catalog, cache)
            counts[cat] += 1
            assign_n[(pkg, cat, sdk_name, sdk_cat, fw)] += 1
            if cat == "sdk":
                sdk_rows.append({
                    "sha256": sha,
                    "package": pkg,
                    "sdk_name": sdk_name,
                    "sdk_category": sdk_cat,
                    "n_classes": n_classes,
                })
                if sdk_name:
                    sdk_names.add(sdk_name)
                if sdk_cat in cfg.SERVICE_SDK_CATEGORIES:
                    n_service += 1
            elif cat == "unattributed_third_party":
                una_rows.append({
                    "sha256": sha,
                    "package": pkg,
                    "n_classes": n_classes,
                })

        total = sum(counts.values()) if packages else 0
        n_sdk = counts["sdk"]
        n_una = counts["unattributed_third_party"]
        n_tool = counts["toolchain"]
        n_fw = counts["framework"]

        fw_detected, _fw_ev = frameworks_detected(list(packages.keys()), native_libs, cfg)

        hosts_all = set()
        hosts_sdk = set()
        hosts_fp = set()
        for h in obj.get("hosts") or []:
            host = (h.get("host") or "").lower().rstrip(".")
            if host_denied(host):
                continue
            caller = h.get("caller_package") or ""
            cat, sdk_name, sdk_cat, fw = classify_cached(caller, app_id, catalog, cache)
            ip_lit = h.get("ip_literal")
            if ip_lit is None:
                ip_lit = h.get("is_ip_literal")
            host_rows.append({
                "sha256": sha,
                "host": host,
                "caller_package": caller,
                "attribution": cat,
                "sdk_name": sdk_name,
                "ip_literal": ip_lit,
            })
            hosts_all.add(host)
            if cat == "sdk":
                hosts_sdk.add(host)
            if cat == "first_party":
                hosts_fp.add(host)

        hits_by = {c: 0 for c in CATS}
        dist_by = {c: set() for c in CATS}
        api_hits_total = 0
        api_hits_sdk = 0
        apis_all = set()
        apis_sdk = set()
        calls_path = os.path.join(cfg.RAW_CALLS_DIR, sha + ".csv.gz")
        if not os.path.exists(calls_path):
            err_rows.append({
                "sha256": sha,
                "section": "raw_calls",
                "exception": "FileNotFoundError",
                "message": "missing %s" % calls_path,
            })
        else:
            try:
                call_rows = load_raw_calls(calls_path)
            except Exception as e:
                err_rows.append({
                    "sha256": sha,
                    "section": "raw_calls",
                    "exception": type(e).__name__,
                    "message": str(e),
                })
                call_rows = None
            if call_rows is not None:
                for cr in call_rows:
                    key = (cr["target_class"], cr["target_method"])
                    perms = api_map.get(key)
                    if perms is None:
                        continue
                    caller = cr["caller_package"] or ""
                    cat, sdk_name, sdk_cat, fw = classify_cached(caller, app_id, catalog, cache)
                    n = cr["n_callsites"]
                    api_hits_total += n
                    hits_by[cat] += n
                    apis_all.add(key)
                    dist_by[cat].add(key)
                    if cat == "sdk":
                        api_hits_sdk += n
                        apis_sdk.add(key)
                    api_rows.append({
                        "sha256": sha,
                        "caller_package": caller,
                        "caller_attribution": cat,
                        "caller_sdk_name": sdk_name,
                        "api_class": cr["target_class"],
                        "api_method": cr["target_method"],
                        "permissions": perms,
                        "n_callsites": n,
                    })

        for c in obj.get("components") or []:
            name = c.get("name")
            pkg = package_of_class(name or "")
            cat, sdk_name, sdk_cat, fw = classify_cached(pkg, app_id, catalog, cache)
            rec = {"sha256": sha}
            rec.update({k: v for k, v in c.items() if k not in ("attribution", "sdk_name")})
            rec["attribution"] = cat
            rec["sdk_name"] = sdk_name
            rec["component_package"] = pkg
            rec["sdk_category"] = sdk_cat
            rec["framework_name"] = fw
            comp_rows.append(rec)

        for e in obj.get("errors") or []:
            err_rows.append({
                "sha256": sha,
                "section": e.get("section"),
                "exception": e.get("exception_class"),
                "message": e.get("message"),
            })

        row = {
            "sha256": sha,
            "package": obj.get("package"),
            "min_sdk": obj.get("min_sdk"),
            "target_sdk": obj.get("target_sdk"),
            "total_dex_bytes": obj.get("total_dex_bytes"),
            "classes_dex_bytes": obj.get("classes_dex_bytes"),
            "n_classes": obj.get("n_classes"),
            "n_methods_defined": obj.get("n_methods_defined"),
            "n_packages_total": total,
            "n_packages_framework": counts["framework"],
            "footprint_strict_pct": pct(n_sdk, total),
            "footprint_inclusive_pct": pct(n_sdk + n_una, total),
            "footprint_strict_nontoolchain_pct": pct(n_sdk, total - n_tool - n_fw),
            "footprint_service_pct": pct(n_service, total),
            "n_sdk_distinct": len(sdk_names),
            "api_hits_total": api_hits_total,
            "api_hits_sdk": api_hits_sdk,
            "api_distinct_overall": len(apis_all),
            "api_distinct_sdk": len(apis_sdk),
            "hosts_distinct_all": len(hosts_all),
            "hosts_distinct_sdk": len(hosts_sdk),
            "hosts_distinct_first_party": len(hosts_fp),
            "debuggable_explicit": obj.get("debuggable_explicit"),
            "allowBackup_explicit": obj.get("allowBackup_explicit"),
            "usesCleartextTraffic_explicit": obj.get("usesCleartextTraffic_explicit"),
            "networkSecurityConfig": obj.get("networkSecurityConfig"),
            "nsc_parsed": obj.get("nsc_parsed"),
            "nsc_error": obj.get("nsc_error"),
            "nsc_cleartextTrafficPermitted_true": obj.get("nsc_cleartextTrafficPermitted_true"),
            "nsc_resolve_call": obj.get("nsc_resolve_call"),
            "n_urls_unparseable": obj.get("n_urls_unparseable"),
            "n_call_rows": obj.get("n_call_rows"),
            "elapsed_seconds": obj.get("elapsed_seconds"),
            "python_version": obj.get("python_version"),
            "androguard_version": obj.get("androguard_version"),
            "api_map_filename": api_map_filename,
            "n_errors": len(obj.get("errors") or []),
            "frameworks_detected": join_fw(fw_detected),
            "n_native_libs": len(native_libs),
            "n_dex_files": len(obj.get("dex_files") or []),
            "ns_fallback_manifest_count": ns_fallback_manifest_count,
        }
        for cat in CATS:
            row["n_packages_" + cat] = counts[cat]
            row["api_hits_" + cat] = hits_by[cat]
            row["api_distinct_" + cat] = len(dist_by[cat])
        apk_rows.append(row)

    for path in sorted(error_files):
        obj = load_json(path)
        sha = str(obj.get("sha256", os.path.basename(path).split(".")[0])).upper()
        apk_rows.append({
            "sha256": sha,
            "elapsed_seconds": obj.get("elapsed_seconds"),
            "n_errors": 1,
            "frameworks_detected": "",
        })
        err_rows.append({
            "sha256": sha,
            "section": "AnalyzeAPK" if obj.get("exception_class") else "whole_apk",
            "exception": obj.get("exception_class") or obj.get("error"),
            "message": obj.get("message") if obj.get("message") is not None else json.dumps(obj),
        })

    apk_df = pd.DataFrame(apk_rows)
    keep_sample = ["sha256", "stratum", "year", "size_q", "apk_size", "dex_size", "role", "draw_rank"]
    keep_sample = [c for c in keep_sample if c in sample.columns]
    apk_df = apk_df.merge(sample[keep_sample], on="sha256", how="left")
    apk_df.to_csv(os.path.join(cfg.RESULTS_V2, "apk_level.csv"), index=False)

    def write_rows(name, rows, columns):
        df = pd.DataFrame(rows, columns=columns)
        df.to_csv(os.path.join(cfg.RESULTS_V2, name), index=False)

    write_rows(
        "sdk_packages_long.csv",
        sdk_rows,
        ["sha256", "package", "sdk_name", "sdk_category", "n_classes"],
    )
    write_rows(
        "api_hits_long.csv",
        api_rows,
        [
            "sha256", "caller_package", "caller_attribution", "caller_sdk_name",
            "api_class", "api_method", "permissions", "n_callsites",
        ],
    )
    write_rows(
        "hosts_long.csv",
        host_rows,
        ["sha256", "host", "caller_package", "attribution", "sdk_name", "ip_literal"],
    )
    write_rows(
        "components_long.csv",
        comp_rows,
        [
            "sha256", "type", "name", "exported_explicit", "has_intent_filter",
            "permission", "readPermission", "writePermission", "is_launcher",
            "attribution", "sdk_name", "component_package", "sdk_category",
            "framework_name",
        ],
    )
    write_rows(
        "errors_long.csv",
        err_rows,
        ["sha256", "section", "exception", "message"],
    )

    una = pd.DataFrame(una_rows)
    if len(una) == 0:
        roots = pd.DataFrame(columns=["root", "n_apks_containing", "total_classes", "example_packages"])
    else:
        una["root"] = una["package"].map(unattrib_root)
        g = una.groupby("root", dropna=False)
        roots = g.agg(
            n_apks_containing=("sha256", "nunique"),
            total_classes=("n_classes", "sum"),
        ).reset_index()
        examples = g["package"].apply(lambda s: "|".join(list(dict.fromkeys(s))[:5]))
        roots = roots.merge(examples.rename("example_packages"), on="root")
        roots = roots.sort_values(["n_apks_containing", "total_classes"], ascending=False)
    roots.to_csv(os.path.join(cfg.RESULTS_V2, "unattributed_roots.csv"), index=False)

    assign_rows = []
    for (pkg, cat, sdk_name, sdk_cat, fw), n in sorted(assign_n.items(), key=lambda x: (-x[1], x[0][0] or "")):
        assign_rows.append({
            "package": pkg,
            "category": cat,
            "sdk_name": sdk_name,
            "sdk_category": sdk_cat,
            "framework_name": fw,
            "n_apks": n,
        })
    pd.DataFrame(assign_rows).to_csv(os.path.join(cfg.RESULTS_V2, "package_assignments.csv"), index=False)

    print("apk_level_rows", len(apk_df))
    print("sdk_packages_rows", len(sdk_rows))
    print("api_hits_rows", len(api_rows))
    print("hosts_rows", len(host_rows))
    print("components_rows", len(comp_rows))
    print("unattributed_roots_rows", len(roots))
    print("errors_rows", len(err_rows))
    print("package_assignments_rows", len(assign_rows))
    print("api_map_filename", api_map_filename)


if __name__ == "__main__":
    main()
