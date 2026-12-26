import csv
import hashlib
import json
import os
import sys
from collections import Counter

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_v2 as cfg
from classify_v2 import classify_package, load_catalog, package_of_class


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def dotted_class(raw):
    if raw is None:
        return ""
    name = str(raw)
    if name.startswith("L") and name.endswith(";"):
        name = name[1:-1]
    return name.replace("/", ".")


def example_classes_for_packages(apk_path, wanted):
    from androguard.core.bytecodes.apk import APK
    from androguard.core.bytecodes.dvm import DalvikVMFormat

    found = {pkg: [] for pkg in wanted}
    a = APK(apk_path)
    for dex_bytes in a.get_all_dex():
        dvm = DalvikVMFormat(dex_bytes)
        for cls in dvm.get_classes():
            dotted = dotted_class(cls.get_name())
            pkg = package_of_class(dotted)
            if pkg in found and len(found[pkg]) < 5:
                if dotted not in found[pkg]:
                    found[pkg].append(dotted)
        if all(len(v) >= 5 for v in found.values()):
            break
    return found


def main():
    analytic = pd.read_csv(os.path.join(cfg.RESULTS_V2, "analytic_sample.csv"))
    analytic["sha256"] = analytic["sha256"].astype(str).str.upper()
    included = analytic[analytic["included"].astype(str).isin(["True", "true", "1"])].copy()
    included["stratum"] = included["stratum"].astype(str)

    rng = np.random.default_rng(42)
    selected = []
    for stratum in sorted(included["stratum"].unique()):
        cands = np.array(sorted(included.loc[included["stratum"] == stratum, "sha256"]), dtype=object)
        selected.append(str(rng.choice(cands)))
    remaining = [s for s in sorted(included["sha256"]) if s not in set(selected)]
    extra = rng.choice(np.array(remaining, dtype=object), size=5, replace=False)
    for s in extra:
        selected.append(str(s))

    print("n_apks_selected =", len(selected))
    print("selection_order:")
    sha_to_stratum = dict(zip(included["sha256"], included["stratum"]))
    for i, sha in enumerate(selected, 1):
        print("  %s\t%s\t%s" % (i, sha, sha_to_stratum.get(sha)))

    catalog = load_catalog()
    val_dir = os.path.join(cfg.RESULTS_V2, "validation")
    os.makedirs(val_dir, exist_ok=True)

    blind_rows = []
    key_rows = []
    items_per_apk = []
    item_n = 0
    for sha in selected:
        raw_path = os.path.join(cfg.RAW_DIR, sha + ".json")
        obj = load_json(raw_path)
        app_id = obj.get("package") or ""
        packages = obj.get("packages") or {}
        eligible = []
        labels = {}
        for pkg, n_classes in packages.items():
            cat, sdk_name, sdk_cat, fw, _rule = classify_package(pkg, app_id, catalog, cfg)
            if cat == "toolchain":
                continue
            eligible.append(pkg)
            labels[pkg] = {
                "category": cat,
                "sdk_name": sdk_name,
                "sdk_category": sdk_cat,
                "framework_name": fw,
                "n_classes": int(n_classes),
            }
        eligible = sorted(eligible)
        if len(eligible) <= 10:
            drawn = eligible
        else:
            drawn = [str(x) for x in rng.choice(np.array(eligible, dtype=object), size=10, replace=False)]
        items_per_apk.append((sha, len(drawn)))
        apk_path = os.path.join(cfg.APK_DIR, sha + ".apk")
        try:
            examples = example_classes_for_packages(apk_path, set(drawn))
        except (OSError, ValueError, RuntimeError, IndexError, TypeError, KeyError) as e:
            print("example_classes_error", sha, type(e).__name__, str(e))
            examples = {pkg: [] for pkg in drawn}
        for pkg in drawn:
            item_n += 1
            item_id = "V%03d" % item_n
            lab = labels[pkg]
            blind_rows.append({
                "item_id": item_id,
                "sha256": sha,
                "applicationId": app_id,
                "apk_path": apk_path,
                "package": pkg,
                "n_classes_in_package": lab["n_classes"],
                "example_classes": "|".join(examples.get(pkg) or []),
                "human_label": "",
                "human_sdk_name": "",
                "human_notes": "",
            })
            key_rows.append({
                "item_id": item_id,
                "category": lab["category"],
                "sdk_name": lab["sdk_name"] if lab["sdk_name"] is not None else "",
                "sdk_category": lab["sdk_category"] if lab["sdk_category"] is not None else "",
                "framework_name": lab["framework_name"] if lab["framework_name"] is not None else "",
            })

    blind_path = os.path.join(val_dir, "validation_blind.csv")
    key_path = os.path.join(val_dir, "validation_key.csv")
    blind_cols = [
        "item_id", "sha256", "applicationId", "apk_path", "package",
        "n_classes_in_package", "example_classes",
        "human_label", "human_sdk_name", "human_notes",
    ]
    key_cols = ["item_id", "category", "sdk_name", "sdk_category", "framework_name"]
    with open(blind_path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=blind_cols)
        w.writeheader()
        w.writerows(blind_rows)
    with open(key_path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=key_cols)
        w.writeheader()
        w.writerows(key_rows)

    forbidden = {"category", "sdk_name", "sdk_category", "framework_name"}
    with open(blind_path, "r", encoding="utf-8", newline="") as f:
        hdr = next(csv.reader(f))
    leaked = [c for c in hdr if c in forbidden]
    print("blind_columns =", hdr)
    print("blind_forbidden_leaks =", leaked)
    print("n_items =", len(blind_rows))
    print("items_per_apk:")
    for sha, n in items_per_apk:
        print("  %s\t%s" % (sha, n))
    cat_counts = Counter(r["category"] for r in key_rows)
    print("items_per_pipeline_category:")
    for cat, n in sorted(cat_counts.items()):
        print("  %s\t%s" % (cat, n))

    key_hash = file_sha256(key_path)
    freeze_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "docs", "catalog_freeze.json")
    freeze_path = os.path.normpath(freeze_path)
    with open(freeze_path, "r", encoding="utf-8") as f:
        freeze = json.load(f)
    freeze["validation_key_sha256"] = key_hash
    with open(freeze_path, "w", encoding="utf-8") as f:
        json.dump(freeze, f, indent=2)
        f.write("\n")
    print("validation_key_sha256 =", key_hash)
    print("wrote", blind_path)
    print("wrote", key_path)


if __name__ == "__main__":
    main()
