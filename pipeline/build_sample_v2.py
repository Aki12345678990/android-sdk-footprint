import hashlib
import json
import os
import shutil
import sys
from datetime import datetime

import pandas as pd
from scipy.stats import spearmanr

LATEST_CSV = r"E:\AndroZoo\metadata\latest.csv"
LATEST_GZ = r"E:\AndroZoo\metadata\latest.csv.gz"
APK_DIR = r"E:\AndroZoo\apks"
OUT_SAMPLE = r"E:\AndroZoo\metadata\sample_v2.csv"
OUT_FLOW = r"E:\AndroZoo\metadata\sample_v2_flow.json"
OUT_PROV = r"E:\AndroZoo\metadata\frame_provenance.json"
USECOLS = [
    "sha256",
    "pkg_name",
    "vercode",
    "vt_detection",
    "vt_scan_date",
    "markets",
    "added",
    "apk_size",
    "dex_size",
]
CHUNKSIZE = 1_000_000
BLOCK = 8 * 1024 * 1024
START = pd.Timestamp("2022-01-01 00:00:00")
END = pd.Timestamp("2024-12-31 23:59:59.999999")
STRATA_ORDER = [f"{y}_Q{q}" for y in (2022, 2023, 2024) for q in (1, 2, 3, 4, 5)]
SAMPLE_COLS = [
    "sha256",
    "pkg_name",
    "vercode",
    "vt_detection",
    "vt_scan_date",
    "added",
    "apk_size",
    "dex_size",
    "year",
    "size_q",
    "stratum",
    "draw_rank",
    "role",
    "already_on_disk",
]


def sha256_file(path, block_size=BLOCK):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(block_size)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def apk_on_disk(sha256):
    return os.path.exists(os.path.join(APK_DIR, f"{sha256}.apk"))


def main():
    run_ts = datetime.now().astimezone().isoformat()

    gz_stat = os.stat(LATEST_GZ)
    provenance = {
        "filename": os.path.basename(LATEST_GZ),
        "sha256": sha256_file(LATEST_GZ),
        "size_bytes": gz_stat.st_size,
        "last_modified": datetime.fromtimestamp(gz_stat.st_mtime).astimezone().isoformat(),
        "script_run_timestamp": run_ts,
        "python_version": sys.version,
        "pandas_version": pd.__version__,
    }
    with open(OUT_PROV, "w", encoding="utf-8") as f:
        json.dump(provenance, f, indent=2)
        f.write("\n")

    n_after_play = 0
    n_after_vt0 = 0
    n_after_added_window = 0
    n_after_size_positive = 0
    parts = []
    chunk_i = 0

    reader = pd.read_csv(
        LATEST_CSV,
        usecols=USECOLS,
        chunksize=CHUNKSIZE,
        low_memory=False,
    )
    for chunk in reader:
        chunk_i += 1
        play = chunk["markets"].astype(str).str.contains("play.google.com", na=False)
        n_after_play += int(play.sum())
        d = chunk.loc[play].copy()
        if len(d) == 0:
            print(f"chunk {chunk_i}: n={len(chunk)} play=0", flush=True)
            continue

        vt = pd.to_numeric(d["vt_detection"], errors="coerce")
        vt0 = vt == 0
        n_after_vt0 += int(vt0.sum())
        d = d.loc[vt0].copy()
        if len(d) == 0:
            print(f"chunk {chunk_i}: n={len(chunk)} after_vt0=0", flush=True)
            continue

        added_dt = pd.to_datetime(d["added"], errors="coerce")
        in_window = (added_dt >= START) & (added_dt <= END)
        n_after_added_window += int(in_window.sum())
        d = d.loc[in_window].copy()
        if len(d) == 0:
            print(f"chunk {chunk_i}: n={len(chunk)} after_added=0", flush=True)
            continue

        apk_size = pd.to_numeric(d["apk_size"], errors="coerce")
        dex_size = pd.to_numeric(d["dex_size"], errors="coerce")
        size_ok = (apk_size > 0) & (dex_size > 0)
        n_after_size_positive += int(size_ok.sum())
        d = d.loc[size_ok].copy()
        if len(d) == 0:
            print(f"chunk {chunk_i}: n={len(chunk)} after_size=0", flush=True)
            continue

        parts.append(d)
        print(
            f"chunk {chunk_i}: n={len(chunk)} kept={len(d)} "
            f"cum_play={n_after_play} cum_vt0={n_after_vt0} "
            f"cum_added={n_after_added_window} cum_size={n_after_size_positive}",
            flush=True,
        )

    if parts:
        frame = pd.concat(parts, ignore_index=True)
    else:
        frame = pd.DataFrame(columns=USECOLS)

    frame["vercode_num"] = pd.to_numeric(frame["vercode"], errors="coerce")
    frame["added_dt"] = pd.to_datetime(frame["added"], errors="coerce")
    frame["apk_size"] = pd.to_numeric(frame["apk_size"], errors="coerce")
    frame["dex_size"] = pd.to_numeric(frame["dex_size"], errors="coerce")
    frame["sha256"] = frame["sha256"].astype(str)

    frame = frame.sort_values(
        by=["pkg_name", "vercode_num", "added_dt", "sha256"],
        ascending=[True, False, False, True],
        na_position="last",
        kind="mergesort",
    )
    dedup = frame.drop_duplicates(subset=["pkg_name"], keep="first").copy()
    n_after_dedup = len(dedup)

    size_q, apk_edges = pd.qcut(
        dedup["apk_size"],
        5,
        labels=["Q1", "Q2", "Q3", "Q4", "Q5"],
        retbins=True,
    )
    _, dex_edges_diag = pd.qcut(
        dedup["dex_size"],
        5,
        labels=["Q1", "Q2", "Q3", "Q4", "Q5"],
        retbins=True,
    )
    dedup["size_q"] = size_q
    dedup["year"] = dedup["added_dt"].dt.year.astype("int64")
    dedup["stratum"] = dedup["year"].astype(str) + "_" + dedup["size_q"].astype(str)

    pop = (
        dedup["stratum"]
        .value_counts(dropna=False)
        .reindex(STRATA_ORDER, fill_value=0)
        .astype(int)
    )
    population_per_stratum = {k: int(v) for k, v in pop.items()}

    sorted_dedup = dedup.sort_values(["stratum", "sha256"], ascending=True)
    shuffled = sorted_dedup.groupby("stratum", group_keys=False).sample(
        frac=1, random_state=42
    )
    shuffled = shuffled.copy()
    shuffled["draw_rank"] = shuffled.groupby("stratum").cumcount() + 1
    sampled = shuffled.loc[shuffled["draw_rank"] <= 114].copy()
    sampled["role"] = sampled["draw_rank"].apply(
        lambda r: "primary" if r <= 84 else "reserve"
    )
    sampled["already_on_disk"] = sampled["sha256"].map(apk_on_disk)

    out = sampled[SAMPLE_COLS].copy()
    out.to_csv(OUT_SAMPLE, index=False)

    primary = sampled[sampled["role"] == "primary"]
    reserve = sampled[sampled["role"] == "reserve"]
    primary_per_stratum = (
        primary["stratum"]
        .value_counts()
        .reindex(STRATA_ORDER, fill_value=0)
        .astype(int)
        .to_dict()
    )
    reserve_per_stratum = (
        reserve["stratum"]
        .value_counts()
        .reindex(STRATA_ORDER, fill_value=0)
        .astype(int)
        .to_dict()
    )
    primary_per_stratum = {k: int(v) for k, v in primary_per_stratum.items()}
    reserve_per_stratum = {k: int(v) for k, v in reserve_per_stratum.items()}
    design_weight = {k: (population_per_stratum[k] / 84.0) for k in STRATA_ORDER}

    flow = {
        "n_after_play": int(n_after_play),
        "n_after_vt0": int(n_after_vt0),
        "n_after_added_window": int(n_after_added_window),
        "n_after_size_positive": int(n_after_size_positive),
        "n_after_dedup": int(n_after_dedup),
        "apk_size_quintile_edges": [float(x) for x in apk_edges],
        "dex_size_quintile_edges_diagnostic": [float(x) for x in dex_edges_diag],
        "population_per_stratum": population_per_stratum,
        "primary_per_stratum": primary_per_stratum,
        "reserve_per_stratum": reserve_per_stratum,
        "design_weight_per_stratum": design_weight,
    }
    with open(OUT_FLOW, "w", encoding="utf-8") as f:
        json.dump(flow, f, indent=2)
        f.write("\n")

    prim_on = int(primary["already_on_disk"].sum())
    prim_dl = int((~primary["already_on_disk"]).sum())
    res_on = int(reserve["already_on_disk"].sum())
    res_dl = int((~reserve["already_on_disk"]).sum())
    prim_gb = float(primary.loc[~primary["already_on_disk"], "apk_size"].sum()) / (1024 ** 3)
    res_gb = float(reserve.loc[~reserve["already_on_disk"], "apk_size"].sum()) / (1024 ** 3)
    free_gb = shutil.disk_usage("E:\\").free / (1024 ** 3)
    rho, p = spearmanr(dedup["apk_size"], dedup["dex_size"])
    n_over_300 = int((dedup["apk_size"] > (300 * 1024 * 1024)).sum())

    print(json.dumps(flow, indent=2), flush=True)
    print(f"primary_already_on_disk = {prim_on}")
    print(f"primary_to_download = {prim_dl}")
    print(f"reserve_already_on_disk = {res_on}")
    print(f"reserve_to_download = {res_dl}")
    print(f"primary_not_on_disk_apk_size_gb = {prim_gb}")
    print(f"reserve_not_on_disk_apk_size_gb = {res_gb}")
    print(f"free_space_E_gb = {free_gb}")
    print(f"spearman_apk_size_dex_size_rho = {rho}")
    print(f"spearman_apk_size_dex_size_p = {p}")
    print(f"dedup_apk_size_gt_300mb = {n_over_300}")
    print(f"sample_n_rows = {len(out)}")
    print(f"wrote {OUT_SAMPLE}")
    print(f"wrote {OUT_FLOW}")
    print(f"wrote {OUT_PROV}")

    dex_vc = primary["dex_size"].value_counts()
    n_distinct_dex = int(primary["dex_size"].nunique())
    n_shared_dex_rows = int(primary["dex_size"].isin(dex_vc[dex_vc >= 2].index).sum())
    print(f"primary_distinct_dex_size_values = {n_distinct_dex}")
    print(f"primary_rows_with_shared_dex_size = {n_shared_dex_rows}")

    in_band = (dedup["dex_size"] >= 7_500_000) & (dedup["dex_size"] <= 9_000_000)
    print(f"dedup_fraction_dex_size_7_5mb_to_9mb = {float(in_band.mean())}")
    print(f"dedup_count_dex_size_7_5mb_to_9mb = {int(in_band.sum())}")
    print(f"dedup_n = {len(dedup)}")

    def prefix_n(name, n):
        parts = str(name).split(".")
        return ".".join(parts[:n])

    p2 = primary["pkg_name"].map(lambda x: prefix_n(x, 2))
    print(f"primary_distinct_dev_prefix_2 = {int(p2.nunique())}")
    print("primary_top15_dev_prefix_2:")
    print(p2.value_counts().head(15).to_string())

    p3 = primary["pkg_name"].map(lambda x: prefix_n(x, 3))
    print(f"primary_distinct_dev_prefix_3 = {int(p3.nunique())}")
    print("primary_top15_dev_prefix_3:")
    print(p3.value_counts().head(15).to_string())


if __name__ == "__main__":
    main()
