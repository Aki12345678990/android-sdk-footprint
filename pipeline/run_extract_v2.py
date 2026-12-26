import argparse
import csv
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import pandas as pd
from tqdm import tqdm

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config_v2 import APK_DIR, EXTRACT_LOG, RAW_CALLS_DIR, RAW_DIR, RESULTS_V2, SAMPLE_CSV

LOG_FIELDS = ["sha256", "role", "stratum", "status", "elapsed_s", "timestamp_iso"]
LOG_LOCK = threading.Lock()
LOCK_PATH = os.path.join(RESULTS_V2, ".extract.lock")


def ensure_dirs():
    os.makedirs(RESULTS_V2, exist_ok=True)
    os.makedirs(RAW_DIR, exist_ok=True)
    os.makedirs(RAW_CALLS_DIR, exist_ok=True)


def append_log(row):
    row = dict(row)
    row["timestamp_iso"] = datetime.now().astimezone().isoformat()
    with LOG_LOCK:
        write_header = not os.path.exists(EXTRACT_LOG)
        with open(EXTRACT_LOG, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=LOG_FIELDS)
            if write_header:
                writer.writeheader()
            writer.writerow({k: row.get(k, "") for k in LOG_FIELDS})


def ordered_sample(role="all"):
    df = pd.read_csv(SAMPLE_CSV)
    df["sha256"] = df["sha256"].astype(str).str.upper()
    df["role"] = df["role"].astype(str)
    df["stratum"] = df["stratum"].astype(str)
    df["draw_rank"] = pd.to_numeric(df["draw_rank"], errors="coerce")
    if role != "all":
        df = df[df["role"] == role].copy()
    role_ord = pd.Categorical(df["role"], categories=["primary", "reserve"], ordered=True)
    df = df.assign(_role_ord=role_ord)
    return df.sort_values(["_role_ord", "stratum", "draw_rank"], ascending=True, kind="mergesort")


def lock_contents():
    with open(LOCK_PATH, "r", encoding="utf-8") as f:
        return f.read()


def acquire_lock():
    try:
        fd = os.open(LOCK_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        print(lock_contents(), end="")
        sys.exit(2)
    try:
        payload = "pid=%s\ntimestamp=%s\n" % (
            os.getpid(),
            datetime.now().astimezone().isoformat(),
        )
        os.write(fd, payload.encode("utf-8"))
    finally:
        os.close(fd)


def release_lock():
    os.remove(LOCK_PATH)


def force_unlock():
    os.remove(LOCK_PATH)
    print("removed", LOCK_PATH)


def write_timeout_error(sha256, timeout):
    path = os.path.join(RAW_DIR, sha256 + ".error.json")
    tmp = path + ".tmp"
    payload = {
        "sha256": sha256,
        "error": "timeout",
        "timeout": timeout,
    }
    with open(tmp, "w", encoding="utf-8") as f:
        import json
        json.dump(payload, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def process_one(row, timeout, python_exe, extract_py):
    sha = str(row["sha256"]).upper()
    meta = {
        "sha256": sha,
        "role": row.get("role", ""),
        "stratum": row.get("stratum", ""),
        "status": "",
        "elapsed_s": "",
    }
    done_json = os.path.join(RAW_DIR, sha + ".json")
    done_err = os.path.join(RAW_DIR, sha + ".error.json")
    done_calls = os.path.join(RAW_CALLS_DIR, sha + ".csv.gz")
    if os.path.exists(done_err) or (os.path.exists(done_json) and os.path.exists(done_calls)):
        meta["status"] = "skipped_done"
        append_log(meta)
        return meta
    apk_path = os.path.join(APK_DIR, sha + ".apk")
    if not os.path.exists(apk_path):
        meta["status"] = "apk_missing"
        append_log(meta)
        return meta
    t0 = time.time()
    try:
        proc = subprocess.run(
            [python_exe, extract_py, "--sha", sha],
            timeout=timeout,
        )
        elapsed = time.time() - t0
        meta["elapsed_s"] = elapsed
        if proc.returncode == 0 and os.path.exists(done_json) and os.path.exists(done_calls):
            meta["status"] = "ok"
        else:
            meta["status"] = "error"
    except subprocess.TimeoutExpired:
        elapsed = time.time() - t0
        meta["elapsed_s"] = elapsed
        meta["status"] = "timeout"
        write_timeout_error(sha, timeout)
    append_log(meta)
    return meta


def run(args):
    df = ordered_sample(args.role)
    if args.pilot:
        df = df[(df["role"] == "primary") & (df["draw_rank"] <= 4)]
        rows = df.to_dict(orient="records")
    elif args.shas:
        wanted = [s.strip().upper() for s in args.shas.split(",") if s.strip()]
        by_sha = {r["sha256"]: r for r in df.to_dict(orient="records")}
        rows = []
        for sha in wanted:
            if sha in by_sha:
                rows.append(by_sha[sha])
            else:
                rows.append({"sha256": sha, "role": "", "stratum": ""})
    else:
        rows = df.to_dict(orient="records")
        if args.limit is not None:
            rows = rows[: int(args.limit)]
    print("n_selected =", len(rows), flush=True)

    extract_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "extract_v2.py")
    python_exe = sys.executable

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [
            ex.submit(process_one, row, args.timeout, python_exe, extract_py)
            for row in rows
        ]
        pbar = tqdm(total=len(futs), desc="extract_v2", unit="apk")
        for fut in as_completed(futs):
            results.append(fut.result())
            pbar.update(1)
        pbar.close()

    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("counts_by_status =", counts)
    print("n_processed =", len(results))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=2400)
    parser.add_argument("--shas", type=str, default=None)
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument(
        "--role",
        choices=["primary", "reserve", "all"],
        default="all",
    )
    parser.add_argument(
        "--force-unlock",
        action="store_true",
        help="delete a stale lock file and exit",
    )
    args = parser.parse_args()

    if args.force_unlock:
        force_unlock()
        return

    ensure_dirs()
    held = False
    try:
        acquire_lock()
        held = True
        run(args)
    except KeyboardInterrupt:
        raise
    finally:
        if held:
            release_lock()


if __name__ == "__main__":
    main()
