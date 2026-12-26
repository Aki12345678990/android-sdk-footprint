import argparse
import csv
import hashlib
import os
import re
import sys
import threading
import time
from datetime import datetime
from urllib.parse import urlparse

import pandas as pd
import requests
from tqdm import tqdm

SAMPLE_CSV = r"E:\AndroZoo\metadata\sample_v2.csv"
APK_DIR = r"E:\AndroZoo\apks"
LOG_CSV = r"E:\AndroZoo\metadata\download_v2_log.csv"
DOWNLOAD_URL = "https://androzoo.uni.lu/api/download"
LOG_FIELDS = [
    "sha256",
    "role",
    "stratum",
    "draw_rank",
    "status",
    "http_status",
    "bytes",
    "attempts",
    "error",
    "timestamp_iso",
]
BACKOFFS = [5, 15, 45]
CHUNK = 1024 * 1024
LOG_LOCK = threading.Lock()


def sanitize_error(exc):
    msg = f"{type(exc).__name__}: {exc}"
    key = os.environ.get("ANDROZOO_API_KEY")
    if key:
        msg = msg.replace(key, "<redacted>")
    msg = re.sub(r"https?://\S+", "<url>", msg)
    parsed = urlparse(DOWNLOAD_URL)
    if parsed.netloc:
        msg = msg.replace(parsed.netloc, "<host>")
    return msg


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest().upper()


def append_log(row):
    row = dict(row)
    row["timestamp_iso"] = datetime.now().astimezone().isoformat()
    with LOG_LOCK:
        write_header = not os.path.exists(LOG_CSV)
        with open(LOG_CSV, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=LOG_FIELDS)
            if write_header:
                writer.writeheader()
            writer.writerow({k: row.get(k, "") for k in LOG_FIELDS})


def ordered_rows(limit):
    df = pd.read_csv(SAMPLE_CSV)
    df["role"] = df["role"].astype(str)
    df["stratum"] = df["stratum"].astype(str)
    df["draw_rank"] = pd.to_numeric(df["draw_rank"], errors="coerce")
    df["sha256"] = df["sha256"].astype(str).str.upper()
    role_order = pd.Categorical(df["role"], categories=["primary", "reserve"], ordered=True)
    df = df.assign(_role_ord=role_order)
    df = df.sort_values(["_role_ord", "stratum", "draw_rank"], ascending=True, kind="mergesort")
    if limit is not None:
        df = df.head(int(limit))
    return df


def download_one(sha256, api_key):
    target = os.path.join(APK_DIR, f"{sha256}.apk")
    part = target + ".part"
    last_http = ""
    last_error = ""
    bytes_written = 0
    attempts = 0
    for attempt in range(1, 4):
        attempts = attempt
        try:
            with requests.get(
                DOWNLOAD_URL,
                params={"apikey": api_key, "sha256": sha256},
                stream=True,
                timeout=(30, 300),
            ) as r:
                last_http = r.status_code
                if r.status_code != 200:
                    last_error = f"HTTP {r.status_code}"
                    if attempt < 3:
                        time.sleep(BACKOFFS[attempt - 1])
                    continue
                h = hashlib.sha256()
                bytes_written = 0
                with open(part, "wb") as f:
                    for chunk in r.iter_content(CHUNK):
                        if not chunk:
                            continue
                        h.update(chunk)
                        f.write(chunk)
                        bytes_written += len(chunk)
            got = h.hexdigest().upper()
            if got == sha256:
                os.replace(part, target)
                return "ok", last_http, bytes_written, attempts, ""
            if os.path.exists(part):
                os.remove(part)
            return "hash_mismatch", last_http, bytes_written, attempts, ""
        except (requests.RequestException, OSError) as e:
            last_error = sanitize_error(e)
            if os.path.exists(part):
                try:
                    os.remove(part)
                except OSError as e2:
                    last_error = sanitize_error(e2)
            if attempt < 3:
                time.sleep(BACKOFFS[attempt - 1])
    return "failed", last_http, bytes_written, attempts, last_error


def process_row(row, api_key):
    sha256 = str(row["sha256"]).upper()
    target = os.path.join(APK_DIR, f"{sha256}.apk")
    base = {
        "sha256": sha256,
        "role": row["role"],
        "stratum": row["stratum"],
        "draw_rank": row["draw_rank"],
        "status": "",
        "http_status": "",
        "bytes": 0,
        "attempts": 0,
        "error": "",
    }
    if os.path.exists(target):
        try:
            digest = file_sha256(target)
            size = os.path.getsize(target)
        except OSError as e:
            base["status"] = "failed"
            base["error"] = sanitize_error(e)
            append_log(base)
            return base
        base["bytes"] = size
        if digest == sha256:
            base["status"] = "skipped_verified"
        else:
            base["status"] = "existing_hash_mismatch"
        append_log(base)
        return base

    status, http_status, nbytes, attempts, error = download_one(sha256, api_key)
    base["status"] = status
    base["http_status"] = http_status
    base["bytes"] = nbytes
    base["attempts"] = attempts
    base["error"] = error
    append_log(base)
    return base


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()

    api_key = os.environ["ANDROZOO_API_KEY"]
    os.makedirs(APK_DIR, exist_ok=True)
    df = ordered_rows(args.limit)
    rows = df.to_dict(orient="records")

    t0 = time.time()
    results = []
    from concurrent.futures import ThreadPoolExecutor, as_completed

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = [ex.submit(process_row, row, api_key) for row in rows]
        pbar = tqdm(total=len(futures), desc="download_v2", unit="apk")
        for fut in as_completed(futures):
            results.append(fut.result())
            pbar.update(1)
        pbar.close()

    elapsed = time.time() - t0
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    downloaded = sum(r["bytes"] for r in results if r["status"] == "ok")
    print("counts_by_status =", counts)
    print("total_gb_downloaded =", downloaded / (1024 ** 3))
    print("elapsed_s =", elapsed)
    print("n_processed =", len(results))


if __name__ == "__main__":
    main()
