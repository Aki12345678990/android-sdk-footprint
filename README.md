# Third-Party SDK Footprint and the Static Attack Surface of Android Applications: A Size-Adjusted, Pre-Registered Measurement Study

Akilesh Nairy  
MSc Cyber Security, UWE Bristol

This repository is a copy of the v2 research pipeline and frozen artefacts for the study above. The withdrawn v1 pipeline (1,999 APKs) is not included.

APKs and per-app results are not redistributed.

## Folder structure

- `pipeline/` — v2 sampling, download, extraction, classification, indicator and statistics scripts, plus `sdk_catalog.csv` used by `classify_v2.py`.
- `tests/` — unit tests: `test_classify.py`, `test_indicators_v2.py`, `test_stats_v2.py`.
- `definitions/` — frozen definitions, including the SDK catalogue, the dangerous-permission list, the sensitive API map, the statistical analysis plan, `catalog_freeze.json`, and the pinned Public Suffix List.
- `decision_log/` — `decision_log.md` (D-001 to D-035).
- `figures/` — `figures_v2.py` and the published figure files.
- `results/` — aggregate statistics only.
- `manifests/` — SHA-256 freeze and manifest files, and `apk_sha256.txt`.
- `requirements.txt` — pinned Python packages from the original analyser tree.
- `manifests/MANIFEST.sha256` — SHA-256 of every file in this repository except itself.

`definitions/sdk_catalog.csv` and `pipeline/sdk_catalog.csv` are byte-identical copies of the frozen catalogue.

## Software recorded in the source files

- Python 3.12.10 is recorded in `manifests/figures_manifest.json` (`python_version`) and in the original sampling provenance file.
- Androguard 3.3.5 is pinned in `requirements.txt`.
- apktool 2.12.1 is named in `pipeline/extract_nsc_v2.py` (`apktool_2.12.1.jar`) and in `manifests/supp2_freeze.json`.

Other packages pinned in `requirements.txt`: pandas 2.2.2, tqdm 4.66.4, scipy 1.13.1, numpy 1.26.4, openpyxl 3.1.4, requests 2.32.3, matplotlib 3.9.2.

No Dockerfile or lock file was present in the source tree.

## Original layout and paths

The scripts are byte-identical copies of the files that ran on the research machine. They still contain the original paths, including `E:\AndroZoo`, `analyzer\results_v2`, and `analyzer\definitions`. `pipeline/config_v2.py` uses `ANDROZOO_ROOT` if that environment variable is set, otherwise `E:\AndroZoo`. `pipeline/indicators_v2.py` reads definitions from a `definitions` directory beside the original analyser root. The unit tests import modules from the same directory as the test file.

This published folder layout is an archival arrangement. It is not a drop-in replacement for the original `E:\AndroZoo\analyzer` tree.

## Run order taken from the scripts

The scripts do not include a single v2 driver. The order below follows the inputs and outputs named in the scripts.

1. `pipeline/build_sample_v2.py` — builds the stratified sample from the AndroZoo metadata CSV.
2. `pipeline/download_v2.py` — downloads APKs listed in the sample CSV. The AndroZoo API key is read from the environment variable `ANDROZOO_API_KEY`.
3. `pipeline/run_extract_v2.py` — runs `pipeline/extract_v2.py` for each sample SHA-256.
4. `pipeline/manifest_v2b.py` — parses manifests for APKs that have raw extraction JSON.
5. `pipeline/aggregate_v2.py` — classifies packages and writes aggregate extraction tables. The default `--api-map` is `pipeline/sensitive_api_map_SEED_TEST.csv`. The frozen 242-row map is `definitions/sensitive_api_map_v1.csv`.
6. `pipeline/build_analytic_sample.py` — applies the inclusion rule and writes the analytic sample.
7. `pipeline/build_validation_set.py` — builds the attribution validation set.
8. `pipeline/extract_supp_v2.py` — extracts supplementary manifest facts for included APKs.
9. `pipeline/extract_nsc_v2.py` — recovers network security config XML with apktool 2.12.1.
10. `pipeline/indicators_v2.py` — computes indicators from the frozen definitions.
11. `pipeline/compute_supp_v2.py` — computes supplementary indicator rows, including `N_audited`.
12. `pipeline/stats_v2.py` — builds the analysis dataset and writes the aggregate statistics.
13. `figures/figures_v2.py` — writes the paper figures from frozen outputs.

Unit tests:

- `tests/test_classify.py`
- `tests/test_indicators_v2.py`
- `tests/test_stats_v2.py`

The independent recomputation described in decision D-031 is recorded in the decision log. The separately written recomputation code was not found in the source tree.

## Obtaining the APKs from AndroZoo

The 1,260 included APK SHA-256 hashes are listed in `manifests/apk_sha256.txt`, one hash per line.

`pipeline/download_v2.py` requests each APK from `https://androzoo.uni.lu/api/download` with query parameters `apikey` and `sha256`. Use your own AndroZoo API key. Set `ANDROZOO_API_KEY` in the environment. Do not put the key in this repository.

The download script reads SHA-256 values from the original sample CSV, not from `manifests/apk_sha256.txt`. `manifests/apk_sha256.txt` is the published list of included hashes.

After download, `download_v2.py` checks each file's SHA-256 against the requested hash.

## What is not in this repository

- APK, DEX and extracted app files
- AndroZoo, VirusTotal or other API keys
- `results_v2/stats/analysis_dataset.csv` (SHA-256 `2a8f6a5d62d3172a09303b8e87810f357d1a292026d967fc9bf3ed0f4b88999b`)
- per-app result tables
- validation item sheets
- `figures/fig5_data.csv` from the original figure output, because it contains 1,260 per-app `obfuscation_share` and `D` values

The SHA-256 of `analysis_dataset.csv` is recorded in `manifests/MANIFEST.sha256`. The dataset itself is not redistributed.
