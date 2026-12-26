# Independent recomputation

`recompute_independent.py` was written on 26 December 2026, after the results were final. It is a new implementation of the check recorded in decision D-031. The code used for the original check on 31 October 2026 was not kept.

It was written against the statistical analysis plan and the published result files, uses only the Python standard library and shares no code with `pipeline/stats_v2.py`. The partial correlations come from the inverse of the Spearman correlation matrix, where the pipeline uses regression residuals. The intervals are percentile bootstrap intervals, where the pipeline uses BCa.

`recomputation_results.csv` is its output on the frozen dataset (SHA-256 `2a8f6a5d62d3172a09303b8e87810f357d1a292026d967fc9bf3ed0f4b88999b`). It holds aggregate values only. The dataset is not redistributed, so the script needs access to the original file.

It does not recompute the indicators from APKs, the Shapiro-Wilk tests, the sensitive API call-site counts or the attribution validation.

These files were added after `manifests/MANIFEST.sha256` was generated and are not listed there.

## Figure numbers

The figure files in `figures/` keep their pipeline names, which differ from the numbering in the paper.

| Paper | File in `figures/` |
|---|---|
| Fig. 1 | `fig1_validation_matrix` |
| Fig. 2 | `fig4_robustness` |

The other figure files were produced by the pipeline and are not in the paper.
