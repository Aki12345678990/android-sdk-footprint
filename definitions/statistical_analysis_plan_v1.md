# Statistical Analysis Plan (v1, for freezing as D-029)

Status: to be frozen before any association between SDK footprint (D) and any outcome indicator is computed. Indicator values exist (`results_v2/indicators/indicators_v2.csv`, frozen 2026-10-30 17:26 UTC); only per-indicator summaries have been inspected.

## 1. Data

- Unit of analysis: application. n = 1,260 (analytic sample, D-019).
- Exposure: D = `footprint_strict_pct` (Lock 5.2, D-011).
- Outcomes: R_-D (D-025); P (D-023); A (D-026); N (D-027); M_sdk = M_exp_sdk (Section 2).
- Covariates for size adjustment: number of defined methods (`n_methods_defined`) and APK file size in bytes. Both enter as ranks, so monotone transformations such as logarithms do not change results.
- Stratum: the 15 sampling strata (year × size quintile).

## 2. Clarification of the M outcome (revises the primary designation in D-024)

The approved proposal defines M as misconfigurations "attributable to SDK components". The association test for M therefore uses M_exp_sdk. M_exp (all components) is reported as secondary. M_flags is application-level and cannot be attributed to SDKs; it is analysed descriptively and as an exploratory association only. This revision is made before any association involving M was computed; only the marginal distributions of M_exp and M_exp_sdk had been seen.

P remains application-level (D-023): manifest merging removes the origin of permission declarations, so the proposal's SDK-attributed P cannot be measured. This is reported as a deviation.

## 3. Hypotheses

Association hypotheses (two-sided; ρ_p denotes the size-adjusted partial Spearman correlation):

| ID | Null hypothesis | Role |
|---|---|---|
| H01 | ρ_p(D, R_-D) = 0 | Primary |
| H02 | ρ_p(D, P) = 0 | Secondary |
| H03 | ρ_p(D, A) = 0 | Secondary |
| H04 | ρ_p(D, N) = 0 | Secondary |
| H06 | ρ_p(D, M_sdk) = 0 | Secondary |

Construct validity of the composite (H05 / H15; Section 6).

## 4. Primary statistic

Partial Spearman correlation between D and the outcome, controlling for the two size covariates:
1. Rank every variable (average ranks for ties).
2. Regress the ranks of D and of the outcome separately on the ranks of both covariates by ordinary least squares.
3. ρ_p is the Pearson correlation of the two residual vectors.
4. Test: t = ρ_p·√((n − 2 − k)/(1 − ρ_p²)) with df = n − 2 − k, k = 2.

The unadjusted Spearman correlation ρ(D, outcome) is reported alongside every ρ_p as the direct descriptive answer to the research question. Inference is based on ρ_p because the original study's footprint measure was confounded with application size.

Size adjustment can remove part of a genuine effect if SDK inclusion itself increases code size. This is reported as a limitation; the unadjusted ρ bounds the effect from the other side.

## 5. Inference settings

- Multiple comparisons: Bonferroni over the five association hypotheses (H01 to H04, H06), as committed in the proposal. Each test is significant if p < 0.01.
- Confidence intervals: bootstrap over applications, 10,000 resamples, seed 42, BCa method (`scipy.stats.bootstrap`, paired). If BCa fails for a statistic, the percentile method is used and the fallback is reported. Each ρ_p is reported with a 99% interval (Bonferroni-consistent) and a 95% interval.
- Effect size: ρ_p itself. Interpretation thresholds (Cohen, 1988): |ρ| ≥ 0.10 small, ≥ 0.30 medium, ≥ 0.50 large. A statistically significant ρ_p below 0.10 in absolute value is reported as negligible in practical terms. With n = 1,260, very small correlations reach significance, so conclusions rest on effect sizes and intervals rather than p-values alone.
- Normality: Shapiro–Wilk is run and reported for every analysed variable, as required by the project protocol. Rank-based methods are used throughout regardless of the outcome, because the variables are bounded counts and percentages.
- Missing data: none expected (all indicators are complete for 1,260 apps). Any missing value is handled by pairwise deletion and reported.

## 6. Construct validity of the composite (H05 / H15)

R and R_-D are formative indices: their indicators define the construct rather than reflect a common cause. Internal-consistency measures such as Cronbach's α assume reflective indicators and are not validity criteria for formative indices (Diamantopoulos and Winklhofer, 2001; Diamantopoulos and Siguaw, 2006). The original study's withdrawal of the composite on α = 0.256 is reported, together with this misspecification.

Pre-specified checks:
1. Indicator non-redundancy. Variance inflation factors of the ranked P, A and N, each regressed on the other two. Criterion: all VIF < 3.3 (the threshold commonly attributed to Diamantopoulos and Siguaw, 2006; to be verified against the full text before it is cited).
2. Convergent validity (H05 / H15). H05: R_-D is not positively associated with M_exp. H15: ρ_p(R_-D, M_exp) > 0, one-sided, α = 0.05, same size covariates. M_exp is an independent attack-surface measure from a different data source (manifest components) and is excluded from R by the locked model, so it is a valid external criterion. It is a weak criterion, not a gold standard; this is reported.
3. Cronbach's α of the ranked P, A and N is reported for continuity with the original study only.

## 7. Sensitivity analyses (measurement)

Reported as ρ_p with 95% intervals. No additional hypothesis tests.
- Composite: each R_-D weight perturbed by +10% and −10% relative, with the remaining weights rescaled to sum to 1 (6 runs); leave-one-indicator-out versions of R_-D (3 runs).
- Indicator variants: P_ext, P_declared, P_no_storage; A_union, A_noncond, A_calls; N_frozen, N_reg, N_audited; M_exp.
- Exposure variants (D-011): footprint_inclusive_pct, footprint_strict_nontoolchain_pct, footprint_service_pct.

## 8. Robustness analyses (sample and confounding)

Reported as ρ_p with 95% intervals for H01 to H04 and H06.
1. Native-only subgroup: apps with no framework packages (`n_packages_framework` = 0) (D-008).
2. Framework presence (any framework package) added as a third covariate (D-008).
3. Excluding the top quartile of obfuscation share (`n_packages_obfuscated` / `n_packages_total`).
4. Excluding white-label proxies: apps whose launcher activity class does not begin with the application identifier. This is an operational proxy, reported as such.
5. Stratified analysis: unadjusted Spearman within each of the 15 sampling strata, pooled by inverse-variance weighting on Fisher's z scale.
6. Eligibility criterion: the 1,259 parseable primary draws, with the 57 primary apps that failed the at-least-two-SDK criterion in place of their replacements. Indicators for those apps are computed with the same frozen code.
7. For the exploratory M_flags analysis only: excluding the 58 apps whose network security configuration was recovered with apktool.

## 9. Interpretation rule

A primary or secondary conclusion is called robust if the sign of ρ_p is the same in every sensitivity and robustness analysis in Sections 7 and 8. Otherwise, the analyses that diverge are reported by name, with their estimates. No result is reclassified, dropped or re-specified on the basis of these analyses.

## 10. Exploratory and descriptive analyses

Labelled exploratory in the paper, with no confirmatory claims:
- Distributions of every indicator; prevalence of SDKs and SDK categories.
- ρ_p(D, M_flags) and ρ_p(D, A_all), ρ_p(D, N_all).
- The share of sensitive API calls from SDK, first-party, obfuscated and unattributed code.
- Attribution validation results (D-021) are reported separately and used to qualify, not to correct, the estimates.

## 11. Independent recomputation

Before any result enters the paper, the key estimates (H01 to H06, the VIFs, and the stratified pooled estimate) are recomputed independently from the frozen `indicators_v2.csv` with separately written code. Any discrepancy beyond floating-point tolerance stops the reporting until it is resolved.

## 12. References

- J. Cohen, Statistical Power Analysis for the Behavioral Sciences, 2nd ed. Hillsdale, NJ: Lawrence Erlbaum, 1988.
- A. Diamantopoulos and H. M. Winklhofer, "Index construction with formative indicators: An alternative to scale development," Journal of Marketing Research, vol. 38, no. 2, pp. 269–277, 2001, doi:10.1509/jmkr.38.2.269.18845.
- A. Diamantopoulos and J. A. Siguaw, "Formative versus reflective indicators in organizational measure development: A comparison and empirical illustration," British Journal of Management, vol. 17, no. 4, pp. 263–282, 2006, doi:10.1111/j.1467-8551.2006.00500.x.
