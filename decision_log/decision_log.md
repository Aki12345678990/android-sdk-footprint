# Decision Log

## D-001 Sampling date field
- Decision: The Jan 2022 – Dec 2024 window (Lock 5.4) is applied to AndroZoo `added`, not `dex_date`.
- Evidence: 8,476,036 of 24,268,838 Play rows have dex_date in 1980; in the v1 sample, 1,261 of 2,000 have dex_date in 1980 or 1981.
- Status: Deviation from proposal wording; disclosed as collection date, not release date.

## D-002 Malware-labelled apps removed
- Decision: Sample restricted to vt_detection == 0. The v1 benign/malicious case-control design is discarded.
- Evidence: v1 filter_sample.py sampled 1,000 apps with vt_detection > 0, contradicting the Lock 5.4 exclusion of VT >= 5%. Engine denominator unavailable, so == 0 is the only threshold guaranteed to satisfy < 5%.
- Status: Correction to conform with proposal.

## D-003 Stratification variable
- Decision: Stratify by added year x apk_size quintile, equal allocation (84 primary + 30 reserve per cell), seed 42.
- Evidence: Category stratification infeasible (no category field in AndroZoo). dex_size rejected after first build: quintile edges Q2-Q4 span 5.3-9.0 MB, consistent with classes.dex saturation at the 65,536 method-reference limit (to be verified post-download).
- Status: Deviation from proposal; replaces category stratification.

## D-004 Deduplication
- Decision: One APK per pkg_name, highest vercode, tie-break latest added then sha256 ascending.
- Status: Implements Lock 5.4 duplicate exclusion.

## D-005 White-label cluster robustness check (declared before analysis)
- Decision: All sampled apps retained. A robustness re-run of the primary test will exclude apps whose pkg_name starts with: com.subsplashconsulting, com.mobeasyapp, com.fitnessmobileapps, com.trainerize.
- Evidence: Primary sample (n=1,260) contains 20 apps from these four white-label builders; 31 primary rows share a dex_size value with another row.
- Status: Pre-specified robustness check; list fixed before any outcome data was computed.

## D-006 Download integrity
- Decision: Every APK is SHA256-verified against the sample manifest after download; mismatches are discarded and logged. Primary and reserve sets (1,710 APKs) downloaded in one pass.
- Status: Reproducibility control.

## D-007 dex_size saturation (hypothesis, pending verification)
- Observation: 794,218 of 1,892,759 deduplicated frame rows (42.0%) have dex_size between 7.5 MB and 9.0 MB.
- Hypothesis: AndroZoo dex_size reflects classes.dex only, which saturates near the 65,536 method-reference limit in multidex apps.
- Verification planned: compare dex_size with total bytes of all classes*.dex in downloaded APKs.

## D-007 verification
- Pilot (n=60): dex_size equals classes.dex bytes in 60/60; 35/60 APKs are multidex. Status: Verified.

## D-008 Cross-platform frameworks
- Observation: 31 of 60 pilot APKs contain a cross-platform framework (Flutter, Unity, React Native, Xamarin/MAUI, Cordova/Capacitor).
- Decision: Framework engine packages are excluded from the SDK numerator and counted in the denominator. Framework presence is recorded per APK. Pre-specified analyses: (i) framework presence as a covariate; (ii) the primary test repeated within the native-only subgroup.
- Limitation: Code compiled outside DEX (Dart AOT, IL2CPP, JavaScript bundles) is not visible to the extractor; A and N are lower bounds for framework apps.

## D-009 Raw-first extraction
- Decision: Extraction stores raw facts only (packages with class counts, hosts with caller package, android.* call pairs, manifest facts). Package classification, SDK attribution, the sensitive-API map and the host denylist are applied at aggregation.
- Rationale: Catalog curation and API-map finalisation do not require re-extraction; every classification version is reproducible from the same raw data.

## D-010 SDK catalog curation from pilot
- Decision: Catalog extended using the pilot's most frequent unattributed package roots; additions tagged source=v2_pilot_curation. Compile-time annotation packages reclassified as toolchain. The broad com.facebook. prefix is replaced by specific Facebook SDK packages; Meta open-source infrastructure is separated as utility.
- Validation: Attribution accuracy to be assessed on a seeded random sample of 20 APKs by manual inspection.

## D-011 Secondary footprint measures
- Decision: footprint_service_pct (numerator restricted to remote-service SDK categories) and footprint_strict_nontoolchain_pct are reported as secondary measures. The Lock 5.2 footprint (footprint_strict_pct) remains primary.

## D-012 Catalog curation round 2
- Decision: Google Play Services and Firebase split to product level by longest-prefix match (e.g., gms.internal.ads to Google Mobile Ads; gms.internal.measurement to Firebase Analytics). Residual com.google., com.facebook. and com.google.android.gms. code assigned to low-priority catch-all entries with category "uncertain", excluded from the service footprint. Exact applicationId matches are classified first-party before SDK matching.
- Rationale: Pilot showed the largest package in most apps (com.google.android.gms.internal.ads, up to 5,384 classes) was attributed to generic Play Services rather than the advertising SDK it implements.

## D-013 Catalog curation stopping rule (declared before full-sample aggregation)
- Rule: Every unattributed package root (first 3 segments) present in at least 1% of analysed APKs is curated. The residual unattributed share (packages and classes) is reported.
- Limitation: Identifier renaming can make SDK code unrecognisable; the strict footprint is a lower bound in obfuscated apps. Addressed by the pre-specified robustness check excluding the top obfuscation quartile.

## D-014 Manifest attribute namespace fallback
- Observation: During full extraction, Androguard reported manifests whose android attributes lack the android namespace (a known manifest-obfuscation technique). The v2 extractor read namespaced attributes only, which would leave component and flag fields null in those APKs.
- Decision: Manifests are re-parsed for all primary APKs with a fallback to non-namespaced attributes (manifest_v2b.py); aggregation uses the re-parsed manifest. The per-APK count of fallback reads is recorded as ns_fallback_count.
- Status: Correction applied before any outcome analysis.

## D-014 amendment
- Result: Namespace fallback changed manifest-derived fields in 3 of 1,259 APKs. Network security config attributes are non-namespaced by schema and are excluded from the fallback count.

## D-015 Unresolvable network security configs
- Observation: Androguard 3.3.5 raises ResParserError ("res1 must be zero!") when resolving the network security config resource in a subset of APKs.
- Decision: For these APKs the cleartext setting from the network security config is recorded as indeterminate, never as false. Recovery with apktool (proposal toolchain) is planned; until then, M is computed with and without these APKs.

## D-016 Inclusion criterion operationalisation
- Decision: The Lock 5.4 criterion ">= 2 SDK namespaces" is applied as n_packages_sdk >= 2, after final catalog curation. Excluded APKs are replaced by the next reserve in the same stratum.
- Limitation: Selecting on the explanatory variable restricts the lower range of SDK footprint and can attenuate correlations; a sensitivity analysis including all extracted APKs is reported.

## D-017 Parse failure replacement
- DD29FB3C5153AB8876D5FE182AEADBAEE5738B69E5859AB4EFF62815645B6B52 (2023_Q2) failed in AnalyzeAPK (KeyError '7'); excluded as a parse failure under Lock 5.4 and replaced by the next reserve in stratum 2023_Q2.

## D-018 Catalog curation round 3
- Decision: All 326 unattributed roots and 92 catch-all packages present in >= 1% of extracted APKs were reviewed. Additions tagged source=v2_curation_round3. Test frameworks (JUnit, Hamcrest), concurrency annotations and the core-library desugaring runtime (j$) are classified as toolchain. Cross-platform plugin libraries are classified as SDKs with category framework_plugin (included in the strict footprint, excluded from the service footprint). Cocos2d-x added as a cross-platform framework.
- Reviewed but left unattributed (not reliably identifiable): com.a.a, com.h2.dynamic_app; com.google.android.a remains "Google (unresolved)".
- Validation: Library identification is based on published package namespaces; accuracy is assessed in the 20-APK manual attribution validation.

## D-019 Analytic sample construction
- Decision: Eligibility = successful extraction and n_packages_sdk >= 2 (D-016), evaluated after D-018 curation. Ineligible primary APKs are replaced one-for-one by the next eligible reserve in the same stratum in draw-rank order. The flow of inclusions and exclusions is recorded in consort_flow.json.

## D-020 Catalog curation round 3b and freeze
- Decision: Roots crossing the 1% threshold in the analytic sample after D-019 were curated (source=v2_curation_round3b). Obfuscated Amazon packages co-occurring with com.amazon.device.simplesignin are left as "Amazon (unresolved)": co-occurrence is not treated as identification. The catalog, configuration and classifier are then frozen (catalog_freeze.json) before any association between SDK footprint and outcome indicators is computed.

## D-021 Blinded attribution validation
- Design: 20 APKs (one per stratum plus five at random, seed 42); 10 non-toolchain packages per APK drawn at random. The validator labels each package from decompiled code (JADX) without access to the pipeline label. Labels: first_party, third_party_sdk, framework, toolchain, cannot_determine. The key is hashed in catalog_freeze.json before labelling begins.
- Outputs: precision and recall of the sdk category against human labels, with confidence intervals from a cluster bootstrap over APKs. Disagreements are reported, not used to revise the frozen catalog.

## D-022 Debug tooling presence (descriptive only)
- Observation: classes of Stetho, Chucker, Flipper and Expo developer tools are present in a subset of analytic-sample APKs.
- Limitation: some of these libraries ship no-op release variants under the same package names, and others require explicit initialisation. Presence of classes is reported as presence only and is not interpreted as an enabled debug interface.

## D-023 Definition of P (dangerous permission exposure)
- Decision: P is the number of distinct permissions from the primary list (40 permissions; dangerous in the Android platform manifest at any level from API 28 to 33, excluding the hidden system permission READ_CELL_BROADCASTS) declared through uses-permission or uses-permission-sdk-23, excluding declarations whose maxSdkVersion is lower than the app's minSdkVersion.
- Source: AOSP frameworks/base core/res/AndroidManifest.xml at tags android-9.0.0_r1 to android-13.0.0_r1; tags android-14.0.0_r1 and android-15.0.0_r1 checked for the API 34 to 35 scope note.
- Inputs: results_v2/supp/permissions_full_long.csv (supp_freeze.json).
- Sensitivity variants: P_all, P_ext, P_declared, P_no_storage.
- Specification: definitions/indicator_definitions_P_M_v2.md section 1; list in definitions/dangerous_permissions_v2.csv.
- Timing: defined and frozen before P was computed and before any association between SDK footprint and any outcome indicator was computed.

## D-024 Definition of M (manifest security misconfiguration)
- Decision: M has two separately reported components that are never summed. M_exp counts effectively exported, permission-unprotected, non-launcher components, with an SDK-attributed subset M_exp_sdk. M_flags sums three binary application-level flags: debuggable, backup enabled, cleartext permitted for at least one destination.
- Sources: AOSP PackageParser.java (android-9.0.0_r1) for exported defaults; Android Developers element references, Android 12 behaviour changes and the network security configuration guide.
- Inputs: results_v2/apk_level.csv, results_v2/components_long.csv (raw_freeze.json); results_v2/supp/application_attrs.csv (supp_freeze.json); results_v2/supp2/nsc_facts.csv and decoded configurations (supp2_freeze.json).
- Data handling: 3 components that omit exported with an intent filter at targetSdk 31 or higher are reported as anomalies and not scored; 6 resource-reference exported values are resolved from decoded resources or excluded and reported; 1 unrecoverable network security configuration yields a missing F_cleartext, not zero.
- Specification: definitions/indicator_definitions_P_M_v2.md section 2.
- Timing: defined and frozen before M was computed and before any association between SDK footprint and any outcome indicator was computed.

## D-025 Composite scores and the association test for D
- Decision: R is computed exactly as locked in the proposal, R = 0.25·P + 0.25·A + 0.25·N + 0.25·D, and is used to describe applications. Because R contains D, the association between SDK footprint and attack surface is tested against R_-D = (1/3)·P + (1/3)·A + (1/3)·N, never against R. Testing D against R would correlate D partly with itself.
- Scaling: each indicator is converted to its percentile rank within the 1,260-app analytic sample (average rank for ties, scaled to the interval (0, 1]) before weighting. P, A and N use their primary definitions.
- Missing values: if any component of a composite is missing for an app, that composite is missing for that app.
- M is not part of R, as locked; it is analysed as a separate outcome indicator.
- Sensitivity: each weight perturbed by ±10% relative with the remaining weights rescaled to sum to 1, and leave-one-indicator-out versions of R_-D.
- Timing: decided before any composite was computed and before any association between SDK footprint and any outcome indicator was computed.

## D-026 Definition of A (sensitive API usage)
- Decision: A is the number of distinct (class, method) pairs from the sensitive API map invoked by callers attributed to sdk by the frozen classifier. A_calls (total call sites over the same records) is secondary; A_all (any caller attribution) is descriptive.
- Rationale for distinct pairs: call-site totals scale with code size, the confound that invalidated the original SDK density measure.
- Map: 242 (class, method) pairs requiring at least one primary-list dangerous permission at any API level from 28 to 33, from @RequiresPermission annotations in the public API signature files (API 29 to 33) and framework sources (API 28) of AOSP frameworks/base.
- Validation: Axplorer API 25 SDK map (Backes et al., USENIX Security 2016); 11 of its 36 dangerous-permission entries are in the map, 10 with a shared permission; the 25 Axplorer-only entries form the sensitivity variant A_union. A_noncond excludes the 3 conditional entries.
- Known limits: native-enforced camera and microphone access and content-provider access are not covered by either source; A is a lower bound.
- Inputs: results_v2/raw_calls (raw_freeze_supplement.json); frozen catalog and classifier (catalog_freeze.json).
- Specification: definitions/indicator_definition_A_v1.md; map in definitions/sensitive_api_map_v1.csv; Axplorer-only rows in definitions/axplorer25_only_v1.csv.
- Timing: defined and frozen before A was computed and before any association between SDK footprint and any outcome indicator was computed.

## D-027 Definition of N (network endpoint exposure)
- Decision: N is the number of distinct accepted hosts referenced from code attributed to sdk by the frozen classifier. N_all (any caller) is descriptive.
- Acceptance rules, in order: (1) not denied by the frozen HOST_DENYLIST; (2) not denied by the 13-entry extension denylist, every entry chosen before any host data was inspected from four a priori categories (XML or RDF namespace identifiers, XML parser feature identifiers, licence text URLs, platform documentation links); (3) for hostnames, the last label is an ICANN top-level domain in the Public Suffix List at commit 9dfbe81; (4) IP literals count only if globally routable.
- Rationale: namespace and parser-feature strings are carried by XML libraries that are themselves SDKs, so leaving them in would raise D and N together and inflate their association.
- Sensitivity variants: N_frozen (without the extension), N_reg (hosts collapsed to registrable domains), N_audited (audit of the 100 hosts present in the most apps, classified by a fixed rule; the primary definition is not changed by the audit).
- Known limits: embedded references are not evidence of run-time contact; hosts assembled at run time, hosts outside DEX, scheme-less hostnames and punycode hostnames are not captured; N is a lower bound for framework apps (D-008).
- Inputs: hosts records in the raw manifest JSON files (raw_freeze_supplement.json); frozen catalog, classifier and HOST_DENYLIST (catalog_freeze.json).
- Specification: definitions/indicator_definition_N_v1.md; extension in definitions/n_host_extension_denylist_v1.csv; suffix list in definitions/public_suffix_list_9dfbe81.dat.
- Timing: no earlier decision-log entry specified the per-app value of N. Defined and frozen before any analysis of N and before any association between SDK footprint and any outcome indicator was computed.

## D-028 Resource-reference values in manifest attributes used by M
- Clarification of D-024: when android:debuggable, android:allowBackup, android:usesCleartextTraffic or a component's android:exported is stored as a resource reference (a value beginning with "@") rather than true or false, the attribute counts as explicitly set, and its value is the boolean the reference resolves to in the app's default resources (res/values/bools.xml), decoded with apktool 2.12.1. If the reference cannot be resolved, the affected flag (or component) is missing for that app (or excluded and reported), never assumed.
- Trigger: found during implementation, when 2 apps without a network security configuration stored usesCleartextTraffic as a resource reference. No indicator value had been computed.
- Timing: logged before any indicator was computed and before any association between SDK footprint and any outcome indicator was computed.

## D-029 Statistical analysis plan
- Decision: the analysis follows definitions/statistical_analysis_plan_v1.md. Primary hypothesis H01 tests the size-adjusted partial Spearman correlation between D (footprint_strict_pct) and R_-D; secondary hypotheses H02, H03, H04 and H06 test D against P, A, N and M_exp_sdk. Covariates are the ranks of the number of defined methods and the APK file size. Bonferroni correction over the five association tests (p < 0.01), as committed in the proposal. Bootstrap BCa intervals (10,000 resamples, seed 42) at 99% and 95%.
- Revision of D-024: the association test for M uses M_exp_sdk, because the approved proposal defines M as misconfigurations attributable to SDK components. M_exp is secondary; M_flags is exploratory. Made before any association involving M was computed; only marginal distributions of M had been seen.
- Construct validity (H05 / H15): indicator non-redundancy (VIF < 3.3) and convergent validity against M_exp (one-sided). Cronbach's alpha is reported for continuity only, as it is not a validity criterion for formative indices.
- Sensitivity and robustness analyses and the interpretation rule are fixed in sections 7 to 9 of the plan. No result is reclassified, dropped or re-specified on the basis of these analyses.
- Timing: frozen after indicators were computed and only per-indicator summaries were inspected, and before any association between SDK footprint and any outcome indicator was computed.

## D-030 N audit outcome (application of D-027)
- The 100 hosts present in the most included apps (n_host_audit_top100.csv, indicators_freeze.json) were classified under the fixed audit rule in D-027. 17 hosts were denied (developer documentation, support, question-and-answer and issue-tracker pages; two media scheme identifiers; one XML namespace); 83 were kept, 13 of them marked uncertain because a programmatic use is plausible or the purpose cannot be determined from the host name. Audit matching is exact, with no subdomain matching. Interpretations recorded: issue trackers and question-and-answer sites were treated as documentation pages; media scheme identifiers (schemeIdUri) were treated as namespace-type identifiers.
- The audit determines only the sensitivity variant N_audited; the primary N is unchanged.
- Specification: definitions/n_audit_denylist_v1.csv, one row per audited host with decision, category and reason.
- Timing: classified from host names and app counts only, before N_audited was computed and before any association between SDK footprint and any outcome indicator was computed.

## D-031 Independent recomputation of the results
- H01 to H06, the VIFs, H05/H15, Cronbach's alpha, the stratified pooled estimates, the robustness estimates and R_minusD were recomputed independently from results_v2/stats/analysis_dataset.csv (SHA-256 2a8f6a5d62d3172a09303b8e87810f357d1a292026d967fc9bf3ed0f4b88999b) with separately written code (partial correlation from the precision matrix of the Spearman correlation matrix; own percentile bootstrap). All estimates agree to at least four decimal places; the independent percentile intervals agree with the BCa intervals to within 0.002.
- Floating-point ties: R_minusD contains values equal in exact arithmetic that differ in the last bits (685 distinct floating-point values, 675 after rounding to 12 decimals), so average ranks depend on summation order. The effect on any reported correlation is below 1e-4. No estimate is changed; results are reported to three decimal places.

## D-032 Attribution validation scoring rules (logged after scoring)
- These rules were applied when the D-021 validation set was scored on 24 Nov 2026. They were not written down before scoring and are logged here afterwards, with that disclosed.
- Positive class (strict): human label third_party_sdk against pipeline category sdk, the numerator of footprint_strict_pct. Secondary (inclusive): pipeline sdk plus unattributed_third_party.
- F1 is reported alongside precision and recall. It is a fixed function of precision and recall and adds no analytic freedom.
- Items labelled cannot_determine (32 of 200) are excluded from precision and recall. No item the pipeline categorised as sdk was labelled cannot_determine, so this rule does not change strict SDK precision or recall.
- Intervals: cluster bootstrap over the 20 APKs, 10,000 resamples, numpy.random.default_rng(42), percentile intervals. Strict precision also uses a Clopper-Pearson exact interval, because the bootstrap is degenerate at 1.000.
- Scoring was done independently of the pipeline and of Cursor.

## D-033 Attribution validation results
- Inputs: results_v2/validation/validation_blind_labelled (version 1).xlsx (200 items, labelled by the author alone in JADX 1.5.6, blind to the key; SHA-256 debc36d0cfc0f32060487fe78c662ad9f0aa1766868884dd2e07ddfc7f85b428) and validation_key.csv (frozen; digest in catalog_freeze.json).
- Strict (sdk): TP 99, FP 0, FN 39. Precision 1.000 (exact 95% CI 0.963-1.000). Recall 0.717 (cluster 95% CI 0.569-0.844; exact 0.635-0.791). F1 0.835 (0.725-0.915).
- Inclusive (sdk + unattributed_third_party): TP 123, FP 5, FN 15. Precision 0.961 (0.888-1.000). Recall 0.891 (0.774-0.974). F1 0.925 (0.850-0.975).
- Interpretation: attribution does not overcount SDKs, so strict D is a conservative lower bound on true SDK presence.
- Strict misses (39): 24 long-tail SDKs absent from the catalog; 14 obfuscated packages identified as SDKs from their strings; 1 React Native engine package (V163) that the labelling rules class as framework, so the human label is the probable error.
- Rater inconsistency: V023 (a Cordova plugin) was labelled framework although the rules class plugins as third_party_sdk. Reported; the label is not changed.
- New limitation: 10 of the 51 pipeline-obfuscated items are R8-minified AndroidX or Kotlin toolchain code. The toolchain filter does not catch renamed toolchain code, so these packages remain in the denominator of the non-toolchain footprint variant.
- Misses cluster by app (catalog gaps) and by obfuscation, so they are probably not random. With 20 APKs this cannot be tested; it is recorded as a threat to validity.
- Per D-021, disagreements are reported only and are not used to revise the frozen catalog.

## D-034 Labelling rule clarification: android.support (logged late)
- During labelling (15 Nov 2026), before scoring, the human labelling rules were clarified so that android.support packages are labelled toolchain, consistent with the AndroidX toolchain rule. This clarification was given before any item was scored and is logged here late, with that disclosed. It does not change any pipeline category.

## D-035 Exploratory size and obfuscation diagnostics (post hoc)
- Computed on 24 Nov 2026, after D-031 and after attribution validation, from results_v2/stats/analysis_dataset.csv (SHA-256 2a8f6a5d62d3172a09303b8e87810f357d1a292026d967fc9bf3ed0f4b88999b), included sample n = 1,260, with independently written code. Not pre-registered except where marked. No reported estimate or hypothesis verdict is changed.
- Size: D correlates with n_methods_defined at rho 0.367 and with apk_bytes_disk at 0.337; R-squared of rank D on both size ranks is 0.171 (VIF 1.21). The withdrawn footprint measure's equivalence with size does not recur.
- Size adjustment lowers each D-outcome correlation by 0.11 to 0.17 (unadjusted to partial: R_minusD 0.441 to 0.266; P -0.075 to -0.240; A 0.457 to 0.342; N 0.550 to 0.437; M_exp_sdk 0.180 to 0.061).
- Obfuscation: obfuscation_share falls with size (rho -0.189 with both covariates) and is strongly negatively associated with D (size-adjusted partial rho -0.529), but weakly with outcomes (size-adjusted |rho| at most 0.202). This is consistent with obfuscation adding non-random measurement error to D that attenuates estimates.
- Exploratory estimates (size-adjusted partial rho for D against R_minusD, P, A, N, M_exp_sdk): with obfuscation_share as a third covariate 0.344, -0.188, 0.363, 0.506, 0.201; in apps with obfuscation_share = 0 (n = 567) 0.361, -0.110, 0.359, 0.469, 0.312. Pre-registered robustness (top obfuscation quartile removed, n = 945): 0.296, -0.175, 0.316, 0.445, 0.186.
- H06 remains "null not rejected". The higher M_exp_sdk estimates in the exploratory analyses are reported as post hoc and are not used to revise the verdict.
