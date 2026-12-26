# Indicator Definitions: P and M (draft v2, for approval)

Status: DRAFT. Not frozen. Becomes binding only after approval, hashing, and entry in the decision log (proposed D-023 for P, D-024 for M). Supersedes draft v1.

Device assumption: all rules evaluate behaviour on a device running Android 7.0 (API 24) or later, consistent with the 2022 to 2024 sampling window.

## 0. Frozen inputs

| Freeze file | Timestamp (UTC) | Contents used here |
|---|---|---|
| `results_v2/raw_freeze.json` | 2026-10-30 12:05:23 | `apk_level.csv`, `components_long.csv` |
| `results_v2/raw_freeze_supplement.json` | 2026-10-30 12:09:59 | raw manifest JSON files |
| `results_v2/supp/supp_freeze.json` | 2026-10-30 12:29:53 | `permissions_full_long.csv` (20,660 rows), `application_attrs.csv` (1,260 rows) |
| `results_v2/supp2/supp2_freeze.json` | 2026-10-30 13:00:15 | `nsc_facts.csv` (286 rows), 286 decoded configuration XML files, apktool 2.12.1 (JAR SHA-256 66cf4524…aeafa) |

All target and minimum SDK values are stored as decimal strings (for example "33.0") and are cast to integers before any rule is applied.

---

## 1. P: Dangerous Permission Exposure

### 1.1 Reference list

File: `dangerous_permissions_v2.csv` (42 rows; SHA-256 5a5cbb4c9a5755f92724d4f0d91cee28ceb15adef30369b756f2b8184073fe8a).

Derivation: every `<permission>` whose `android:protectionLevel` contains the flag `dangerous` in the Android platform manifest `frameworks/base/core/res/AndroidManifest.xml` at each release tag.

| API | AOSP tag | Dangerous permissions | SHA-256 of retrieved manifest |
|---|---|---|---|
| 28 | android-9.0.0_r1 | 28 | 852611e4731db36977f6a090cc0cab9dc97980d70a1891403cb0ed718928e82d |
| 29 | android-10.0.0_r1 | 31 | afa7a7ecd1f7980944e2a5d8bd7b0d31c1260c5461cffe496fc32c06152c89d8 |
| 30 | android-11.0.0_r1 | 31 | 2abe72b54532889dc1fe2763b96efe27b36963ac5caf1ed90c92c4ed27afdf0a |
| 31 | android-12.0.0_r1 | 35 | 44c5d2205730d4a0112c6d9b27f644dcc26ed144d10667ebd4c3e619ca680e30 |
| 32 | android-12.1.0_r1 | 35 | 60f145ea34895f4bccd841131fbb3de611eba6c6b3560c7fdd8fe8139619538f |
| 33 | android-13.0.0_r1 | 41 | 27638066d65594d30e88ba6495fa875a909888e27a386a9c5a3b80d88479f1cf |
| 34 | android-14.0.0_r1 | 42 | b1ea5717df349624d78d28809ed73545b06d7a604ada54a6b1300fb9ab4c358e |
| 35 | android-15.0.0_r1 | 42 | c66715acdf5029b617b34263b348e88cc616ac331e3e61a57efd4c73982e02fe |

Canonical source: https://android.googlesource.com/platform/frameworks/base/+/refs/tags/<tag>/core/res/AndroidManifest.xml (retrieved through the GitHub mirror `aosp-mirror/platform_frameworks_base`).

- Primary list (`include_in_P = 1`): 40 permissions. This is the union of dangerous permissions across API 28 to 33, minus READ_CELL_BROADCASTS, which is marked `@hide` and `@SystemApi` and is absent from the public reference.
- No permission left the dangerous set between API 28 and 35. API 34 and 35 add exactly one: READ_MEDIA_VISUAL_USER_SELECTED.
- Scope note: 272 of the 1,260 apps target API 34 or 35, beyond the locked 28 to 33 range. Seven apps declare READ_MEDIA_VISUAL_USER_SELECTED. The lock is retained for primary P, and the exclusion is tested through P_ext.

### 1.2 Definition

P(app) = number of distinct primary-list permissions declared in `permissions_full_long.csv` through either `uses-permission` or `uses-permission-sdk-23`, excluding any declaration whose `max_sdk_version` is lower than the app's `min_sdk`.

- Matching is exact on the full permission string. A name containing extra characters does not match. One app (863E1EFD…) has a malformed declaration with `maxSdkVersion` text inside the name; it also carries a well-formed declaration of the same permission, which is counted under the normal rule.
- When the same permission is declared more than once, it counts once if at least one declaration passes the `maxSdkVersion` rule.
- P is an application-level measure. Manifest merging removes the origin of each declaration, so P cannot be attributed to SDK namespaces from the APK alone.

Data notes: 20 apps use `uses-permission-sdk-23`; 293 declarations carry `maxSdkVersion`. Neither was captured by the original extraction, because Androguard 3.3.5 reads only `<uses-permission>` (`androguard/core/bytecodes/apk.py`, line 337).

### 1.3 Sensitivity variants

- P_all: adds READ_CELL_BROADCASTS.
- P_ext: adds READ_MEDIA_VISUAL_USER_SELECTED (API 34 to 35).
- P_declared: ignores the `maxSdkVersion` rule.
- P_no_storage: excludes READ_EXTERNAL_STORAGE and WRITE_EXTERNAL_STORAGE.

---

## 2. M: Manifest Security Misconfiguration

M has two components, reported separately and never summed.

### 2.1 M_exp: exported, unprotected components (primary)

A component counts towards M_exp when (a), (b) and (c) all hold.

**(a) Effectively exported.**

| `exported_explicit` | Condition | Effective exported |
|---|---|---|
| true | any | yes |
| false | any | no |
| absent | activity, activity-alias, service or receiver with at least one intent filter, targetSdk < 31 | yes |
| absent | activity, activity-alias, service or receiver with at least one intent filter, targetSdk ≥ 31 | anomaly: reported, not scored (3 components) |
| absent | activity, activity-alias, service or receiver with no intent filter | no |
| absent | provider, targetSdk < 17 | yes |
| absent | provider, targetSdk ≥ 17 | no |
| resource reference (`@…`) | any | resolved to true or false from the decoded resources with apktool 2.12.1; excluded and reported if unresolvable (6 components in 6 apps) |

Sources: Android 9 `PackageParser.java` sets `exported = intents.size() > 0` when the attribute is absent for activities, receivers, services and activity aliases, and sets the provider default to true only when `targetSdkVersion < JELLY_BEAN_MR1` (API 17). The `<service>`, `<receiver>` and `<provider>` element references state the same defaults. Apps targeting API 31 or higher that omit `android:exported` on a component with an intent filter cannot be installed on Android 12 or later (Android 12 behaviour changes).

**(b) Unprotected.**
- Activity, activity-alias, service, receiver: `permission` is empty.
- Provider: `permission`, `readPermission` and `writePermission` are all empty.
- No included app sets `android:permission` on `<application>` (0 of 1,260), so no component inherits protection from the application level.

**(c) Not a launcher entry point.** Components with `is_launcher = True` are excluded.

M_exp(app) = count of components meeting (a), (b) and (c).

M_exp_sdk(app) = the subset whose `attribution = sdk`.

### 2.2 M_flags: application-level settings (secondary)

M_flags(app) = F_debug + F_backup + F_cleartext (range 0 to 3).

| Flag | Rule |
|---|---|
| F_debug | 1 if `debuggable_explicit` is true; default false |
| F_backup | 1 if `allowBackup_explicit` is true or absent (default true); 0 if false |
| F_cleartext | see below |

F_cleartext, evaluated in order:
1. Network security configuration present and parsed (286 apps, from `nsc_facts.csv`). Let base_true = `base_config_cleartext` is "true", OR (`base_config_cleartext` is "absent" or `base_config_present` is False) AND targetSdk ≤ 27. F_cleartext = 1 if base_true OR `n_domain_config_cleartext_true` > 0; otherwise 0. `usesCleartextTraffic` is ignored, because the platform ignores it on API 24 and later when a network security configuration is present.
2. No network security configuration declared: use `usesCleartextTraffic_explicit` when set; otherwise 1 if targetSdk ≤ 27 and 0 if targetSdk ≥ 28.
3. Configuration declared but not recoverable (1 app, 62F6B693…): one further apktool attempt; if it fails, F_cleartext is missing, not zero.

Extraction validity for item 1: 57 configurations unreadable by Androguard were recovered with apktool (57 of 57). A random sample of 10 configurations (seed 42) parsed through both Androguard and apktool agreed on every fact column. For the 229 Androguard-parsed configurations, the derived explicit-true indicator agreed with the originally stored column in 229 of 229 cases.

### 2.3 Known measurement biases

- Under-count in M_exp: any declared permission is treated as protection, including custom permissions whose protection level is `normal`. Protection levels of custom permissions are not recoverable from the raw data.
- F_backup on API 31 and later: `allowBackup="false"` disables cloud backup but, on some manufacturers' devices, not device-to-device transfer. F_backup measures the declared setting.
- F_cleartext is binary at the application level. A configuration that opens cleartext for a single domain scores the same as one that opens it globally.
- `grantUriPermissions` on providers is not captured and is not part of the rule.

---

## 3. Sources

1. Android Open Source Project, `frameworks/base/core/res/AndroidManifest.xml`, tags android-9.0.0_r1 to android-15.0.0_r1. https://android.googlesource.com/platform/frameworks/base/
2. Android Open Source Project, `frameworks/base/core/java/android/content/pm/PackageParser.java`, tag android-9.0.0_r1 (exported defaults).
3. Android Developers, `<application>` element reference. https://developer.android.com/guide/topics/manifest/application-element
4. Android Developers, `<activity>`, `<service>`, `<receiver>`, `<provider>` element references. https://developer.android.com/guide/topics/manifest/
5. Android Developers, Behavior changes: apps targeting Android 12. https://developer.android.com/about/versions/12/behavior-changes-12
6. Android Developers, Network security configuration. https://developer.android.com/privacy-and-security/security-config
7. Androguard 3.3.5, `androguard/core/bytecodes/apk.py` (PyPI wheel, inspected 2026-10-30).
8. Apktool 2.12.1, https://github.com/iBotPeaches/Apktool/releases/tag/v2.12.1

Source tier note: items 3 to 6 are vendor technical documentation, used only to define platform behaviour, which only the platform vendor can specify. Treating each condition as a security weakness still requires a Tier 1 citation in the paper.
