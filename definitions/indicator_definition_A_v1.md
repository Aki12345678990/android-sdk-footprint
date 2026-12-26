# Indicator Definition: A (draft v1, for approval)

Status: DRAFT. Not frozen. Becomes binding only after approval, hashing, and entry in the decision log (proposed D-026).

## 0. Frozen inputs

- Per-APK raw call records `results_v2/raw_calls/<sha256>.csv.gz` (hashed in `raw_files_manifest.csv`, freeze 2026-10-30 12:09:59 UTC). Columns: caller_package, target_class, target_method, n_callsites. Every invocation of a class under `android.*` is recorded; no method descriptor is stored.
- SDK attribution of caller packages: frozen catalog and classifier (`catalog_freeze.json`, 2026-10-24 15:35:09 UTC).

## 1. Sensitive API map

File: `sensitive_api_map_v1.csv` (242 rows; SHA-256 2719a3b9d377abccbc0e3d2d8fd09683d8120e112fcf5e84460b348b7a920e7b). One row per (class, method name) that requires at least one primary-list dangerous permission (`dangerous_permissions_v2.csv`, include_in_P = 1) at one or more API levels from 28 to 33.

### 1.1 Primary source: official permission annotations

The Android public API reference states a method's required permission through the `@RequiresPermission` annotation. The annotation is recorded in two official, versioned forms:

| API | Form | File (AOSP frameworks/base) | SHA-256 of retrieved file |
|---|---|---|---|
| 28 | Framework source, restricted to methods present in the public API signature file | `*.java` at android-9.0.0_r1 for 59 classes; signature file `api/current.txt` | a238eec0246c6e105566303031b22d4c02c8b9a63dba7017cffdb4f3555d2573 (signature file) |
| 29 | Public API signature file | `api/current.txt` at android-10.0.0_r1 | 542d4115065177ec3872f4de3757d1d5607411c918ce433e0024713fd8009aee |
| 30 | Public API signature file | `api/current.txt` at android-11.0.0_r1 | 6d47e06890825e07701ab909a2d0d0dd9ce70e2110358b1df353379aa2c38418 |
| 31 | Public API signature file | `core/api/current.txt` at android-12.0.0_r1 | 3f2d819db0a765a99db87b8008c7053810e5e22f377f80ee3ed079a3e7565ff1 |
| 32 | Public API signature file | `core/api/current.txt` at android-12.1.0_r1 | 26ddb1adf65961291c07cfc81247cd84e2a4545b1bb2f250da4c6fdf3e37ad1e |
| 33 | Public API signature file | `core/api/current.txt` at android-13.0.0_r1 | b81f2c9481116901ccd986d973fa4d6e658f016e8d8d3224ee15fb25c3f9d4e6 |

The API 28 signature file carries no annotations, so API 28 annotations are read from the framework source. To bound that step, only source files of the 71 classes that carry any `@RequiresPermission` method at API 29 to 33 were retrieved (59 exist at API 28; the other 12 were introduced later). This is what captures identifiers that were protected by READ_PHONE_STATE at API 28 and moved to a privileged permission from API 29 (`TelephonyManager.getDeviceId`, `getImei`, `getSubscriberId`, `getSimSerialNumber`).

Composition: 186 rows from API 29 to 33 only, 49 from both, 7 from API 28 only. 3 rows carry `conditional=true`.

Mapping rules:
- Nested classes use `$` (for example `android.bluetooth.le.AdvertisingSet`), matching the raw call records.
- Constructors map to `<init>`.
- Overloads are merged by name, because the raw call records store no descriptor; the permission set is the union over overloads and levels.
- `anyOf`, `allOf` and single-value annotations are all included; any dangerous permission in the set qualifies the method.

### 1.2 Validation source: Axplorer

Axplorer (Backes et al., USENIX Security 2016) publishes SDK-level permission maps up to API 25 (`permissions/api-25/sdk-map-25.txt`, repository reddr/axplorer commit afad7cce, file SHA-256 0c716e8990df6b16fe109da18bbec226ba64ba647bf85d8a9cefc7a7f9bf288b). No Axplorer map exists for API 26 or later.

Agreement with the primary map (dangerous permissions only):
- Axplorer API 25 entries with a primary-list dangerous permission: 36.
- Present in the primary map: 11 (31%); 10 of the 11 share at least one permission.
- Axplorer-only: 25, listed in `axplorer25_only_v1.csv` (SHA-256 7c5683192ed10cbc9a1c42c343174a66794a2f94c7f62a8f31a56a0a020d940f). They fall into two groups:
  - Methods that are not annotated although the platform still enforces a permission: SMS sending (`SmsManager.send*`, including the deprecated `android.telephony.gsm` variants), all of `SipManager`, and `TelephonyManager.listen`.
  - Methods whose protection appears to have changed after API 25, for example `LocationManager.getProviders`, which carries no permission annotation at API 33.
- The primary map holds 231 entries absent from Axplorer, mostly APIs introduced after API 25 (Android 12 Bluetooth permissions, newer telephony and telecom methods).

## 2. Definition

For each app, consider every raw call record whose (target_class, target_method) appears in the map, and classify the caller package with the frozen classifier.

- A (primary) = number of distinct mapped (class, method) pairs invoked from callers attributed to `sdk`.
- A_calls (secondary) = total `n_callsites` over the same records.
- A_all (descriptive) = distinct mapped pairs invoked from any caller, any attribution.

Rationale for distinct pairs as primary: call-site totals scale with code size, the confound that invalidated the original SDK density measure (D). Distinct pairs measure the breadth of permission-protected capability that SDK code exercises.

Matching is exact on target_class and target_method.

## 3. Sensitivity variants

- A_union: map extended with the 25 Axplorer-only rows.
- A_noncond: map without the 3 conditional rows.

## 4. Known measurement limits

- Native enforcement: camera, microphone and similar permissions are enforced in native system services, and their Java entry points (`android.hardware.Camera.open`, `AudioRecord`, `MediaRecorder`) carry no permission annotation. Axplorer, which analyses the Java framework, does not map them either. Neither source covers them, so A under-counts camera and microphone access.
- Content providers: contacts, calendar, call log and SMS data are read through `ContentResolver` with a URI, not through a dedicated method. A method map cannot see this access.
- Annotation incompleteness: the Axplorer comparison shows that some enforced APIs are not annotated. A is a lower bound.
- Wrapper attribution: calls that pass through AndroidX compatibility wrappers are attributed to toolchain, not to the SDK that called the wrapper.
- Static type: a call is matched on the class referenced at the call site. A call made through a subclass reference does not match.
- Reflection and dynamic code loading are invisible to static analysis.
- Union across levels: an API counts if any level from 28 to 33 requires a dangerous permission for it, regardless of the app's target or device level. For example, Bluetooth methods that need BLUETOOTH_CONNECT only from API 31 count for every app.
- API 28 inner classes: source parsing at API 28 attributes annotations to top-level classes only; inner-class annotations at API 28 are not captured.

## 5. Sources

1. Android Open Source Project, frameworks/base, public API signature files and framework sources at tags android-9.0.0_r1 to android-13.0.0_r1. https://android.googlesource.com/platform/frameworks/base/ (retrieved through the GitHub mirror aosp-mirror/platform_frameworks_base).
2. M. Backes, S. Bugiel, E. Derr, P. McDaniel, D. Octeau and S. Weisgerber, "On Demystifying the Android Application Framework: Re-Visiting Android Permission Specification Analysis," in Proc. 25th USENIX Security Symposium, 2016, pp. 1101–1116, ISBN 978-1-931971-32-4 (no DOI; USENIX open access). https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/backes_android
3. Axplorer permission maps, https://github.com/reddr/axplorer (commit afad7cce8dd5d32b223ac1defd459505a2139612).
