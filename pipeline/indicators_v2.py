import csv
import gzip
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone

import numpy as np
from scipy.stats import rankdata

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_v2 as cfg
from classify_v2 import classify_package, host_denied, load_catalog
from extract_nsc_v2 import attr_by_local, local_name, parse_nsc_xml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIPELINE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFINITIONS = os.path.join(ROOT, "definitions")
DOCS = os.path.join(ROOT, "docs")
RESULTS = cfg.RESULTS_V2
INDICATORS_DIR = os.path.join(RESULTS, "indicators")
APKTOOL_TMP = os.path.join(INDICATORS_DIR, "apktool_tmp")

JAVA_EXE = r"C:\Program Files\Android\Android Studio\jbr\bin\java.exe"
APKTOOL_JAR = r"E:\AndroZoo\tools\apktool\apktool_2.12.1.jar"
UNRECOVERABLE_NSC_SHA = (
    "62F6B69348789FDECD97F59F6B181D5E024C23279C525A2BC3DCEE5E1C6E55F5"
)
INCLUDED_VALUES = ("True", "true", "1")
PERM_TAGS = ("uses-permission", "uses-permission-sdk-23")
ACTIVITY_LIKE = ("activity", "activity-alias", "service", "receiver")
STORAGE_PERMS = (
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
)
READ_CELL_BROADCASTS = "android.permission.READ_CELL_BROADCASTS"
READ_MEDIA_VISUAL_USER_SELECTED = (
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED"
)
D_COLUMN = "footprint_strict_pct"
D_DECISION_ID = "D-011"
D_DECISION_QUOTE = (
    "- Decision: footprint_service_pct (numerator restricted to remote-service "
    "SDK categories) and footprint_strict_nontoolchain_pct are reported as "
    "secondary measures. The Lock 5.2 footprint (footprint_strict_pct) remains "
    "primary."
)

FREEZE_PATHS = [
    os.path.join(RESULTS, "raw_freeze.json"),
    os.path.join(RESULTS, "raw_freeze_supplement.json"),
    os.path.join(RESULTS, "supp", "supp_freeze.json"),
    os.path.join(RESULTS, "supp2", "supp2_freeze.json"),
    os.path.join(DEFINITIONS, "definitions_freeze_PM.json"),
    os.path.join(DEFINITIONS, "definitions_freeze_A.json"),
    os.path.join(DEFINITIONS, "definitions_freeze_N.json"),
    os.path.join(DOCS, "catalog_freeze.json"),
]

SHA_KEY_PATHS = {
    "sdk_catalog_csv_sha256": os.path.join(PIPELINE_DIR, "sdk_catalog.csv"),
    "config_v2_py_sha256": os.path.join(PIPELINE_DIR, "config_v2.py"),
    "classify_v2_py_sha256": os.path.join(PIPELINE_DIR, "classify_v2.py"),
    "validation_key_sha256": os.path.join(
        RESULTS, "validation", "validation_key.csv"
    ),
    "extract_supp_v2_sha256": os.path.join(PIPELINE_DIR, "extract_supp_v2.py"),
    "extract_nsc_v2_sha256": os.path.join(PIPELINE_DIR, "extract_nsc_v2.py"),
    "raw_files_manifest_sha256": os.path.join(
        RESULTS, "raw_files_manifest.csv"
    ),
}

MANIFEST_KIND_DIR = {
    "raw_calls": os.path.join(RESULTS, "raw_calls"),
    "raw_json": os.path.join(RESULTS, "raw"),
}

DECISION_ENTRIES = {
    "D-023": """## D-023 Definition of P (dangerous permission exposure)
- Decision: P is the number of distinct permissions from the primary list (40 permissions; dangerous in the Android platform manifest at any level from API 28 to 33, excluding the hidden system permission READ_CELL_BROADCASTS) declared through uses-permission or uses-permission-sdk-23, excluding declarations whose maxSdkVersion is lower than the app's minSdkVersion.
- Source: AOSP frameworks/base core/res/AndroidManifest.xml at tags android-9.0.0_r1 to android-13.0.0_r1; tags android-14.0.0_r1 and android-15.0.0_r1 checked for the API 34 to 35 scope note.
- Inputs: results_v2/supp/permissions_full_long.csv (supp_freeze.json).
- Sensitivity variants: P_all, P_ext, P_declared, P_no_storage.
- Specification: definitions/indicator_definitions_P_M_v2.md section 1; list in definitions/dangerous_permissions_v2.csv.
- Timing: defined and frozen before P was computed and before any association between SDK footprint and any outcome indicator was computed.""",
    "D-024": """## D-024 Definition of M (manifest security misconfiguration)
- Decision: M has two separately reported components that are never summed. M_exp counts effectively exported, permission-unprotected, non-launcher components, with an SDK-attributed subset M_exp_sdk. M_flags sums three binary application-level flags: debuggable, backup enabled, cleartext permitted for at least one destination.
- Sources: AOSP PackageParser.java (android-9.0.0_r1) for exported defaults; Android Developers element references, Android 12 behaviour changes and the network security configuration guide.
- Inputs: results_v2/apk_level.csv, results_v2/components_long.csv (raw_freeze.json); results_v2/supp/application_attrs.csv (supp_freeze.json); results_v2/supp2/nsc_facts.csv and decoded configurations (supp2_freeze.json).
- Data handling: 3 components that omit exported with an intent filter at targetSdk 31 or higher are reported as anomalies and not scored; 6 resource-reference exported values are resolved from decoded resources or excluded and reported; 1 unrecoverable network security configuration yields a missing F_cleartext, not zero.
- Specification: definitions/indicator_definitions_P_M_v2.md section 2.
- Timing: defined and frozen before M was computed and before any association between SDK footprint and any outcome indicator was computed.""",
    "D-025": """## D-025 Composite scores and the association test for D
- Decision: R is computed exactly as locked in the proposal, R = 0.25·P + 0.25·A + 0.25·N + 0.25·D, and is used to describe applications. Because R contains D, the association between SDK footprint and attack surface is tested against R_-D = (1/3)·P + (1/3)·A + (1/3)·N, never against R. Testing D against R would correlate D partly with itself.
- Scaling: each indicator is converted to its percentile rank within the 1,260-app analytic sample (average rank for ties, scaled to the interval (0, 1]) before weighting. P, A and N use their primary definitions.
- Missing values: if any component of a composite is missing for an app, that composite is missing for that app.
- M is not part of R, as locked; it is analysed as a separate outcome indicator.
- Sensitivity: each weight perturbed by ±10% relative with the remaining weights rescaled to sum to 1, and leave-one-indicator-out versions of R_-D.
- Timing: decided before any composite was computed and before any association between SDK footprint and any outcome indicator was computed.""",
    "D-026": """## D-026 Definition of A (sensitive API usage)
- Decision: A is the number of distinct (class, method) pairs from the sensitive API map invoked by callers attributed to sdk by the frozen classifier. A_calls (total call sites over the same records) is secondary; A_all (any caller attribution) is descriptive.
- Rationale for distinct pairs: call-site totals scale with code size, the confound that invalidated the original SDK density measure.
- Map: 242 (class, method) pairs requiring at least one primary-list dangerous permission at any API level from 28 to 33, from @RequiresPermission annotations in the public API signature files (API 29 to 33) and framework sources (API 28) of AOSP frameworks/base.
- Validation: Axplorer API 25 SDK map (Backes et al., USENIX Security 2016); 11 of its 36 dangerous-permission entries are in the map, 10 with a shared permission; the 25 Axplorer-only entries form the sensitivity variant A_union. A_noncond excludes the 3 conditional entries.
- Known limits: native-enforced camera and microphone access and content-provider access are not covered by either source; A is a lower bound.
- Inputs: results_v2/raw_calls (raw_freeze_supplement.json); frozen catalog and classifier (catalog_freeze.json).
- Specification: definitions/indicator_definition_A_v1.md; map in definitions/sensitive_api_map_v1.csv; Axplorer-only rows in definitions/axplorer25_only_v1.csv.
- Timing: defined and frozen before A was computed and before any association between SDK footprint and any outcome indicator was computed.""",
    "D-027": """## D-027 Definition of N (network endpoint exposure)
- Decision: N is the number of distinct accepted hosts referenced from code attributed to sdk by the frozen classifier. N_all (any caller) is descriptive.
- Acceptance rules, in order: (1) not denied by the frozen HOST_DENYLIST; (2) not denied by the 13-entry extension denylist, every entry chosen before any host data was inspected from four a priori categories (XML or RDF namespace identifiers, XML parser feature identifiers, licence text URLs, platform documentation links); (3) for hostnames, the last label is an ICANN top-level domain in the Public Suffix List at commit 9dfbe81; (4) IP literals count only if globally routable.
- Rationale: namespace and parser-feature strings are carried by XML libraries that are themselves SDKs, so leaving them in would raise D and N together and inflate their association.
- Sensitivity variants: N_frozen (without the extension), N_reg (hosts collapsed to registrable domains), N_audited (audit of the 100 hosts present in the most apps, classified by a fixed rule; the primary definition is not changed by the audit).
- Known limits: embedded references are not evidence of run-time contact; hosts assembled at run time, hosts outside DEX, scheme-less hostnames and punycode hostnames are not captured; N is a lower bound for framework apps (D-008).
- Inputs: hosts records in the raw manifest JSON files (raw_freeze_supplement.json); frozen catalog, classifier and HOST_DENYLIST (catalog_freeze.json).
- Specification: definitions/indicator_definition_N_v1.md; extension in definitions/n_host_extension_denylist_v1.csv; suffix list in definitions/public_suffix_list_9dfbe81.dat.
- Timing: no earlier decision-log entry specified the per-app value of N. Defined and frozen before any analysis of N and before any association between SDK footprint and any outcome indicator was computed.""",
    "D-028": """## D-028 Resource-reference values in manifest attributes used by M
- Clarification of D-024: when android:debuggable, android:allowBackup, android:usesCleartextTraffic or a component's android:exported is stored as a resource reference (a value beginning with "@") rather than true or false, the attribute counts as explicitly set, and its value is the boolean the reference resolves to in the app's default resources (res/values/bools.xml), decoded with apktool 2.12.1. If the reference cannot be resolved, the affected flag (or component) is missing for that app (or excluded and reported), never assumed.
- Trigger: found during implementation, when 2 apps without a network security configuration stored usesCleartextTraffic as a resource reference. No indicator value had been computed.
- Timing: logged before any indicator was computed and before any association between SDK footprint and any outcome indicator was computed.""",
}

INDICATOR_COLUMNS = [
    "D",
    "P",
    "P_all",
    "P_ext",
    "P_declared",
    "P_no_storage",
    "M_exp",
    "M_exp_sdk",
    "F_debug",
    "F_backup",
    "F_cleartext",
    "M_flags",
    "A",
    "A_calls",
    "A_all",
    "A_union",
    "A_noncond",
    "N",
    "N_all",
    "N_frozen",
    "N_reg",
    "R",
    "R_minusD",
]


class IntegrityError(Exception):
    pass


class UnclearDefinition(Exception):
    pass


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def is_true(val):
    return str(val).strip().lower() in ("true", "1")


def is_false(val):
    return str(val).strip().lower() in ("false", "0")


def is_absent(val):
    return val is None or str(val).strip() == ""


def is_resource_ref(val):
    return str(val).strip().startswith("@")


def cast_int(val):
    s = "" if val is None else str(val).strip()
    if s == "":
        return None, "absent"
    try:
        return int(float(s)), "ok"
    except (TypeError, ValueError, OverflowError):
        return None, "uncastable"


def classify_cached(package, app_id, catalog, cache):
    key = (package or "", app_id or "")
    hit = cache.get(key)
    if hit is None:
        cat, sdk_name, sdk_cat, fw, _rule = classify_package(
            package, app_id, catalog, cfg
        )
        hit = (cat, sdk_name, sdk_cat, fw)
        cache[key] = hit
    return hit


def denied_by_list(host, entries):
    host = (host or "").lower().rstrip(".")
    for entry in entries:
        if host == entry or host.endswith("." + entry):
            return True
    return False


# --- Public Suffix List ----------------------------------------------------


def load_psl(path):
    icann_tlds = set()
    normals = set()
    wildcards = set()
    exceptions = set()
    section = None
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            raw_line = line.strip()
            if "===BEGIN ICANN DOMAINS===" in raw_line:
                section = "icann"
                continue
            if "===END ICANN DOMAINS===" in raw_line:
                section = None
                continue
            if "===BEGIN PRIVATE DOMAINS===" in raw_line:
                section = "private"
                continue
            if "===END PRIVATE DOMAINS===" in raw_line:
                section = None
                continue
            if not raw_line or raw_line.startswith("//"):
                continue
            if section not in ("icann", "private"):
                continue
            token = raw_line
            is_exc = token.startswith("!")
            if is_exc:
                token = token[1:]
            is_wild = token.startswith("*.")
            if is_wild:
                token = token[2:]
            token = token.lower().rstrip(".")
            if section == "icann" and "." not in token:
                icann_tlds.add(token)
            labels = tuple(token.split(".")) if token else tuple()
            if is_exc:
                exceptions.add(labels)
            elif is_wild:
                wildcards.add(labels)
            else:
                normals.add(labels)
    return {
        "icann_tlds": icann_tlds,
        "normals": normals,
        "wildcards": wildcards,
        "exceptions": exceptions,
    }


def public_suffix_label_count(labels, psl):
    labels = tuple(lab.lower() for lab in labels)
    n = len(labels)
    best_exc = -1
    best_other = -1
    for i in range(n):
        suffix = labels[i:]
        if suffix in psl["exceptions"]:
            if len(suffix) > best_exc:
                best_exc = len(suffix)
        if suffix in psl["normals"]:
            if len(suffix) > best_other:
                best_other = len(suffix)
        if i + 1 <= n:
            parent = suffix[1:] if len(suffix) >= 1 else tuple()
            if len(suffix) >= 1 and parent in psl["wildcards"]:
                matched = len(parent) + 1
                if matched > best_other:
                    best_other = matched
    if best_exc >= 0:
        return max(best_exc - 1, 0)
    if best_other >= 0:
        return best_other
    return 1


def registrable_domain(host, psl):
    host = (host or "").lower().rstrip(".")
    if not host:
        return host
    labels = host.split(".")
    ps_len = public_suffix_label_count(labels, psl)
    need = ps_len + 1
    if need > len(labels):
        return host
    return ".".join(labels[-need:])


def last_label_is_icann_tld(host, psl):
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    last = host.rsplit(".", 1)[-1]
    return last in psl["icann_tlds"]


def parse_ip(host):
    h = (host or "").strip().strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        return None


def accept_host(host, ip_literal, psl, extension_entries, use_extension=True):
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    if host_denied(host):
        return False
    if use_extension and denied_by_list(host, extension_entries):
        return False
    ip_obj = None
    if ip_literal is True or (isinstance(ip_literal, str) and is_true(ip_literal)):
        ip_obj = parse_ip(host)
        if ip_obj is None:
            return False
        return bool(ip_obj.is_global)
    if ip_literal is False or (
        isinstance(ip_literal, str) and is_false(ip_literal)
    ):
        return last_label_is_icann_tld(host, psl)
    ip_obj = parse_ip(host)
    if ip_obj is not None:
        return bool(ip_obj.is_global)
    return last_label_is_icann_tld(host, psl)


# --- P --------------------------------------------------------------------


def load_permission_lists(path):
    primary = set()
    all_set = set()
    ext = set()
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            name = row["permission"]
            if str(row.get("include_in_P", "")).strip() == "1":
                primary.add(name)
            all_set.add(name)
            ext.add(name)
    if READ_CELL_BROADCASTS not in all_set:
        all_set.add(READ_CELL_BROADCASTS)
    if READ_MEDIA_VISUAL_USER_SELECTED not in ext:
        ext.add(READ_MEDIA_VISUAL_USER_SELECTED)
    p_all = set(primary)
    p_all.add(READ_CELL_BROADCASTS)
    p_ext = set(primary)
    p_ext.add(READ_MEDIA_VISUAL_USER_SELECTED)
    p_no_storage = set(primary) - set(STORAGE_PERMS)
    return {
        "P": primary,
        "P_all": p_all,
        "P_ext": p_ext,
        "P_declared": set(primary),
        "P_no_storage": p_no_storage,
    }


def declaration_survives_maxsdk(max_sdk_version, min_sdk, ignore_max):
    mx, status = cast_int(max_sdk_version)
    uncastable = status == "uncastable"
    if ignore_max:
        return True, uncastable
    if status == "absent" or status == "uncastable":
        return True, uncastable
    if min_sdk is None:
        raise UnclearDefinition("min_sdk missing while applying maxSdkVersion")
    return mx >= min_sdk, uncastable


def compute_p(decls, min_sdk, lists):
    uncastable = 0
    kept = {k: set() for k in lists}
    for d in decls:
        tag = d.get("tag") or ""
        name = d.get("name") or ""
        if tag not in PERM_TAGS:
            continue
        survives, was_uncast = declaration_survives_maxsdk(
            d.get("max_sdk_version"), min_sdk, ignore_max=False
        )
        if was_uncast:
            uncastable += 1
        survives_decl, _ = declaration_survives_maxsdk(
            d.get("max_sdk_version"), min_sdk, ignore_max=True
        )
        for key, allowed in lists.items():
            if name not in allowed:
                continue
            if key == "P_declared":
                if survives_decl:
                    kept[key].add(name)
            elif survives:
                kept[key].add(name)
    return {k: len(v) for k, v in kept.items()}, uncastable


# --- M --------------------------------------------------------------------


def effective_exported(exported_explicit, has_intent_filter, ctype, target_sdk):
    if is_true(exported_explicit):
        return "yes"
    if is_false(exported_explicit):
        return "no"
    if is_resource_ref(exported_explicit):
        return "resource"
    if not is_absent(exported_explicit):
        return "unclear"
    has_if = is_true(has_intent_filter)
    if ctype in ACTIVITY_LIKE:
        if has_if:
            if target_sdk is None:
                return "unclear"
            if target_sdk >= 31:
                return "anomaly"
            return "yes"
        return "no"
    if ctype == "provider":
        if target_sdk is None:
            return "unclear"
        if target_sdk < 17:
            return "yes"
        return "no"
    return "unclear"


def is_unprotected(ctype, permission, read_permission, write_permission):
    if ctype in ACTIVITY_LIKE:
        return is_absent(permission)
    if ctype == "provider":
        return (
            is_absent(permission)
            and is_absent(read_permission)
            and is_absent(write_permission)
        )
    return False


def exported_after_resolution(raw, resolved):
    if is_resource_ref(raw):
        if resolved is None:
            return "exclude_unresolved"
        return resolved
    return raw


def m_exp_decision(
    exported_explicit,
    has_intent_filter,
    ctype,
    target_sdk,
    permission,
    read_permission,
    write_permission,
    launcher,
):
    if is_true(launcher):
        return "exclude_launcher"
    eff = effective_exported(
        exported_explicit, has_intent_filter, ctype, target_sdk
    )
    if eff == "anomaly":
        return "anomaly"
    if eff == "unclear":
        return "unclear"
    if eff == "resource":
        return "resource"
    if eff != "yes":
        return "exclude"
    if not is_unprotected(ctype, permission, read_permission, write_permission):
        return "exclude_protected"
    return "count"


def compute_f_debug(debuggable_explicit):
    if debuggable_explicit is None:
        return None
    if is_resource_ref(debuggable_explicit):
        return None
    return 1 if is_true(debuggable_explicit) else 0


def compute_f_backup(allow_backup_explicit):
    if allow_backup_explicit is None:
        return None
    if is_resource_ref(allow_backup_explicit):
        return None
    if is_false(allow_backup_explicit):
        return 0
    return 1


def compute_f_cleartext(nsc_row, uses_cleartext_explicit, target_sdk):
    if nsc_row is not None:
        base_clear = str(nsc_row.get("base_config_cleartext") or "").strip()
        base_present = is_true(nsc_row.get("base_config_present"))
        n_dom_true, _st = cast_int(nsc_row.get("n_domain_config_cleartext_true"))
        if n_dom_true is None:
            n_dom_true = 0
        if target_sdk is None:
            raise UnclearDefinition("target_sdk missing for F_cleartext NSC rule")
        base_true = base_clear == "true" or (
            (base_clear == "absent" or not base_present) and target_sdk <= 27
        )
        return 1 if (base_true or n_dom_true > 0) else 0
    if uses_cleartext_explicit is None or is_resource_ref(uses_cleartext_explicit):
        return None
    if is_absent(uses_cleartext_explicit):
        if target_sdk is None:
            raise UnclearDefinition("target_sdk missing for F_cleartext default")
        return 1 if target_sdk <= 27 else 0
    if is_true(uses_cleartext_explicit):
        return 1
    if is_false(uses_cleartext_explicit):
        return 0
    raise UnclearDefinition(
        "usesCleartextTraffic_explicit is set but is not true or false: %r"
        % (uses_cleartext_explicit,)
    )


# --- A --------------------------------------------------------------------


def load_api_maps():
    primary = {}
    conditional = set()
    path = os.path.join(DEFINITIONS, "sensitive_api_map_v1.csv")
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            key = (row["class"], row["method"])
            primary[key] = row
            if is_true(row.get("conditional")):
                conditional.add(key)
    axp = {}
    ap = os.path.join(DEFINITIONS, "axplorer25_only_v1.csv")
    with open(ap, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            axp[(row["class"], row["method"])] = row
    return primary, axp, conditional


def compute_a(call_rows, app_id, catalog, cache, primary, axp, conditional):
    union_map = set(primary) | set(axp)
    a_pairs = set()
    a_all = set()
    a_union = set()
    a_noncond = set()
    a_calls = 0
    for cr in call_rows:
        key = (cr["target_class"], cr["target_method"])
        in_primary = key in primary
        in_union = key in union_map
        if not in_union:
            continue
        caller = cr.get("caller_package") or ""
        cat, _n, _c, _fw = classify_cached(caller, app_id, catalog, cache)
        n = int(cr["n_callsites"])
        if in_primary:
            a_all.add(key)
        if in_union:
            if cat == "sdk":
                a_union.add(key)
        if in_primary and cat == "sdk":
            a_pairs.add(key)
            a_calls += n
            if key not in conditional:
                a_noncond.add(key)
    return {
        "A": len(a_pairs),
        "A_calls": a_calls,
        "A_all": len(a_all),
        "A_union": len(a_union),
        "A_noncond": len(a_noncond),
    }


# --- N --------------------------------------------------------------------


def compute_n(host_recs, app_id, catalog, cache, psl, extension_entries):
    acc = set()
    acc_all = set()
    acc_frozen = set()
    acc_reg = set()
    for h in host_recs:
        host = (h.get("host") or "").lower().rstrip(".")
        caller = h.get("caller_package") or ""
        ip_lit = h.get("ip_literal")
        if ip_lit is None:
            ip_lit = h.get("is_ip_literal")
        ok_primary = accept_host(
            host, ip_lit, psl, extension_entries, use_extension=True
        )
        ok_frozen = accept_host(
            host, ip_lit, psl, extension_entries, use_extension=False
        )
        cat, _n, _c, _fw = classify_cached(caller, app_id, catalog, cache)
        if ok_primary:
            acc_all.add(host)
            if cat == "sdk":
                acc.add(host)
                if parse_ip(host) is not None:
                    acc_reg.add(host)
                else:
                    acc_reg.add(registrable_domain(host, psl))
        if ok_frozen and cat == "sdk":
            acc_frozen.add(host)
    return {
        "N": len(acc),
        "N_all": len(acc_all),
        "N_frozen": len(acc_frozen),
        "N_reg": len(acc_reg),
        "accepted_all_hosts": acc_all,
    }


# --- composites -----------------------------------------------------------


def percentile_ranks(values):
    out = [None] * len(values)
    idx = [i for i, v in enumerate(values) if v is not None]
    if not idx:
        return out
    arr = [values[i] for i in idx]
    ranks = rankdata(arr, method="average")
    n = float(len(arr))
    for i, r in zip(idx, ranks):
        out[i] = float(r) / n
    return out


# --- integrity ------------------------------------------------------------


def _add_hash_job(jobs, path, expected, origin):
    jobs.append((path, expected, origin))


def collect_freeze_jobs():
    jobs = []
    for fp in FREEZE_PATHS:
        if not os.path.isfile(fp):
            raise IntegrityError("missing freeze file: %s" % fp)
        obj = load_json(fp)
        _collect_from_obj(jobs, obj, os.path.basename(fp))
    man = os.path.join(RESULTS, "raw_files_manifest.csv")
    with open(man, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            kind = row["kind"]
            if kind not in MANIFEST_KIND_DIR:
                raise IntegrityError("unknown manifest kind %r" % kind)
            path = os.path.join(MANIFEST_KIND_DIR[kind], row["filename"])
            _add_hash_job(
                jobs, path, row["sha256_of_file"], "raw_files_manifest.csv"
            )
    return jobs


def _collect_from_obj(jobs, obj, origin, parent_key=None):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "decision_log_sha256":
                continue
            if k in ("file_sha256", "nsc_xml_sha256", "nsc_recovered_sha256"):
                if isinstance(v, dict):
                    for p, hv in v.items():
                        _add_hash_job(jobs, p, hv, origin + ":" + k)
                continue
            if k == "apktool" and isinstance(v, dict) and "jar_sha256" in v:
                jar_name = v.get("jar_file_name") or "apktool_2.12.1.jar"
                jar_path = os.path.join(r"E:\AndroZoo\tools\apktool", jar_name)
                _add_hash_job(jobs, jar_path, v["jar_sha256"], origin + ":apktool")
                continue
            if k.endswith("_sha256") and isinstance(v, str):
                path = SHA_KEY_PATHS.get(k)
                if path is None:
                    raise IntegrityError(
                        "unmapped sha256 key %s in %s" % (k, origin)
                    )
                _add_hash_job(jobs, path, v, origin + ":" + k)
                continue
            _collect_from_obj(jobs, v, origin, k)
    elif isinstance(obj, list):
        for item in obj:
            _collect_from_obj(jobs, item, origin, parent_key)


def check_decision_log():
    path = os.path.join(DOCS, "decision_log.md")
    text = open(path, "r", encoding="utf-8").read()
    text_norm = text.replace("\r\n", "\n")
    missing = []
    for did, block in DECISION_ENTRIES.items():
        if block.replace("\r\n", "\n") not in text_norm:
            missing.append(did)
    if missing:
        raise IntegrityError(
            "decision_log.md missing verbatim entries: %s" % ", ".join(missing)
        )
    return True


def integrity_gate():
    check_decision_log()
    jobs = collect_freeze_jobs()
    per_origin = Counter()
    mismatch = []
    missing = []
    seen = set()
    for path, expected, origin in jobs:
        key = (os.path.normcase(os.path.abspath(path)), expected.lower())
        if key in seen:
            continue
        seen.add(key)
        per_origin[origin.split(":")[0]] += 0
        if not os.path.isfile(path):
            missing.append((path, expected, origin))
            continue
        got = file_sha256(path)
        if got.lower() != str(expected).lower():
            mismatch.append((path, expected, got, origin))
        else:
            per_origin[origin.split(":")[0]] += 1
    if missing or mismatch:
        lines = ["INTEGRITY GATE FAILED"]
        for path, expected, origin in missing:
            lines.append("MISSING %s origin=%s expected=%s" % (path, origin, expected))
        for path, expected, got, origin in mismatch:
            lines.append(
                "MISMATCH %s origin=%s expected=%s got=%s"
                % (path, origin, expected, got)
            )
        raise IntegrityError("\n".join(lines))
    return {
        "n_jobs_unique": len(seen),
        "n_mismatch": 0,
        "n_missing": 0,
        "decision_log_entries": list(DECISION_ENTRIES.keys()),
    }


# --- apktool resolution ---------------------------------------------------


def apktool_decode(sha, out_root):
    apk_path = os.path.join(cfg.APK_DIR, sha + ".apk")
    out_dir = os.path.join(out_root, sha)
    if not os.path.isfile(apk_path):
        raise FileNotFoundError("APK not found: %s" % apk_path)
    proc = subprocess.run(
        [JAVA_EXE, "-jar", APKTOOL_JAR, "d", "-s", "-f", "-o", out_dir, apk_path],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        msg = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
        raise RuntimeError(
            "apktool decode failed rc=%s %s" % (proc.returncode, msg[:800])
        )
    return out_dir


def load_bools_xml(path):
    out = {}
    if not os.path.isfile(path):
        return out
    tree = ET.parse(path)
    for el in tree.iter():
        ln = local_name(el.tag)
        if ln == "bool":
            name = el.get("name")
            if not name:
                for k, v in el.attrib.items():
                    if local_name(k) == "name":
                        name = v
                        break
            if name:
                out[name] = (el.text or "").strip().lower()
        elif ln == "item":
            typ = el.get("type")
            if typ and typ != "bool":
                continue
            name = el.get("name")
            if name:
                out[name] = (el.text or "").strip().lower()
    return out


def load_public_xml(path):
    out = {}
    if not os.path.isfile(path):
        return out
    tree = ET.parse(path)
    for el in tree.iter():
        if local_name(el.tag) != "public":
            continue
        typ = el.get("type")
        name = el.get("name")
        pid = el.get("id")
        if not (typ and name and pid):
            continue
        s = pid.lower()
        if s.startswith("0x"):
            s = s[2:]
        out[s] = (typ, name)
        out[s.upper()] = (typ, name)
    return out


def bool_name_from_decoded_ref(ref):
    ref = str(ref or "").strip()
    if ref.startswith("@bool/"):
        return ref[len("@bool/"):]
    return ""


def qualifier_bool_variants(decoded_dir, bool_name, default_value):
    res = os.path.join(decoded_dir, "res")
    if not os.path.isdir(res) or not bool_name:
        return ""
    parts = []
    for dirpath in sorted(os.listdir(res)):
        if not dirpath.startswith("values-"):
            continue
        bools = load_bools_xml(os.path.join(res, dirpath, "bools.xml"))
        if bool_name in bools and bools[bool_name] != default_value:
            parts.append("%s=%s" % (dirpath, bools[bool_name]))
    return ";".join(parts)


def resolve_bool_name_in_values(decoded_dir, bool_name):
    bools = load_bools_xml(
        os.path.join(decoded_dir, "res", "values", "bools.xml")
    )
    val = bools.get(bool_name)
    if val not in ("true", "false"):
        variants = qualifier_bool_variants(decoded_dir, bool_name, val)
        return "unresolved", variants
    variants = qualifier_bool_variants(decoded_dir, bool_name, val)
    return val, variants


def resolve_decoded_bool_attribute(decoded_dir, decoded_attr):
    if decoded_attr is None:
        return {
            "bool_name": "",
            "resolved_value": "unresolved",
            "qualifier_variants": "",
        }
    text = str(decoded_attr).strip()
    if text.lower() in ("true", "false"):
        return {
            "bool_name": "",
            "resolved_value": text.lower(),
            "qualifier_variants": "",
        }
    name = bool_name_from_decoded_ref(text)
    if not name:
        return {
            "bool_name": "",
            "resolved_value": "unresolved",
            "qualifier_variants": "",
        }
    val, variants = resolve_bool_name_in_values(decoded_dir, name)
    return {
        "bool_name": name,
        "resolved_value": val,
        "qualifier_variants": variants,
    }


def find_decoded_application_attr(decoded_dir, android_name):
    man = os.path.join(decoded_dir, "AndroidManifest.xml")
    if not os.path.isfile(man):
        return None, "AndroidManifest.xml missing"
    tree = ET.parse(man)
    root = tree.getroot()
    app = None
    for el in root.iter():
        if local_name(el.tag) == "application":
            app = el
            break
    if app is None:
        return None, "no application element"
    return attr_by_local(app, android_name), ""


def find_decoded_component_attr(decoded_dir, ctype, full_name, android_name):
    man = os.path.join(decoded_dir, "AndroidManifest.xml")
    if not os.path.isfile(man):
        return None, "AndroidManifest.xml missing"
    tree = ET.parse(man)
    root = tree.getroot()
    pkg = root.get("package") or ""
    for el in root.iter():
        if local_name(el.tag) != ctype:
            continue
        name = attr_by_local(el, "name") or ""
        resolved = name
        if name.startswith("."):
            resolved = pkg + name
        elif name and "." not in name:
            resolved = pkg + "." + name
        if resolved != full_name and name != full_name:
            continue
        return attr_by_local(el, android_name), ""
    return None, "component not found in decoded manifest"


def scan_resource_refs(included, apk_rows, comps):
    app_cols = [
        ("debuggable_explicit", "debuggable"),
        ("allowBackup_explicit", "allowBackup"),
        ("usesCleartextTraffic_explicit", "usesCleartextTraffic"),
    ]
    hits = {
        "debuggable_explicit": [],
        "allowBackup_explicit": [],
        "usesCleartextTraffic_explicit": [],
        "exported_explicit": [],
    }
    jobs = []
    for sha in included:
        apk = apk_rows[sha]
        for col, android_name in app_cols:
            raw = apk.get(col)
            if is_resource_ref(raw):
                hits[col].append(sha)
                jobs.append(
                    {
                        "sha256": sha,
                        "attribute": col,
                        "android_name": android_name,
                        "component_name": "",
                        "component_type": "",
                        "raw_reference": raw,
                    }
                )
        for c in comps.get(sha, []):
            raw = c.get("exported_explicit")
            if is_resource_ref(raw):
                hits["exported_explicit"].append(sha)
                jobs.append(
                    {
                        "sha256": sha,
                        "attribute": "exported_explicit",
                        "android_name": "exported",
                        "component_name": c.get("name") or "",
                        "component_type": c.get("type") or "",
                        "raw_reference": raw,
                    }
                )
    return hits, jobs


def resolve_bool_ref(ref, decoded_dir):
    rec = resolve_decoded_bool_attribute(decoded_dir, ref)
    val = rec["resolved_value"]
    if val in ("true", "false"):
        return val, rec["bool_name"]
    return None, rec["bool_name"] or "unresolved"


def resolve_component_exported(decoded_dir, ctype, full_name):
    man = os.path.join(decoded_dir, "AndroidManifest.xml")
    if not os.path.isfile(man):
        return None, "AndroidManifest.xml missing"
    tree = ET.parse(man)
    root = tree.getroot()
    pkg = root.get("package") or ""
    for el in root.iter():
        if local_name(el.tag) != ctype:
            continue
        name = attr_by_local(el, "name") or ""
        resolved = name
        if name.startswith("."):
            resolved = pkg + name
        elif name and "." not in name:
            resolved = pkg + "." + name
        if resolved != full_name and name != full_name:
            continue
        exp = attr_by_local(el, "exported")
        if exp is None:
            return None, "exported absent on decoded component"
        if str(exp).strip().lower() in ("true", "false"):
            return str(exp).strip().lower(), "decoded_attribute"
        return resolve_bool_ref(exp, decoded_dir)
    return None, "component not found in decoded manifest"


def recover_nsc_facts(sha, decoded_dir):
    man = os.path.join(decoded_dir, "AndroidManifest.xml")
    if not os.path.isfile(man):
        return None, "AndroidManifest.xml missing"
    tree = ET.parse(man)
    root = tree.getroot()
    app = None
    for el in root.iter():
        if local_name(el.tag) == "application":
            app = el
            break
    if app is None:
        return None, "no application element"
    ref = attr_by_local(app, "networkSecurityConfig")
    if not ref:
        return None, "networkSecurityConfig absent on application"
    ref_s = str(ref).strip()
    if not ref_s.startswith("@xml/"):
        return None, "resolved_reference is not @xml/: %r" % (ref_s,)
    name = ref_s[len("@xml/"):]
    if name.endswith(".xml"):
        stem = name[:-4]
    else:
        stem = name
    src = os.path.join(decoded_dir, "res", "xml", stem + ".xml")
    if not os.path.isfile(src):
        return None, "res/xml/%s.xml not found" % stem
    facts = parse_nsc_xml(src)
    facts["sha256"] = sha
    facts["source"] = "apktool"
    return facts, "parsed %s" % src


# --- IO -------------------------------------------------------------------


def load_included():
    shas = []
    path = os.path.join(RESULTS, "analytic_sample.csv")
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            if str(row["included"]) in INCLUDED_VALUES:
                shas.append(str(row["sha256"]).upper())
    return shas


def load_apk_level():
    rows = {}
    path = os.path.join(RESULTS, "apk_level.csv")
    with open(path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames)
        for row in reader:
            rows[str(row["sha256"]).upper()] = row
    return rows, fieldnames


def choose_d_column(fieldnames, decision_log_text):
    candidates = [
        c
        for c in fieldnames
        if "footprint" in c
        or c.startswith("n_packages_")
        or c == "n_sdk_distinct"
    ]
    if D_DECISION_QUOTE not in decision_log_text.replace("\r\n", "\n"):
        raise UnclearDefinition("D-011 quote not found in decision_log.md")
    named_in_entry = [
        c for c in candidates if c == "footprint_strict_pct" and c in fieldnames
    ]
    if named_in_entry != [D_COLUMN]:
        raise UnclearDefinition(
            "D column selection failed; candidates=%s named_in_entry=%s"
            % (candidates, named_in_entry)
        )
    return D_COLUMN, candidates


def load_grouped_csv(path, key="sha256"):
    out = defaultdict(list)
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            out[str(row[key]).upper()].append(row)
    return out


def load_nsc_facts():
    out = {}
    path = os.path.join(RESULTS, "supp2", "nsc_facts.csv")
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            out[str(row["sha256"]).upper()] = row
    return out


def load_extension_entries():
    path = os.path.join(DEFINITIONS, "n_host_extension_denylist_v1.csv")
    entries = []
    with open(path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            entries.append((row["host"] or "").lower().rstrip("."))
    return entries


def load_raw_calls(sha):
    path = os.path.join(cfg.RAW_CALLS_DIR, sha + ".csv.gz")
    rows = []
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            rows.append(
                {
                    "caller_package": row["caller_package"],
                    "target_class": row["target_class"],
                    "target_method": row["target_method"],
                    "n_callsites": int(row["n_callsites"]),
                }
            )
    return rows


def summarise_indicator(name, values):
    present = [v for v in values if v is not None]
    n_miss = sum(1 for v in values if v is None)
    n_non = len(present)
    n_zero = sum(1 for v in present if v == 0)
    if not present:
        return {
            "indicator": name,
            "n_non_missing": n_non,
            "n_missing": n_miss,
            "n_zero": n_zero,
            "min": None,
            "p25": None,
            "median": None,
            "p75": None,
            "max": None,
        }
    arr = np.asarray(present, dtype=float)
    return {
        "indicator": name,
        "n_non_missing": n_non,
        "n_missing": n_miss,
        "n_zero": n_zero,
        "min": float(np.min(arr)),
        "p25": float(np.percentile(arr, 25)),
        "median": float(np.percentile(arr, 50)),
        "p75": float(np.percentile(arr, 75)),
        "max": float(np.max(arr)),
    }


def fmt_cell(v):
    if v is None:
        return ""
    if isinstance(v, float):
        return repr(v) if v != int(v) else str(int(v)) if v.is_integer() and abs(v) < 1e12 else repr(v)
    return str(v)


def write_csv(path, fieldnames, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            out = {}
            for k in fieldnames:
                v = row.get(k, "")
                if v is None:
                    out[k] = ""
                else:
                    out[k] = str(v)
            w.writerow(out)


# --- main computation -----------------------------------------------------


def run_compute(log_lines):
    os.makedirs(INDICATORS_DIR, exist_ok=True)
    freeze_out = os.path.join(INDICATORS_DIR, "indicators_freeze.json")
    if os.path.exists(freeze_out):
        raise IntegrityError("indicators_freeze.json already exists")

    included = load_included()
    if len(included) != 1260:
        raise IntegrityError("included n=%s expected 1260" % len(included))
    apk_rows, apk_fields = load_apk_level()
    dlog = open(os.path.join(DOCS, "decision_log.md"), "r", encoding="utf-8").read()
    d_col, candidates = choose_d_column(apk_fields, dlog.replace("\r\n", "\n"))
    log_lines.append("D_COLUMN %s" % d_col)
    log_lines.append("D_CANDIDATES %s" % json.dumps(candidates))
    log_lines.append("D_DECISION_ENTRY %s" % D_DECISION_ID)
    log_lines.append("D_DECISION_QUOTE %s" % D_DECISION_QUOTE)

    perm_lists = load_permission_lists(
        os.path.join(DEFINITIONS, "dangerous_permissions_v2.csv")
    )
    perms = load_grouped_csv(
        os.path.join(RESULTS, "supp", "permissions_full_long.csv")
    )
    comps = load_grouped_csv(os.path.join(RESULTS, "components_long.csv"))
    nsc_facts = load_nsc_facts()
    extension_entries = load_extension_entries()
    psl = load_psl(os.path.join(DEFINITIONS, "public_suffix_list_9dfbe81.dat"))
    primary_map, axp_map, conditional = load_api_maps()
    catalog = load_catalog()

    hits, ref_jobs = scan_resource_refs(included, apk_rows, comps)
    for attr_name, shas in hits.items():
        uniq = sorted(set(shas))
        log_lines.append(
            "RESOURCE_REF_COUNT %s n=%s n_apps=%s sha256=%s"
            % (attr_name, len(shas), len(uniq), ",".join(uniq))
        )

    resolved_export = {}
    resolved_app = {}
    resource_reports = []
    resolution_rows = []
    nsc_attempt = None
    try:
        os.makedirs(APKTOOL_TMP, exist_ok=True)
        decode_shas = sorted(
            set(j["sha256"] for j in ref_jobs) | {UNRECOVERABLE_NSC_SHA}
        )
        decoded = {}
        for sha in decode_shas:
            try:
                decoded[sha] = apktool_decode(sha, APKTOOL_TMP)
                log_lines.append("APKTOOL_DECODE_OK %s" % sha)
            except Exception as e:
                decoded[sha] = None
                log_lines.append(
                    "APKTOOL_DECODE_FAIL %s %s: %s" % (sha, type(e).__name__, e)
                )
        for job in ref_jobs:
            sha = job["sha256"]
            ddir = decoded.get(sha)
            row = {
                "sha256": sha,
                "attribute": job["attribute"],
                "component_name": job["component_name"],
                "raw_reference": job["raw_reference"],
                "bool_name": "",
                "resolved_value": "unresolved",
                "qualifier_variants": "",
            }
            if not ddir:
                resolution_rows.append(row)
                if job["attribute"] == "exported_explicit":
                    resolved_export[(sha, job["component_type"], job["component_name"])] = None
                else:
                    resolved_app[(sha, job["attribute"])] = None
                resource_reports.append(dict(row, how="apktool decode failed"))
                continue
            if job["attribute"] == "exported_explicit":
                decoded_attr, err = find_decoded_component_attr(
                    ddir, job["component_type"], job["component_name"], "exported"
                )
            else:
                decoded_attr, err = find_decoded_application_attr(
                    ddir, job["android_name"]
                )
            rec = resolve_decoded_bool_attribute(ddir, decoded_attr)
            if err and decoded_attr is None:
                rec = {
                    "bool_name": "",
                    "resolved_value": "unresolved",
                    "qualifier_variants": "",
                }
            row["bool_name"] = rec["bool_name"]
            row["resolved_value"] = rec["resolved_value"]
            row["qualifier_variants"] = rec["qualifier_variants"]
            resolution_rows.append(row)
            resolved_bool = (
                rec["resolved_value"]
                if rec["resolved_value"] in ("true", "false")
                else None
            )
            if job["attribute"] == "exported_explicit":
                resolved_export[
                    (sha, job["component_type"], job["component_name"])
                ] = resolved_bool
            else:
                resolved_app[(sha, job["attribute"])] = resolved_bool
            how = err or rec["resolved_value"]
            resource_reports.append(dict(row, how=how))
            if rec["qualifier_variants"]:
                log_lines.append(
                    "QUALIFIER_VARIANT %s" % json.dumps(row, sort_keys=True)
                )
        ddir = decoded.get(UNRECOVERABLE_NSC_SHA)
        if ddir:
            facts, msg = recover_nsc_facts(UNRECOVERABLE_NSC_SHA, ddir)
            if facts is not None:
                nsc_facts[UNRECOVERABLE_NSC_SHA] = facts
                nsc_attempt = {
                    "sha256": UNRECOVERABLE_NSC_SHA,
                    "status": "recovered",
                    "message": msg,
                }
            else:
                nsc_attempt = {
                    "sha256": UNRECOVERABLE_NSC_SHA,
                    "status": "failed",
                    "message": msg,
                }
        else:
            nsc_attempt = {
                "sha256": UNRECOVERABLE_NSC_SHA,
                "status": "failed",
                "message": "apktool decode failed",
            }
        log_lines.append("NSC_ATTEMPT %s" % json.dumps(nsc_attempt))
        for r in resource_reports:
            log_lines.append("RESOURCE_REF %s" % json.dumps(r))
    finally:
        if os.path.isdir(APKTOOL_TMP):
            empty = os.path.join(INDICATORS_DIR, "_empty_del")
            os.makedirs(empty, exist_ok=True)
            subprocess.run(
                ["robocopy", empty, os.path.abspath(APKTOOL_TMP), "/mir"],
                check=False,
            )
            try:
                os.rmdir(empty)
            except OSError:
                pass
            if os.path.isdir(APKTOOL_TMP):
                try:
                    os.rmdir(APKTOOL_TMP)
                except OSError:
                    shutil.rmtree(
                        "\\\\?\\" + os.path.abspath(APKTOOL_TMP),
                        ignore_errors=True,
                    )

    res_csv = os.path.join(INDICATORS_DIR, "resource_ref_resolutions.csv")
    write_csv(
        res_csv,
        [
            "sha256",
            "attribute",
            "component_name",
            "raw_reference",
            "bool_name",
            "resolved_value",
            "qualifier_variants",
        ],
        resolution_rows,
    )

    rows_out = []
    host_apps = defaultdict(set)
    total_uncastable = 0
    total_anomalies = 0
    for sha in included:
        apk = apk_rows[sha]
        min_sdk, min_st = cast_int(apk.get("min_sdk"))
        target_sdk, tgt_st = cast_int(apk.get("target_sdk"))
        if min_st != "ok":
            raise UnclearDefinition("min_sdk not castable for %s %r" % (sha, apk.get("min_sdk")))
        if tgt_st != "ok":
            raise UnclearDefinition(
                "target_sdk not castable for %s %r" % (sha, apk.get("target_sdk"))
            )
        d_val = float(apk[d_col]) if apk.get(d_col) not in (None, "") else None
        p_vals, n_uncast = compute_p(perms.get(sha, []), min_sdk, perm_lists)
        total_uncastable += n_uncast

        m_exp = 0
        m_exp_sdk = 0
        n_anom = 0
        notes = []
        for c in comps.get(sha, []):
            key = (sha, c["type"], c["name"])
            exp_attr = exported_after_resolution(
                c.get("exported_explicit"), resolved_export.get(key)
            )
            if exp_attr == "exclude_unresolved":
                notes.append(
                    "excluded_unresolved_exported:%s:%s"
                    % (c["type"], c["name"])
                )
                continue
            decision = m_exp_decision(
                exp_attr,
                c.get("has_intent_filter"),
                c.get("type"),
                target_sdk,
                c.get("permission"),
                c.get("readPermission"),
                c.get("writePermission"),
                c.get("is_launcher"),
            )
            if decision == "anomaly":
                n_anom += 1
                notes.append(
                    "m_exp_anomaly:%s:%s" % (c["type"], c["name"])
                )
                continue
            if decision == "unclear":
                raise UnclearDefinition(
                    "exported rule unclear sha=%s type=%s name=%s exported=%r"
                    % (sha, c.get("type"), c.get("name"), c.get("exported_explicit"))
                )
            if decision != "count":
                continue
            m_exp += 1
            if c.get("attribution") == "sdk":
                m_exp_sdk += 1
        total_anomalies += n_anom

        debug_raw = apk.get("debuggable_explicit")
        backup_raw = apk.get("allowBackup_explicit")
        uct_raw = apk.get("usesCleartextTraffic_explicit")
        debug_val = (
            resolved_app.get((sha, "debuggable_explicit"))
            if is_resource_ref(debug_raw)
            else debug_raw
        )
        backup_val = (
            resolved_app.get((sha, "allowBackup_explicit"))
            if is_resource_ref(backup_raw)
            else backup_raw
        )
        uct_val = (
            resolved_app.get((sha, "usesCleartextTraffic_explicit"))
            if is_resource_ref(uct_raw)
            else uct_raw
        )
        if is_resource_ref(debug_raw) and debug_val is None:
            notes.append("F_debug_missing_unresolved_resource_ref")
        if is_resource_ref(backup_raw) and backup_val is None:
            notes.append("F_backup_missing_unresolved_resource_ref")
        if is_resource_ref(uct_raw) and uct_val is None:
            notes.append("usesCleartextTraffic_unresolved_resource_ref")
        f_debug = compute_f_debug(debug_val)
        f_backup = compute_f_backup(backup_val)
        nsc_row = nsc_facts.get(sha)
        f_cleartext = None
        m_flags = None
        if nsc_row is None and sha == UNRECOVERABLE_NSC_SHA:
            notes.append("F_cleartext_missing_unrecoverable_nsc")
        else:
            f_cleartext = compute_f_cleartext(
                nsc_row,
                uct_val,
                target_sdk,
            )
            if None not in (f_debug, f_backup, f_cleartext):
                m_flags = f_debug + f_backup + f_cleartext

        raw_path = os.path.join(cfg.RAW_DIR, sha + ".json")
        obj = load_json(raw_path)
        app_id = obj.get("package") or ""
        cache = {}
        a_vals = compute_a(
            load_raw_calls(sha),
            app_id,
            catalog,
            cache,
            primary_map,
            axp_map,
            conditional,
        )
        n_vals = compute_n(
            obj.get("hosts") or [],
            app_id,
            catalog,
            cache,
            psl,
            extension_entries,
        )
        for host in n_vals.pop("accepted_all_hosts"):
            host_apps[host].add(sha)

        rec = {
            "sha256": sha,
            "D": d_val,
            "P": p_vals["P"],
            "P_all": p_vals["P_all"],
            "P_ext": p_vals["P_ext"],
            "P_declared": p_vals["P_declared"],
            "P_no_storage": p_vals["P_no_storage"],
            "M_exp": m_exp,
            "M_exp_sdk": m_exp_sdk,
            "F_debug": f_debug,
            "F_backup": f_backup,
            "F_cleartext": f_cleartext,
            "M_flags": m_flags,
            "A": a_vals["A"],
            "A_calls": a_vals["A_calls"],
            "A_all": a_vals["A_all"],
            "A_union": a_vals["A_union"],
            "A_noncond": a_vals["A_noncond"],
            "N": n_vals["N"],
            "N_all": n_vals["N_all"],
            "N_frozen": n_vals["N_frozen"],
            "N_reg": n_vals["N_reg"],
            "m_exp_anomalies": n_anom,
            "notes": ";".join(notes),
        }
        rows_out.append(rec)

    pr_p = percentile_ranks([r["P"] for r in rows_out])
    pr_a = percentile_ranks([r["A"] for r in rows_out])
    pr_n = percentile_ranks([r["N"] for r in rows_out])
    pr_d = percentile_ranks([r["D"] for r in rows_out])
    for i, rec in enumerate(rows_out):
        if None in (pr_p[i], pr_a[i], pr_n[i], pr_d[i]):
            rec["R"] = None
        else:
            rec["R"] = 0.25 * pr_p[i] + 0.25 * pr_a[i] + 0.25 * pr_n[i] + 0.25 * pr_d[i]
        if None in (pr_p[i], pr_a[i], pr_n[i]):
            rec["R_minusD"] = None
        else:
            rec["R_minusD"] = (1.0 / 3.0) * pr_p[i] + (1.0 / 3.0) * pr_a[i] + (1.0 / 3.0) * pr_n[i]

    ranked_hosts = sorted(
        ((host, len(apps)) for host, apps in host_apps.items()),
        key=lambda x: (-x[1], x[0]),
    )
    top100 = ranked_hosts[:100]

    out_csv = os.path.join(INDICATORS_DIR, "indicators_v2.csv")
    fields = ["sha256"] + INDICATOR_COLUMNS + ["m_exp_anomalies", "notes"]
    write_csv(out_csv, fields, rows_out)
    audit_csv = os.path.join(INDICATORS_DIR, "n_host_audit_top100.csv")
    write_csv(
        audit_csv,
        ["host", "n_apps"],
        [{"host": h, "n_apps": n} for h, n in top100],
    )

    summaries = []
    for col in INDICATOR_COLUMNS:
        sm = summarise_indicator(col, [r[col] for r in rows_out])
        summaries.append(sm)
        log_lines.append(
            "SUMMARY %s n_non_missing=%s n_missing=%s n_zero=%s min=%s p25=%s median=%s p75=%s max=%s"
            % (
                sm["indicator"],
                sm["n_non_missing"],
                sm["n_missing"],
                sm["n_zero"],
                sm["min"],
                sm["p25"],
                sm["median"],
                sm["p75"],
                sm["max"],
            )
        )
    log_lines.append("MAX_SDK_UNCASTABLE %s" % total_uncastable)
    log_lines.append("M_EXP_ANOMALIES_TOTAL %s" % total_anomalies)
    log_lines.append("N_RESOURCE_REF_ROWS %s" % len(resolution_rows))
    log_lines.append("N_INCLUDED %s" % len(included))
    return {
        "rows": rows_out,
        "summaries": summaries,
        "resource_reports": resource_reports,
        "resolution_rows": resolution_rows,
        "hits": hits,
        "nsc_attempt": nsc_attempt,
        "total_uncastable": total_uncastable,
        "total_anomalies": total_anomalies,
        "d_col": d_col,
        "candidates": candidates,
        "top100": top100,
    }


def write_freeze():
    path = os.path.join(INDICATORS_DIR, "indicators_freeze.json")
    if os.path.exists(path):
        raise IntegrityError("indicators_freeze.json already exists")
    files = {
        "indicators_v2.py": os.path.join(PIPELINE_DIR, "indicators_v2.py"),
        "test_indicators_v2.py": os.path.join(PIPELINE_DIR, "test_indicators_v2.py"),
        "indicators_v2.csv": os.path.join(INDICATORS_DIR, "indicators_v2.csv"),
        "n_host_audit_top100.csv": os.path.join(
            INDICATORS_DIR, "n_host_audit_top100.csv"
        ),
        "run_log.txt": os.path.join(INDICATORS_DIR, "run_log.txt"),
    }
    file_sha = {}
    for name, p in files.items():
        file_sha[p] = file_sha256(p)
        file_sha[name] = file_sha[p]
    rec = {
        "freeze_timestamp_iso": datetime.now(timezone.utc).isoformat(),
        "file_sha256": {
            files["indicators_v2.py"]: file_sha256(files["indicators_v2.py"]),
            files["test_indicators_v2.py"]: file_sha256(files["test_indicators_v2.py"]),
            files["indicators_v2.csv"]: file_sha256(files["indicators_v2.csv"]),
            files["n_host_audit_top100.csv"]: file_sha256(
                files["n_host_audit_top100.csv"]
            ),
            files["run_log.txt"]: file_sha256(files["run_log.txt"]),
            os.path.join(INDICATORS_DIR, "resource_ref_resolutions.csv"): file_sha256(
                os.path.join(INDICATORS_DIR, "resource_ref_resolutions.csv")
            ),
        },
        "statement": (
            "Indicators computed from frozen definitions; no association "
            "between SDK footprint and any outcome indicator computed."
        ),
    }
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(rec, f, indent=2)
        f.write("\n")
    return rec


def main():
    log_lines = []
    try:
        ig = integrity_gate()
        log_lines.append("INTEGRITY_GATE PASS %s" % json.dumps(ig, sort_keys=True))
        print("STEP 0 INTEGRITY_GATE PASS")
        print(json.dumps(ig, indent=2, sort_keys=True))
    except IntegrityError as e:
        sys.stderr.write("STEP 0 STOP %s\n" % e)
        raise
    result = run_compute(log_lines)
    run_log_path = os.path.join(INDICATORS_DIR, "run_log.txt")
    with open(run_log_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(log_lines) + "\n")
    print("STEP 3 wrote indicators_v2.csv n_host_audit_top100.csv resource_ref_resolutions.csv run_log.txt")
    print("D_COLUMN", result["d_col"])
    print("D_CANDIDATES", json.dumps(result["candidates"]))
    print("D_DECISION_ENTRY", D_DECISION_ID)
    print("D_DECISION_QUOTE", D_DECISION_QUOTE)
    print("NSC_ATTEMPT", json.dumps(result["nsc_attempt"]))
    print("MAX_SDK_UNCASTABLE", result["total_uncastable"])
    print("M_EXP_ANOMALIES_TOTAL", result["total_anomalies"])
    for attr_name, shas in result["hits"].items():
        uniq = sorted(set(shas))
        print(
            "RESOURCE_REF_COUNT",
            attr_name,
            "n=%s" % len(shas),
            "n_apps=%s" % len(uniq),
            "sha256=%s" % ",".join(uniq),
        )
    for row in result["resolution_rows"]:
        print("RESOURCE_REF_RESOLUTION", json.dumps(row, sort_keys=True))
    for sm in result["summaries"]:
        print(
            "SUMMARY %s n_non_missing=%s n_missing=%s n_zero=%s min=%s p25=%s median=%s p75=%s max=%s"
            % (
                sm["indicator"],
                sm["n_non_missing"],
                sm["n_missing"],
                sm["n_zero"],
                sm["min"],
                sm["p25"],
                sm["median"],
                sm["p75"],
                sm["max"],
            )
        )
    freeze = write_freeze()
    print("STEP 5 freeze_timestamp_iso", freeze["freeze_timestamp_iso"])
    print(json.dumps(freeze["file_sha256"], indent=2))
    print(json.dumps(freeze, indent=2))
    return result, freeze, log_lines


if __name__ == "__main__":
    main()
