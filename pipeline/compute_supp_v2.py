import csv
import os
import shutil
import subprocess
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extract_supp_v2
import indicators_v2 as ind
from classify_v2 import load_catalog
import config_v2 as cfg

SUPP_DIR = os.path.join(ind.RESULTS, "indicators_supp")
OUT_CSV = os.path.join(SUPP_DIR, "indicators_supp_v2.csv")
LOG_PATH = os.path.join(SUPP_DIR, "run_log.txt")
APKTOOL_TMP = os.path.join(SUPP_DIR, "apktool_tmp")
AUDIT_PATH = os.path.join(ind.DEFINITIONS, "n_audit_denylist_v1.csv")
LT2_REASON = "lt2_sdk_namespaces"


class SuppError(Exception):
    pass


def log(lines, msg):
    lines.append(msg)
    print(msg)


def load_audit_deny():
    deny = set()
    n_rows = 0
    n_deny = 0
    with open(AUDIT_PATH, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            n_rows += 1
            if str(row.get("decision", "")).strip() == "deny":
                n_deny += 1
                deny.add(row["host"])
    if n_rows != 100:
        raise SuppError("audit file data rows=%s expected 100" % n_rows)
    if n_deny != 17:
        raise SuppError("audit deny rows=%s expected 17" % n_deny)
    return deny


def filter_hosts(host_recs, deny):
    kept = []
    n_removed = 0
    for h in host_recs:
        host = (h.get("host") or "").lower().rstrip(".")
        if host in deny:
            n_removed += 1
            continue
        kept.append(h)
    return kept, n_removed


def compute_n_pair(host_recs, app_id, catalog, cache, psl, extension_entries, deny):
    n_primary = ind.compute_n(
        host_recs, app_id, catalog, cache, psl, extension_entries
    )
    filtered, n_removed = filter_hosts(host_recs, deny)
    n_aud = ind.compute_n(
        filtered, app_id, catalog, cache, psl, extension_entries
    )
    n_primary.pop("accepted_all_hosts", None)
    n_aud.pop("accepted_all_hosts", None)
    return n_primary, n_aud, n_removed


def load_sample_rows():
    included = []
    lt2 = []
    with open(os.path.join(ind.RESULTS, "analytic_sample.csv"), encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            sha = str(row["sha256"]).upper()
            if str(row["included"]) in ind.INCLUDED_VALUES:
                included.append(sha)
            if (
                str(row.get("role", "")).strip().lower() == "primary"
                and str(row.get("exclusion_reason", "")).strip() == LT2_REASON
            ):
                lt2.append(sha)
    return included, lt2


def load_frozen_n():
    out = {}
    path = os.path.join(ind.RESULTS, "indicators", "indicators_v2.csv")
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            out[str(row["sha256"]).upper()] = int(row["N"])
    return out


def remove_apktool_tmp(root):
    if not os.path.isdir(root):
        return
    empty = os.path.join(SUPP_DIR, "_empty_del")
    os.makedirs(empty, exist_ok=True)
    subprocess.run(
        ["robocopy", empty, os.path.abspath(root), "/mir"],
        check=False,
    )
    try:
        os.rmdir(empty)
    except OSError:
        pass
    if os.path.isdir(root):
        try:
            os.rmdir(root)
        except OSError:
            shutil.rmtree(
                "\\\\?\\" + os.path.abspath(root),
                ignore_errors=True,
            )


def resolve_lt2_refs_and_nsc(lt2, apk_rows, comps, log_lines):
    hits, ref_jobs = ind.scan_resource_refs(lt2, apk_rows, comps)
    for attr_name, shas in hits.items():
        uniq = sorted(set(shas))
        log(log_lines, "LT2_RESOURCE_REF_COUNT %s n=%s n_apps=%s" % (
            attr_name, len(shas), len(uniq)
        ))
    nsc_need = []
    for sha in lt2:
        apk = apk_rows[sha]
        nsc_attr = (apk.get("networkSecurityConfig") or "").strip()
        if nsc_attr:
            nsc_need.append(sha)
    log(log_lines, "LT2_NSC_ATTR_NONEMPTY n=%s" % len(nsc_need))
    decode_shas = sorted(set(j["sha256"] for j in ref_jobs) | set(nsc_need))
    log(log_lines, "LT2_APKTOOL_DECODE_N %s" % len(decode_shas))
    resolved_export = {}
    resolved_app = {}
    nsc_facts = {}
    os.makedirs(APKTOOL_TMP, exist_ok=True)
    try:
        decoded = {}
        for sha in decode_shas:
            try:
                decoded[sha] = ind.apktool_decode(sha, APKTOOL_TMP)
                log(log_lines, "LT2_APKTOOL_DECODE_OK %s" % sha)
            except Exception as e:
                decoded[sha] = None
                log(
                    log_lines,
                    "LT2_APKTOOL_DECODE_FAIL %s %s: %s"
                    % (sha, type(e).__name__, e),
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
                if job["attribute"] == "exported_explicit":
                    resolved_export[
                        (sha, job["component_type"], job["component_name"])
                    ] = None
                else:
                    resolved_app[(sha, job["attribute"])] = None
                log(log_lines, "LT2_RESOURCE_REF %s" % row)
                continue
            if job["attribute"] == "exported_explicit":
                decoded_attr, err = ind.find_decoded_component_attr(
                    ddir, job["component_type"], job["component_name"], "exported"
                )
            else:
                decoded_attr, err = ind.find_decoded_application_attr(
                    ddir, job["android_name"]
                )
            rec = ind.resolve_decoded_bool_attribute(ddir, decoded_attr)
            if err and decoded_attr is None:
                rec = {
                    "bool_name": "",
                    "resolved_value": "unresolved",
                    "qualifier_variants": "",
                }
            row["bool_name"] = rec["bool_name"]
            row["resolved_value"] = rec["resolved_value"]
            row["qualifier_variants"] = rec["qualifier_variants"]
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
            log(log_lines, "LT2_RESOURCE_REF %s" % row)
        for sha in nsc_need:
            ddir = decoded.get(sha)
            if not ddir:
                log(
                    log_lines,
                    "LT2_NSC_RECOVERY %s"
                    % {"sha256": sha, "status": "failed", "message": "apktool decode failed"},
                )
                continue
            facts, msg = ind.recover_nsc_facts(sha, ddir)
            if facts is not None:
                nsc_facts[sha] = facts
                log(
                    log_lines,
                    "LT2_NSC_RECOVERY %s"
                    % {"sha256": sha, "status": "recovered", "message": msg},
                )
            else:
                log(
                    log_lines,
                    "LT2_NSC_RECOVERY %s"
                    % {"sha256": sha, "status": "failed", "message": msg},
                )
    finally:
        remove_apktool_tmp(APKTOOL_TMP)
    return resolved_export, resolved_app, nsc_facts


def compute_m_and_flags(sha, apk, comps, target_sdk, resolved_export, resolved_app, nsc_row):
    m_exp = 0
    m_exp_sdk = 0
    n_anom = 0
    notes = []
    for c in comps.get(sha, []):
        key = (sha, c["type"], c["name"])
        exp_attr = ind.exported_after_resolution(
            c.get("exported_explicit"), resolved_export.get(key)
        )
        if exp_attr == "exclude_unresolved":
            notes.append(
                "excluded_unresolved_exported:%s:%s" % (c["type"], c["name"])
            )
            continue
        decision = ind.m_exp_decision(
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
            notes.append("m_exp_anomaly:%s:%s" % (c["type"], c["name"]))
            continue
        if decision == "unclear":
            raise ind.UnclearDefinition(
                "exported rule unclear sha=%s type=%s name=%s exported=%r"
                % (sha, c.get("type"), c.get("name"), c.get("exported_explicit"))
            )
        if decision != "count":
            continue
        m_exp += 1
        if c.get("attribution") == "sdk":
            m_exp_sdk += 1
    debug_raw = apk.get("debuggable_explicit")
    backup_raw = apk.get("allowBackup_explicit")
    uct_raw = apk.get("usesCleartextTraffic_explicit")
    debug_val = (
        resolved_app.get((sha, "debuggable_explicit"))
        if ind.is_resource_ref(debug_raw)
        else debug_raw
    )
    backup_val = (
        resolved_app.get((sha, "allowBackup_explicit"))
        if ind.is_resource_ref(backup_raw)
        else backup_raw
    )
    uct_val = (
        resolved_app.get((sha, "usesCleartextTraffic_explicit"))
        if ind.is_resource_ref(uct_raw)
        else uct_raw
    )
    if ind.is_resource_ref(debug_raw) and debug_val is None:
        notes.append("F_debug_missing_unresolved_resource_ref")
    if ind.is_resource_ref(backup_raw) and backup_val is None:
        notes.append("F_backup_missing_unresolved_resource_ref")
    if ind.is_resource_ref(uct_raw) and uct_val is None:
        notes.append("usesCleartextTraffic_unresolved_resource_ref")
    f_debug = ind.compute_f_debug(debug_val)
    f_backup = ind.compute_f_backup(backup_val)
    f_cleartext = None
    m_flags = None
    if nsc_row is None and (apk.get("networkSecurityConfig") or "").strip():
        notes.append("F_cleartext_missing_unrecoverable_nsc")
    else:
        f_cleartext = ind.compute_f_cleartext(nsc_row, uct_val, target_sdk)
        if None not in (f_debug, f_backup, f_cleartext):
            m_flags = f_debug + f_backup + f_cleartext
    return {
        "M_exp": m_exp,
        "M_exp_sdk": m_exp_sdk,
        "F_debug": f_debug,
        "F_backup": f_backup,
        "F_cleartext": f_cleartext,
        "M_flags": m_flags,
        "m_exp_anomalies": n_anom,
        "notes": ";".join(notes),
    }


def main():
    os.makedirs(SUPP_DIR, exist_ok=True)
    lines = []
    deny = load_audit_deny()
    log(lines, "AUDIT_DENY_N %s" % len(deny))
    included, lt2 = load_sample_rows()
    log(lines, "N_INCLUDED %s" % len(included))
    log(lines, "N_LT2_PRIMARY %s" % len(lt2))
    if len(included) != 1260:
        raise SuppError("included n=%s expected 1260" % len(included))
    if len(lt2) != 57:
        raise SuppError("lt2 primary n=%s expected 57" % len(lt2))

    apk_rows, _fields = ind.load_apk_level()
    perm_lists = ind.load_permission_lists(
        os.path.join(ind.DEFINITIONS, "dangerous_permissions_v2.csv")
    )
    comps = ind.load_grouped_csv(os.path.join(ind.RESULTS, "components_long.csv"))
    extension_entries = ind.load_extension_entries()
    psl = ind.load_psl(os.path.join(ind.DEFINITIONS, "public_suffix_list_9dfbe81.dat"))
    primary_map, axp_map, conditional = ind.load_api_maps()
    catalog = load_catalog()
    frozen_n = load_frozen_n()

    n_audited = {}
    n_mismatch = 0
    n_hosts_removed_total = 0
    for sha in included:
        raw_path = os.path.join(cfg.RAW_DIR, sha + ".json")
        obj = ind.load_json(raw_path)
        app_id = obj.get("package") or ""
        cache = {}
        n_pri, n_aud, n_removed = compute_n_pair(
            obj.get("hosts") or [],
            app_id,
            catalog,
            cache,
            psl,
            extension_entries,
            deny,
        )
        n_hosts_removed_total += n_removed
        expected = frozen_n.get(sha)
        if expected is None or n_pri["N"] != expected:
            n_mismatch += 1
            log(
                lines,
                "N_MISMATCH_INCLUDED %s computed=%s frozen=%s"
                % (sha, n_pri["N"], expected),
            )
        n_audited[sha] = n_aud["N"]
    if n_mismatch:
        raise SuppError("N mismatch vs frozen indicators n=%s" % n_mismatch)
    log(lines, "INCLUDED_N_MATCH 1260")
    log(lines, "INCLUDED_HOST_RECS_REMOVED_BY_AUDIT %s" % n_hosts_removed_total)
    log(lines, "INCLUDED_N_AUDITED_NONEMPTY %s" % sum(1 for v in n_audited.values() if v is not None))

    resolved_export, resolved_app, nsc_facts = resolve_lt2_refs_and_nsc(
        lt2, apk_rows, comps, lines
    )

    lt2_rows = []
    for sha in lt2:
        apk = apk_rows[sha]
        min_sdk, min_st = ind.cast_int(apk.get("min_sdk"))
        target_sdk, tgt_st = ind.cast_int(apk.get("target_sdk"))
        if min_st != "ok":
            raise ind.UnclearDefinition(
                "min_sdk not castable for %s %r" % (sha, apk.get("min_sdk"))
            )
        if tgt_st != "ok":
            raise ind.UnclearDefinition(
                "target_sdk not castable for %s %r" % (sha, apk.get("target_sdk"))
            )
        d_val = (
            float(apk[ind.D_COLUMN])
            if apk.get(ind.D_COLUMN) not in (None, "")
            else None
        )
        perm_rows, _app_row, err = extract_supp_v2.extract_one(sha)
        if err is not None:
            raise SuppError("extract_one failed %s %s" % (sha, err))
        log(lines, "LT2_PERM_ROWS %s n=%s" % (sha, len(perm_rows)))
        p_vals, n_uncast = ind.compute_p(perm_rows, min_sdk, perm_lists)
        if n_uncast:
            log(lines, "LT2_MAXSDK_UNCASTABLE %s n=%s" % (sha, n_uncast))
        mvals = compute_m_and_flags(
            sha,
            apk,
            comps,
            target_sdk,
            resolved_export,
            resolved_app,
            nsc_facts.get(sha),
        )
        raw_path = os.path.join(cfg.RAW_DIR, sha + ".json")
        obj = ind.load_json(raw_path)
        app_id = obj.get("package") or ""
        cache = {}
        a_vals = ind.compute_a(
            ind.load_raw_calls(sha),
            app_id,
            catalog,
            cache,
            primary_map,
            axp_map,
            conditional,
        )
        n_pri, n_aud, n_removed = compute_n_pair(
            obj.get("hosts") or [],
            app_id,
            catalog,
            cache,
            psl,
            extension_entries,
            deny,
        )
        log(lines, "LT2_HOST_RECS_REMOVED_BY_AUDIT %s n=%s" % (sha, n_removed))
        rec = {
            "sha256": sha,
            "sample": "lt2_primary",
            "N_audited": n_aud["N"],
            "D": d_val,
            "P": p_vals["P"],
            "P_all": p_vals["P_all"],
            "P_ext": p_vals["P_ext"],
            "P_declared": p_vals["P_declared"],
            "P_no_storage": p_vals["P_no_storage"],
            "M_exp": mvals["M_exp"],
            "M_exp_sdk": mvals["M_exp_sdk"],
            "F_debug": mvals["F_debug"],
            "F_backup": mvals["F_backup"],
            "F_cleartext": mvals["F_cleartext"],
            "M_flags": mvals["M_flags"],
            "A": a_vals["A"],
            "A_calls": a_vals["A_calls"],
            "A_all": a_vals["A_all"],
            "A_union": a_vals["A_union"],
            "A_noncond": a_vals["A_noncond"],
            "N": n_pri["N"],
            "N_all": n_pri["N_all"],
            "N_frozen": n_pri["N_frozen"],
            "N_reg": n_pri["N_reg"],
            "m_exp_anomalies": mvals["m_exp_anomalies"],
            "notes": mvals["notes"],
        }
        n_audited[sha] = n_aud["N"]
        lt2_rows.append(rec)

    pr_p = ind.percentile_ranks([r["P"] for r in lt2_rows])
    pr_a = ind.percentile_ranks([r["A"] for r in lt2_rows])
    pr_n = ind.percentile_ranks([r["N"] for r in lt2_rows])
    pr_d = ind.percentile_ranks([r["D"] for r in lt2_rows])
    for i, rec in enumerate(lt2_rows):
        if None in (pr_p[i], pr_a[i], pr_n[i], pr_d[i]):
            rec["R"] = None
        else:
            rec["R"] = (
                0.25 * pr_p[i]
                + 0.25 * pr_a[i]
                + 0.25 * pr_n[i]
                + 0.25 * pr_d[i]
            )
        if None in (pr_p[i], pr_a[i], pr_n[i]):
            rec["R_minusD"] = None
        else:
            rec["R_minusD"] = (
                (1.0 / 3.0) * pr_p[i]
                + (1.0 / 3.0) * pr_a[i]
                + (1.0 / 3.0) * pr_n[i]
            )

    out_rows = []
    fields = (
        ["sha256", "sample", "N_audited"]
        + list(ind.INDICATOR_COLUMNS)
        + ["m_exp_anomalies", "notes"]
    )
    for sha in included:
        out_rows.append(
            {
                "sha256": sha,
                "sample": "included",
                "N_audited": n_audited[sha],
            }
        )
    out_rows.extend(lt2_rows)
    ind.write_csv(OUT_CSV, fields, out_rows)
    log(lines, "WROTE %s n_rows=%s" % (OUT_CSV, len(out_rows)))
    log(lines, "LT2_INDICATOR_ROWS %s" % len(lt2_rows))
    with open(LOG_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("WROTE_LOG", LOG_PATH)


if __name__ == "__main__":
    main()
