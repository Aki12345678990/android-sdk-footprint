import json
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_v2 as cfg

EXCLUSION_REASONS = (
    "parse_failure",
    "lt2_sdk_namespaces",
    "reserve_not_needed",
    "apk_missing",
)


def ineligibility_reason(sha, apk_by_sha):
    raw_json = os.path.join(cfg.RAW_DIR, sha + ".json")
    raw_calls = os.path.join(cfg.RAW_CALLS_DIR, sha + ".csv.gz")
    err_json = os.path.join(cfg.RAW_DIR, sha + ".error.json")
    has_json = os.path.exists(raw_json)
    has_calls = os.path.exists(raw_calls)
    has_err = os.path.exists(err_json)
    if has_err:
        return "parse_failure"
    if not has_json and not has_err:
        return "apk_missing"
    if has_json and not has_calls:
        return "parse_failure"
    row = apk_by_sha.get(sha)
    if row is None:
        return "parse_failure"
    n_sdk = row.get("n_packages_sdk")
    if pd.isna(n_sdk):
        return "parse_failure"
    if float(n_sdk) < 2:
        return "lt2_sdk_namespaces"
    return None


def empty_reason_counts():
    return {
        "parse_failure": 0,
        "lt2_sdk_namespaces": 0,
        "apk_missing": 0,
    }


def flow_block(primary_drawn, prim_ex, reserves_examined, res_ex, reserves_used, shortfall):
    return {
        "primary_drawn": primary_drawn,
        "primary_excluded": prim_ex,
        "reserves_examined": reserves_examined,
        "reserves_excluded": res_ex,
        "reserves_used": reserves_used,
        "final_n": (primary_drawn - sum(prim_ex.values())) + reserves_used,
        "shortfall": shortfall,
    }


def main():
    sample = pd.read_csv(cfg.SAMPLE_CSV)
    sample["sha256"] = sample["sha256"].astype(str).str.upper()
    sample["role"] = sample["role"].astype(str)
    sample["stratum"] = sample["stratum"].astype(str)
    sample["draw_rank"] = pd.to_numeric(sample["draw_rank"], errors="raise")

    apk = pd.read_csv(os.path.join(cfg.RESULTS_V2, "apk_level.csv"))
    apk["sha256"] = apk["sha256"].astype(str).str.upper()
    apk_by_sha = {r["sha256"]: r for r in apk.to_dict(orient="records")}

    reasons = {}
    eligible = {}
    for sha in sample["sha256"].tolist():
        why = ineligibility_reason(sha, apk_by_sha)
        reasons[sha] = why
        eligible[sha] = why is None

    out_rows = []
    by_stratum = {}
    tot_prim_ex = empty_reason_counts()
    tot_res_ex = empty_reason_counts()
    tot_primary_drawn = 0
    tot_reserves_examined = 0
    tot_reserves_used = 0
    tot_shortfall = 0

    for stratum, g in sample.groupby("stratum", sort=True):
        prim = g[g["role"] == "primary"].sort_values("draw_rank")
        resv = g[g["role"] == "reserve"].sort_values("draw_rank")
        prim_shas = prim["sha256"].tolist()
        res_shas = resv["sha256"].tolist()

        ineligible_prim = [s for s in prim_shas if not eligible[s]]
        n_need = len(ineligible_prim)

        used = []
        examined = []
        for s in res_shas:
            if len(used) >= n_need:
                break
            examined.append(s)
            if eligible[s]:
                used.append(s)

        used_set = set(used)
        examined_set = set(examined)
        shortfall = n_need - len(used)

        prim_ex = empty_reason_counts()
        for s in prim_shas:
            if eligible[s]:
                out_rows.append({
                    "sha256": s,
                    "stratum": stratum,
                    "role": "primary",
                    "draw_rank": int(g.loc[g["sha256"] == s, "draw_rank"].iloc[0]),
                    "included": True,
                    "exclusion_reason": "",
                })
            else:
                why = reasons[s]
                prim_ex[why] += 1
                out_rows.append({
                    "sha256": s,
                    "stratum": stratum,
                    "role": "primary",
                    "draw_rank": int(g.loc[g["sha256"] == s, "draw_rank"].iloc[0]),
                    "included": False,
                    "exclusion_reason": why,
                })

        res_ex = empty_reason_counts()
        for s in res_shas:
            rank = int(g.loc[g["sha256"] == s, "draw_rank"].iloc[0])
            if s in used_set:
                out_rows.append({
                    "sha256": s,
                    "stratum": stratum,
                    "role": "reserve",
                    "draw_rank": rank,
                    "included": True,
                    "exclusion_reason": "",
                })
            elif s in examined_set:
                why = reasons[s]
                res_ex[why] += 1
                out_rows.append({
                    "sha256": s,
                    "stratum": stratum,
                    "role": "reserve",
                    "draw_rank": rank,
                    "included": False,
                    "exclusion_reason": why,
                })
            else:
                out_rows.append({
                    "sha256": s,
                    "stratum": stratum,
                    "role": "reserve",
                    "draw_rank": rank,
                    "included": False,
                    "exclusion_reason": "reserve_not_needed",
                })

        block = flow_block(
            len(prim_shas), prim_ex, len(examined), res_ex, len(used), shortfall
        )
        by_stratum[stratum] = block
        tot_primary_drawn += len(prim_shas)
        tot_reserves_examined += len(examined)
        tot_reserves_used += len(used)
        tot_shortfall += shortfall
        for k in tot_prim_ex:
            tot_prim_ex[k] += prim_ex[k]
            tot_res_ex[k] += res_ex[k]

    out = pd.DataFrame(out_rows, columns=[
        "sha256", "stratum", "role", "draw_rank", "included", "exclusion_reason",
    ])
    out = out.merge(
        sample[["sha256"]].assign(_ord=range(len(sample))),
        on="sha256",
        how="left",
    ).sort_values(["stratum", "role", "draw_rank"]).drop(columns=["_ord"])
    out_path = os.path.join(cfg.RESULTS_V2, "analytic_sample.csv")
    out.to_csv(out_path, index=False)

    flow = {
        "total": flow_block(
            tot_primary_drawn,
            tot_prim_ex,
            tot_reserves_examined,
            tot_res_ex,
            tot_reserves_used,
            tot_shortfall,
        ),
        "by_stratum": by_stratum,
    }
    flow_path = os.path.join(cfg.RESULTS_V2, "consort_flow.json")
    with open(flow_path, "w", encoding="utf-8") as f:
        json.dump(flow, f, indent=2)
        f.write("\n")

    print("analytic_sample_rows", len(out))
    print("analytic_sample_included", int(out["included"].sum()))
    print("exclusion_reason_counts")
    print(out["exclusion_reason"].value_counts(dropna=False).to_string())
    print("wrote", out_path)
    print("wrote", flow_path)


if __name__ == "__main__":
    main()
