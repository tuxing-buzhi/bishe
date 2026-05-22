import os
import pandas as pd


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_ROOT = os.path.join(BASE_DIR, "output")

DATASET_NAME = "test_mixed"

RULE_CHAIN_FILE = os.path.join(OUTPUT_ROOT, DATASET_NAME, "rule_attack_chains.csv")
GNN_CHAIN_FILE = os.path.join(OUTPUT_ROOT, DATASET_NAME, "gnn_candidate_chains.csv")

FINAL_CHAIN_FILE = os.path.join(OUTPUT_ROOT, DATASET_NAME, "final_attack_chains.csv")
FINAL_SUMMARY_FILE = os.path.join(OUTPUT_ROOT, DATASET_NAME, "final_situation_summary.csv")


FINAL_COLUMNS = [
    "final_chain_id",
    "source_method",
    "chain_type",
    "attack_type",
    "start_time",
    "end_time",
    "fused_event_count",
    "fused_ids",
    "src_ips",
    "dst_ips",
    "asset_ids",
    "event_types",
    "attack_stages",
    "risk_score",
    "risk_level",
    "evidence_summary",

    "matched_rule_id",
    "matched_rule_name",
    "attack_tactics",
    "attack_techniques",
    "rule_risk_score",
    "rule_risk_level",

    "source_component_id",
    "avg_gnn_anomaly_score",
    "max_gnn_anomaly_score",

    "max_severity",
    "max_asset_importance",

    "label_chain_ids_for_evaluation",
    "is_attack_for_evaluation",
    "attack_families_for_evaluation"
]


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def safe_read_csv(path):
    if not os.path.exists(path):
        print(f"[WARN] 文件不存在：{path}")
        return pd.DataFrame()

    df = pd.read_csv(path)

    if df.empty:
        return df

    return df


def safe_str(value):
    if pd.isna(value):
        return ""
    return str(value)


def normalize_score(value):
    try:
        value = float(value)
    except Exception:
        return 0.0

    if value < 0:
        return 0.0

    if value > 1:
        return 1.0

    return value


def normalize_severity(value):
    try:
        value = float(value)
    except Exception:
        return 1.0

    if value < 1:
        value = 1

    if value > 5:
        value = 5

    return value


def calc_risk_level(risk_score):
    if risk_score >= 0.75:
        return "高危"
    elif risk_score >= 0.50:
        return "中危"
    else:
        return "低危"


def split_values(value):
    value = safe_str(value)
    if not value:
        return []

    result = []
    for item in value.split(","):
        item = item.strip()
        if item and item not in ["...", "nan", "None", "null"]:
            result.append(item)

    return result


def unique_join(values, limit=20):
    result = []

    for value in values:
        for item in split_values(value):
            result.append(item)

    result = sorted(set(result))

    if len(result) > limit:
        result = result[:limit] + ["..."]

    return ",".join(result)


def time_overlap_or_close(row1, row2, max_gap_seconds=300):
    try:
        start1 = pd.to_datetime(row1["start_time"])
        end1 = pd.to_datetime(row1["end_time"])
        start2 = pd.to_datetime(row2["start_time"])
        end2 = pd.to_datetime(row2["end_time"])
    except Exception:
        return False

    latest_start = max(start1, start2)
    earliest_end = min(end1, end2)

    if latest_start <= earliest_end:
        return True

    gap = min(
        abs((start2 - end1).total_seconds()),
        abs((start1 - end2).total_seconds())
    )

    return gap <= max_gap_seconds


def shared_assets_or_ips(row1, row2):
    src1 = set(split_values(row1.get("src_ips", "")))
    src2 = set(split_values(row2.get("src_ips", "")))

    dst1 = set(split_values(row1.get("dst_ips", "")))
    dst2 = set(split_values(row2.get("dst_ips", "")))

    asset1 = set(split_values(row1.get("asset_ids", "")))
    asset2 = set(split_values(row2.get("asset_ids", "")))

    if src1 and src2 and src1.intersection(src2):
        return True

    if dst1 and dst2 and dst1.intersection(dst2):
        return True

    if asset1 and asset2 and asset1.intersection(asset2):
        return True

    return False


def build_rule_final_rows(rule_df):
    rows = []

    if rule_df.empty:
        return rows

    for _, row in rule_df.iterrows():
        rule_confidence = normalize_score(row.get("rule_confidence", 0))
        avg_fusion_confidence = normalize_score(row.get("avg_fusion_confidence", 0))
        rule_risk_score = normalize_score(row.get("risk_score", 0))
        rule_risk_level = safe_str(row.get("risk_level", ""))

        max_severity = normalize_severity(row.get("max_severity", 1))
        max_asset_importance = normalize_severity(row.get("max_asset_importance", 1))

        internal_confidence_score = (
            0.75 * rule_confidence
            + 0.25 * avg_fusion_confidence
        )

        risk_score = (
            0.80 * rule_risk_score
            + 0.20 * internal_confidence_score
        )
        risk_score = round(risk_score, 4)

        if rule_risk_level == "低危" and risk_score < 0.55:
            risk_level = "低危"
        elif rule_risk_level == "中危" and 0.45 <= risk_score < 0.75:
            risk_level = "中危"
        else:
            risk_level = calc_risk_level(risk_score)

        evidence_summary = (
            f"规则识别：{safe_str(row.get('matched_rule_name', ''))}；"
            f"规则风险分数：{rule_risk_score:.4f}；"
            f"最终风险等级：{risk_level}"
        )

        rows.append({
            "final_chain_id": "",
            "source_method": "RULE",
            "chain_type": "RULE_KNOWN_ATTACK",
            "attack_type": safe_str(row.get("attack_type", "")),
            "start_time": safe_str(row.get("start_time", "")),
            "end_time": safe_str(row.get("end_time", "")),
            "fused_event_count": int(row.get("fused_event_count", 0)),
            "fused_ids": safe_str(row.get("fused_ids", "")),
            "src_ips": safe_str(row.get("src_ips", "")),
            "dst_ips": safe_str(row.get("dst_ips", "")),
            "asset_ids": safe_str(row.get("asset_ids", "")),
            "event_types": safe_str(row.get("event_types", "")),
            "attack_stages": safe_str(row.get("attack_stages", "")),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "evidence_summary": evidence_summary,

            "matched_rule_id": safe_str(row.get("matched_rule_id", "")),
            "matched_rule_name": safe_str(row.get("matched_rule_name", "")),
            "attack_tactics": safe_str(row.get("attack_tactics", "")),
            "attack_techniques": safe_str(row.get("attack_techniques", "")),
            "rule_risk_score": rule_risk_score,
            "rule_risk_level": rule_risk_level,

            "source_component_id": "",
            "avg_gnn_anomaly_score": "",
            "max_gnn_anomaly_score": "",

            "max_severity": int(max_severity),
            "max_asset_importance": int(max_asset_importance),

            "label_chain_ids_for_evaluation": safe_str(row.get("label_chain_ids_for_evaluation", "")),
            "is_attack_for_evaluation": int(row.get("is_attack_for_evaluation", 0)),
            "attack_families_for_evaluation": safe_str(row.get("attack_families_for_evaluation", ""))
        })

    return rows


def build_gnn_final_rows(gnn_df):
    rows = []

    if gnn_df.empty:
        return rows

    for _, row in gnn_df.iterrows():
        candidate_confidence = normalize_score(row.get("candidate_confidence", 0))
        avg_gnn_score = normalize_score(row.get("avg_gnn_anomaly_score", 0))
        max_gnn_score = normalize_score(row.get("max_gnn_anomaly_score", 0))
        max_severity = normalize_severity(row.get("max_severity", 1))
        max_asset_importance = normalize_severity(row.get("max_asset_importance", 1))

        severity_score = max_severity / 5.0
        asset_score = max_asset_importance / 5.0

        internal_confidence_score = (
            0.60 * candidate_confidence
            + 0.40 * avg_gnn_score
        )

        risk_score = (
            0.45 * internal_confidence_score
            + 0.25 * max_gnn_score
            + 0.15 * severity_score
            + 0.15 * asset_score
        )
        risk_score = round(risk_score, 4)

        risk_level = calc_risk_level(risk_score)

        evidence_summary = (
            f"GNN异常检测：平均异常分数 {avg_gnn_score:.4f}；"
            f"最高异常分数 {max_gnn_score:.4f}；"
            f"最终风险等级：{risk_level}"
        )

        rows.append({
            "final_chain_id": "",
            "source_method": "GNN",
            "chain_type": safe_str(row.get("chain_type", "GNN_UNKNOWN_OR_COMPLEX")),
            "attack_type": "UNKNOWN_OR_COMPLEX",
            "start_time": safe_str(row.get("start_time", "")),
            "end_time": safe_str(row.get("end_time", "")),
            "fused_event_count": int(row.get("fused_event_count", 0)),
            "fused_ids": safe_str(row.get("fused_ids", "")),
            "src_ips": safe_str(row.get("src_ips", "")),
            "dst_ips": safe_str(row.get("dst_ips", "")),
            "asset_ids": safe_str(row.get("asset_ids", "")),
            "event_types": safe_str(row.get("event_types", "")),
            "attack_stages": safe_str(row.get("attack_stages", "")),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "evidence_summary": evidence_summary,

            "matched_rule_id": "",
            "matched_rule_name": "",
            "attack_tactics": "",
            "attack_techniques": "",
            "rule_risk_score": "",
            "rule_risk_level": "",

            "source_component_id": safe_str(row.get("source_component_id", "")),
            "avg_gnn_anomaly_score": avg_gnn_score,
            "max_gnn_anomaly_score": max_gnn_score,

            "max_severity": int(max_severity),
            "max_asset_importance": int(max_asset_importance),

            "label_chain_ids_for_evaluation": safe_str(row.get("label_chain_ids_for_evaluation", "")),
            "is_attack_for_evaluation": int(row.get("is_attack_for_evaluation", 0)),
            "attack_families_for_evaluation": safe_str(row.get("attack_families_for_evaluation", ""))
        })

    return rows


def remove_duplicate_chains(final_df):
    if final_df.empty:
        return final_df

    method_priority = {
        "RULE": 1,
        "GNN": 0
    }

    final_df["method_priority_tmp"] = final_df["source_method"].map(method_priority).fillna(0)

    final_df = final_df.sort_values(
        ["risk_score", "method_priority_tmp"],
        ascending=[False, False]
    ).reset_index(drop=True)

    keep_indices = []

    for i, row in final_df.iterrows():
        duplicate = False

        row_fused_ids = set(split_values(row.get("fused_ids", "")))

        for kept_idx in keep_indices:
            kept = final_df.iloc[kept_idx]
            kept_fused_ids = set(split_values(kept.get("fused_ids", "")))

            shared_fused = (
                row_fused_ids
                and kept_fused_ids
                and row_fused_ids.intersection(kept_fused_ids)
            )

            time_entity_close = (
                time_overlap_or_close(row, kept)
                and shared_assets_or_ips(row, kept)
            )

            if shared_fused or time_entity_close:
                duplicate = True
                break

        if not duplicate:
            keep_indices.append(i)

    final_df = final_df.iloc[keep_indices].reset_index(drop=True)

    if "method_priority_tmp" in final_df.columns:
        final_df = final_df.drop(columns=["method_priority_tmp"])

    return final_df


def assign_final_ids(final_df):
    if final_df.empty:
        return final_df

    final_df = final_df.sort_values(
        ["risk_score"],
        ascending=[False]
    ).reset_index(drop=True)

    final_df["final_chain_id"] = [
        f"FINAL-CHAIN-{i + 1:06d}" for i in range(len(final_df))
    ]

    return final_df[FINAL_COLUMNS]


def build_situation_summary(final_df, rule_df, gnn_df):
    if final_df.empty:
        rows = [{
            "dataset": DATASET_NAME,
            "rule_chain_count": len(rule_df),
            "gnn_candidate_chain_count": len(gnn_df),
            "final_chain_count": 0,
            "high_risk_count": 0,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "overall_risk_score": 0,
            "overall_risk_level": "无明显风险",
            "top_attack_types": "",
            "top_assets": "",
            "top_src_ips": "",
            "attack_chain_count_for_evaluation": 0,
            "normal_chain_count_for_evaluation": 0
        }]
        return pd.DataFrame(rows)

    high_count = int((final_df["risk_level"] == "高危").sum())
    medium_count = int((final_df["risk_level"] == "中危").sum())
    low_count = int((final_df["risk_level"] == "低危").sum())

    avg_risk = float(final_df["risk_score"].mean())
    max_risk = float(final_df["risk_score"].max())

    overall_risk_score = round(0.60 * max_risk + 0.40 * avg_risk, 4)

    if overall_risk_score >= 0.75:
        overall_risk_level = "高危"
    elif overall_risk_score >= 0.50:
        overall_risk_level = "中危"
    elif overall_risk_score >= 0.25:
        overall_risk_level = "低危"
    else:
        overall_risk_level = "正常"

    top_attack_types = unique_join(final_df["attack_type"], limit=10)
    top_assets = unique_join(final_df["asset_ids"], limit=10)
    top_src_ips = unique_join(final_df["src_ips"], limit=10)

    rows = [{
        "dataset": DATASET_NAME,
        "rule_chain_count": len(rule_df),
        "gnn_candidate_chain_count": len(gnn_df),
        "final_chain_count": len(final_df),
        "high_risk_count": high_count,
        "medium_risk_count": medium_count,
        "low_risk_count": low_count,
        "overall_risk_score": overall_risk_score,
        "overall_risk_level": overall_risk_level,
        "top_attack_types": top_attack_types,
        "top_assets": top_assets,
        "top_src_ips": top_src_ips,
        "attack_chain_count_for_evaluation": int((final_df["is_attack_for_evaluation"] == 1).sum()),
        "normal_chain_count_for_evaluation": int((final_df["is_attack_for_evaluation"] == 0).sum())
    }]

    return pd.DataFrame(rows)


def print_evaluation_distribution(final_df):
    if final_df.empty:
        return

    family_counter = {}

    for value in final_df["attack_families_for_evaluation"].fillna("").astype(str):
        for family in split_values(value):
            family_counter[family] = family_counter.get(family, 0) + 1

    if family_counter:
        print("[INFO] 最终攻击链中的验证攻击族分布：")
        for family, count in sorted(family_counter.items(), key=lambda x: x[1], reverse=True):
            print(f"       {family}: {count}")


def main():
    print("========== 最终规则 + GNN 融合开始 ==========")

    ensure_dir(os.path.dirname(FINAL_CHAIN_FILE))

    rule_df = safe_read_csv(RULE_CHAIN_FILE)
    gnn_df = safe_read_csv(GNN_CHAIN_FILE)

    print(f"[INFO] 规则攻击链输入数量：{len(rule_df)}")
    print(f"[INFO] GNN 候选攻击链输入数量：{len(gnn_df)}")

    final_rows = []
    final_rows.extend(build_rule_final_rows(rule_df))
    final_rows.extend(build_gnn_final_rows(gnn_df))

    final_df = pd.DataFrame(final_rows, columns=FINAL_COLUMNS)

    before_dedup_count = len(final_df)
    final_df = remove_duplicate_chains(final_df)
    after_dedup_count = len(final_df)

    final_df = assign_final_ids(final_df)

    summary_df = build_situation_summary(final_df, rule_df, gnn_df)

    final_df.to_csv(FINAL_CHAIN_FILE, index=False, encoding="utf-8-sig")
    summary_df.to_csv(FINAL_SUMMARY_FILE, index=False, encoding="utf-8-sig")

    print(f"[OK] 最终攻击链输出：{FINAL_CHAIN_FILE}")
    print(f"[OK] 态势汇总输出：{FINAL_SUMMARY_FILE}")

    print(f"[INFO] 融合前攻击链数量：{before_dedup_count}")
    print(f"[INFO] 去重后最终攻击链数量：{after_dedup_count}")

    if not final_df.empty:
        print(f"[INFO] 高危攻击链数量：{int((final_df['risk_level'] == '高危').sum())}")
        print(f"[INFO] 中危攻击链数量：{int((final_df['risk_level'] == '中危').sum())}")
        print(f"[INFO] 低危攻击链数量：{int((final_df['risk_level'] == '低危').sum())}")
        print(f"[INFO] 整体态势风险等级：{summary_df.iloc[0]['overall_risk_level']}")
        print(f"[INFO] 整体态势风险分数：{summary_df.iloc[0]['overall_risk_score']}")
        print_evaluation_distribution(final_df)

    print("========== 最终规则 + GNN 融合完成 ==========")


if __name__ == "__main__":
    main()