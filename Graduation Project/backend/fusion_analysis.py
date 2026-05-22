import os
from collections import defaultdict

import pandas as pd


# 项目根目录：X:\project\Graduation Project
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

OUTPUT_ROOT = os.path.join(BASE_DIR, "output")

DATASET_NAMES = [
    "train_normal",
    "val_normal",
    "test_mixed"
]

# 融合时间窗口，单位：秒
# 300 秒 = 5 分钟
TIME_WINDOW_SECONDS = 300


FUSED_COLUMNS = [
    "fused_id",
    "dataset",
    "start_time",
    "end_time",
    "event_count",
    "sources",
    "src_ips",
    "dst_ips",
    "asset_ids",
    "dst_ports",
    "protocols",
    "event_types",
    "attack_stages",
    "max_severity",
    "avg_severity",
    "max_asset_importance",
    "fusion_confidence",
    "description_summary",

    # 以下字段只用于实验验证，后续规则分析不能直接依赖它们
    "label_chain_ids_for_evaluation",
    "is_attack_for_evaluation",
    "attack_families_for_evaluation"
]


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def read_standard_events(dataset_name):
    path = os.path.join(
        OUTPUT_ROOT,
        dataset_name,
        "processed_standard_events.csv"
    )

    if not os.path.exists(path):
        print(f"[WARN] 文件不存在：{path}")
        return pd.DataFrame()

    df = pd.read_csv(path)

    if df.empty:
        return df

    df["timestamp"] = pd.to_datetime(df["timestamp"])

    text_cols = [
        "source", "src_ip", "dst_ip", "src_port", "dst_port",
        "protocol", "event_type", "attack_stage", "asset_id",
        "description", "label_chain_id", "attack_family"
    ]

    for col in text_cols:
        if col in df.columns:
            df[col] = df[col].fillna("").astype(str)

    df["severity"] = pd.to_numeric(df["severity"], errors="coerce").fillna(1)
    df["asset_importance"] = pd.to_numeric(df["asset_importance"], errors="coerce").fillna(1)
    df["is_attack"] = pd.to_numeric(df.get("is_attack", 0), errors="coerce").fillna(0).astype(int)

    df = df.sort_values("timestamp").reset_index(drop=True)

    return df


def make_group_key(row):
    """
    构造融合分组键。

    这里采用“目标资产 + 源IP + 时间窗口”的方式。
    原因：
    1. 多数攻击链围绕同一攻击源和同一目标资产展开；
    2. 时间窗口可以把相近事件聚合起来；
    3. 防火墙、IDS、主机日志字段不同，但都可以映射到 dst_ip / asset_id。
    """
    ts_bucket = int(row["timestamp"].timestamp() // TIME_WINDOW_SECONDS)

    src_ip = row.get("src_ip", "")
    dst_ip = row.get("dst_ip", "")
    asset_id = row.get("asset_id", "")

    # 主机日志可能没有 src_ip，所以此时以目标资产为核心聚合
    if src_ip == "" or src_ip.lower() == "nan":
        src_ip = "UNKNOWN_SRC"

    if asset_id == "" or asset_id.lower() == "nan":
        asset_id = dst_ip

    return f"{ts_bucket}|{src_ip}|{asset_id}"


def unique_join(values, limit=10):
    cleaned = []

    for value in values:
        if pd.isna(value):
            continue

        value = str(value).strip()

        if value == "" or value.lower() in ["nan", "none", "null"]:
            continue

        cleaned.append(value)

    result = sorted(set(cleaned))

    if len(result) > limit:
        result = result[:limit] + ["..."]

    return ",".join(result)


def calculate_fusion_confidence(group_df):
    """
    计算融合置信度。
    置信度不是模型训练结果，而是根据融合证据强度计算的规则评分。

    主要考虑：
    1. 数据源种类越多，置信度越高；
    2. 事件数量越多，置信度越高；
    3. 严重等级越高，置信度越高；
    4. 攻击阶段越丰富，置信度越高。
    """
    source_count = group_df["source"].nunique()
    event_count = len(group_df)
    max_severity = group_df["severity"].max()

    non_normal_stages = group_df[
        group_df["attack_stage"].astype(str) != "Normal"
    ]["attack_stage"].nunique()

    source_score = min(source_count / 3.0, 1.0)
    event_score = min(event_count / 5.0, 1.0)
    severity_score = min(max_severity / 5.0, 1.0)
    stage_score = min(non_normal_stages / 3.0, 1.0)

    confidence = (
        0.35 * source_score
        + 0.25 * event_score
        + 0.25 * severity_score
        + 0.15 * stage_score
    )

    return round(confidence, 4)


def fuse_events(dataset_name, df):
    if df.empty:
        return pd.DataFrame(columns=FUSED_COLUMNS)

    df = df.copy()
    df["fusion_key"] = df.apply(make_group_key, axis=1)

    fused_rows = []

    for idx, (fusion_key, group) in enumerate(df.groupby("fusion_key"), start=1):
        group = group.sort_values("timestamp")

        start_time = group["timestamp"].min()
        end_time = group["timestamp"].max()

        label_chain_ids = unique_join(group.get("label_chain_id", []))
        attack_families = unique_join(group.get("attack_family", []))

        is_attack = int(group.get("is_attack", pd.Series([0])).max())

        description_values = group["description"].dropna().astype(str).tolist()
        description_summary = " | ".join(description_values[:3])

        row = {
            "fused_id": f"FUSED-{dataset_name}-{idx:06d}",
            "dataset": dataset_name,
            "start_time": start_time.strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": end_time.strftime("%Y-%m-%d %H:%M:%S"),
            "event_count": len(group),
            "sources": unique_join(group["source"]),
            "src_ips": unique_join(group["src_ip"]),
            "dst_ips": unique_join(group["dst_ip"]),
            "asset_ids": unique_join(group["asset_id"]),
            "dst_ports": unique_join(group["dst_port"]),
            "protocols": unique_join(group["protocol"]),
            "event_types": unique_join(group["event_type"]),
            "attack_stages": unique_join(group["attack_stage"]),
            "max_severity": int(group["severity"].max()),
            "avg_severity": round(float(group["severity"].mean()), 4),
            "max_asset_importance": int(group["asset_importance"].max()),
            "fusion_confidence": calculate_fusion_confidence(group),
            "description_summary": description_summary,

            # 实验验证字段
            "label_chain_ids_for_evaluation": label_chain_ids,
            "is_attack_for_evaluation": is_attack,
            "attack_families_for_evaluation": attack_families
        }

        fused_rows.append(row)

    fused_df = pd.DataFrame(fused_rows, columns=FUSED_COLUMNS)

    fused_df = fused_df.sort_values(
        ["start_time", "fusion_confidence"],
        ascending=[True, False]
    ).reset_index(drop=True)

    return fused_df


def build_statistics(dataset_name, raw_df, fused_df):
    if raw_df.empty:
        return pd.DataFrame([{
            "dataset": dataset_name,
            "standard_event_count": 0,
            "fused_event_count": 0,
            "compression_ratio": 0,
            "multi_source_fused_count": 0,
            "attack_fused_count_for_evaluation": 0,
            "normal_fused_count_for_evaluation": 0,
            "avg_fusion_confidence": 0
        }])

    standard_event_count = len(raw_df)
    fused_event_count = len(fused_df)

    if standard_event_count == 0:
        compression_ratio = 0
    else:
        compression_ratio = round(fused_event_count / standard_event_count, 4)

    multi_source_count = 0
    if not fused_df.empty:
        multi_source_count = fused_df["sources"].apply(
            lambda x: len([i for i in str(x).split(",") if i.strip()]) >= 2
        ).sum()

    attack_fused_count = 0
    normal_fused_count = 0
    avg_confidence = 0

    if not fused_df.empty:
        attack_fused_count = int((fused_df["is_attack_for_evaluation"] == 1).sum())
        normal_fused_count = int((fused_df["is_attack_for_evaluation"] == 0).sum())
        avg_confidence = round(float(fused_df["fusion_confidence"].mean()), 4)

    return pd.DataFrame([{
        "dataset": dataset_name,
        "standard_event_count": standard_event_count,
        "fused_event_count": fused_event_count,
        "compression_ratio": compression_ratio,
        "multi_source_fused_count": int(multi_source_count),
        "attack_fused_count_for_evaluation": attack_fused_count,
        "normal_fused_count_for_evaluation": normal_fused_count,
        "avg_fusion_confidence": avg_confidence
    }])


def process_one_dataset(dataset_name):
    print(f"\n========== 多源融合数据集：{dataset_name} ==========")

    dataset_output_dir = os.path.join(OUTPUT_ROOT, dataset_name)
    ensure_dir(dataset_output_dir)

    raw_df = read_standard_events(dataset_name)
    fused_df = fuse_events(dataset_name, raw_df)
    stat_df = build_statistics(dataset_name, raw_df, fused_df)

    fused_path = os.path.join(dataset_output_dir, "fused_events.csv")
    stat_path = os.path.join(dataset_output_dir, "fusion_statistics.csv")

    fused_df.to_csv(fused_path, index=False, encoding="utf-8-sig")
    stat_df.to_csv(stat_path, index=False, encoding="utf-8-sig")

    print(f"[OK] 融合事件输出：{fused_path}")
    print(f"[OK] 融合统计输出：{stat_path}")

    print(f"[INFO] 标准化事件数：{len(raw_df)}")
    print(f"[INFO] 融合事件簇数：{len(fused_df)}")

    if not fused_df.empty:
        multi_source_count = fused_df["sources"].apply(
            lambda x: len([i for i in str(x).split(",") if i.strip()]) >= 2
        ).sum()

        print(f"[INFO] 多源融合事件簇数：{multi_source_count}")
        print(f"[INFO] 平均融合置信度：{round(float(fused_df['fusion_confidence'].mean()), 4)}")


def main():
    for dataset_name in DATASET_NAMES:
        process_one_dataset(dataset_name)

    print("\n全部数据集多源融合完成。")


if __name__ == "__main__":
    main()