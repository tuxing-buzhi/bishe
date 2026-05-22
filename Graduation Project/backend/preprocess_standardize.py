import os
import pandas as pd
from datetime import datetime


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATASET_ROOT = os.path.join(BASE_DIR, "dataset_v2")
OUTPUT_ROOT = os.path.join(BASE_DIR, "output")

DATASET_NAMES = [
    "train_normal",
    "val_normal",
    "test_mixed"
]


STANDARD_COLUMNS = [
    "event_id",
    "timestamp",
    "source",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "event_type",
    "attack_stage",
    "severity",
    "asset_id",
    "asset_importance",
    "description",
    "raw_log_id",
    "label_chain_id",
    "is_attack",
    "attack_family"
]


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def safe_read_csv(path):
    if not os.path.exists(path):
        print(f"[WARN] 文件不存在：{path}")
        return pd.DataFrame()

    return pd.read_csv(path)


def normalize_time(value):
    """
    统一时间格式。
    """
    if pd.isna(value):
        return ""

    try:
        return pd.to_datetime(value).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def normalize_ip(value):
    """
    统一 IP 字段。
    """
    if pd.isna(value):
        return ""

    value = str(value).strip()

    if value.lower() in ["nan", "none", "null"]:
        return ""

    return value


def normalize_port(value):
    """
    统一端口字段。
    """
    if pd.isna(value):
        return ""

    try:
        value = str(value).strip()
        if value == "" or value.lower() in ["nan", "none", "null"]:
            return ""
        return str(int(float(value)))
    except Exception:
        return ""


def normalize_protocol(value):
    if pd.isna(value):
        return "UNKNOWN"

    value = str(value).strip().upper()

    if value == "" or value.lower() in ["nan", "none", "null"]:
        return "UNKNOWN"

    return value


def normalize_severity(value):
    """
    严重等级统一为 1~5。
    """
    try:
        sev = int(float(value))
    except Exception:
        sev = 1

    if sev < 1:
        sev = 1
    if sev > 5:
        sev = 5

    return sev


def build_asset_map(asset_df):
    """
    根据 asset_info.csv 构建 IP 到资产信息的映射。
    """
    asset_map = {}

    if asset_df.empty:
        return asset_map

    for _, row in asset_df.iterrows():
        ip = normalize_ip(row.get("ip", ""))
        if not ip:
            continue

        asset_map[ip] = {
            "asset_id": str(row.get("asset_id", "")),
            "importance": normalize_severity(row.get("importance", 1)),
            "hostname": str(row.get("hostname", "")),
            "os": str(row.get("os", "")),
            "asset_type": str(row.get("asset_type", ""))
        }

    return asset_map


def get_asset_info(asset_map, dst_ip):
    """
    根据目标 IP 关联资产信息。
    """
    dst_ip = normalize_ip(dst_ip)

    if dst_ip in asset_map:
        return asset_map[dst_ip]["asset_id"], asset_map[dst_ip]["importance"]

    return "", 1


def map_ids_attack_stage(category, signature):
    """
    根据 IDS 告警类型和签名映射攻击阶段。
    """
    text = f"{category} {signature}".lower()

    if "scan" in text:
        return "Reconnaissance"
    if "brute" in text or "password" in text:
        return "Credential Access"
    if "sql" in text or "exploit" in text or "smb" in text:
        return "Exploitation"
    if "webshell" in text:
        return "Execution"
    if "trojan" in text or "reverse shell" in text:
        return "Command and Control"
    if "dns" in text:
        return "Command and Control"
    if "low_risk" in text or "info" in text:
        return "Normal"

    return "Unknown"


def map_host_attack_stage(event_type, process_name, command_line):
    """
    根据主机日志映射攻击阶段。
    """
    text = f"{event_type} {process_name} {command_line}".lower()

    if "normal" in text:
        return "Normal"
    if "accepted password" in text or "auth" in text:
        return "Initial Access"
    if "cmd.exe" in text or "powershell" in text or "bash" in text:
        return "Execution"
    if "whoami" in text or "net view" in text or "systeminfo" in text:
        return "Discovery"
    if "mysql" in text or "mysqldump" in text:
        return "Collection"

    return "Unknown"


def map_firewall_attack_stage(description, dst_port):
    """
    防火墙日志本身语义较弱，主要根据描述和端口做粗略映射。
    """
    text = str(description).lower()
    port = normalize_port(dst_port)

    if "normal" in text or "unrelated" in text:
        return "Normal"
    if "scan" in text:
        return "Reconnaissance"
    if port in ["445", "80", "8080", "22"] and "connection related" in text:
        return "Reconnaissance"
    if port in ["4444"]:
        return "Command and Control"
    if port in ["3306"]:
        return "Lateral Movement"

    return "Unknown"


def preprocess_firewall_logs(fw_df, asset_map):
    rows = []

    if fw_df.empty:
        return pd.DataFrame(columns=STANDARD_COLUMNS)

    for _, row in fw_df.iterrows():
        dst_ip = normalize_ip(row.get("dst_ip", ""))
        asset_id, asset_importance = get_asset_info(asset_map, dst_ip)

        dst_port = normalize_port(row.get("dst_port", ""))
        stage = map_firewall_attack_stage(row.get("description", ""), dst_port)

        event = {
            "event_id": f"STD-FW-{row.get('fw_log_id', '')}",
            "timestamp": normalize_time(row.get("timestamp", "")),
            "source": "firewall",
            "src_ip": normalize_ip(row.get("src_ip", "")),
            "dst_ip": dst_ip,
            "src_port": normalize_port(row.get("src_port", "")),
            "dst_port": dst_port,
            "protocol": normalize_protocol(row.get("protocol", "")),
            "event_type": "connection",
            "attack_stage": stage,
            "severity": 1 if stage == "Normal" else 2,
            "asset_id": asset_id,
            "asset_importance": asset_importance,
            "description": str(row.get("description", "")),
            "raw_log_id": str(row.get("fw_log_id", "")),
            "label_chain_id": str(row.get("label_chain_id", "")) if not pd.isna(row.get("label_chain_id", "")) else "",
            "is_attack": int(row.get("is_attack", 0)) if not pd.isna(row.get("is_attack", 0)) else 0,
            "attack_family": str(row.get("attack_family", "normal"))
        }

        rows.append(event)

    return pd.DataFrame(rows, columns=STANDARD_COLUMNS)


def preprocess_ids_logs(ids_df, asset_map):
    rows = []

    if ids_df.empty:
        return pd.DataFrame(columns=STANDARD_COLUMNS)

    for _, row in ids_df.iterrows():
        dst_ip = normalize_ip(row.get("dst_ip", ""))
        asset_id, asset_importance = get_asset_info(asset_map, dst_ip)

        category = str(row.get("category", ""))
        signature = str(row.get("signature", ""))

        stage = str(row.get("attack_stage", ""))
        if stage == "" or stage.lower() in ["nan", "none", "unknown"]:
            stage = map_ids_attack_stage(category, signature)

        event = {
            "event_id": f"STD-IDS-{row.get('ids_log_id', '')}",
            "timestamp": normalize_time(row.get("timestamp", "")),
            "source": "ids",
            "src_ip": normalize_ip(row.get("src_ip", "")),
            "dst_ip": dst_ip,
            "src_port": normalize_port(row.get("src_port", "")),
            "dst_port": normalize_port(row.get("dst_port", "")),
            "protocol": normalize_protocol(row.get("protocol", "")),
            "event_type": category,
            "attack_stage": stage,
            "severity": normalize_severity(row.get("severity", 1)),
            "asset_id": asset_id,
            "asset_importance": asset_importance,
            "description": signature,
            "raw_log_id": str(row.get("ids_log_id", "")),
            "label_chain_id": str(row.get("label_chain_id", "")) if not pd.isna(row.get("label_chain_id", "")) else "",
            "is_attack": int(row.get("is_attack", 0)) if not pd.isna(row.get("is_attack", 0)) else 0,
            "attack_family": str(row.get("attack_family", "normal"))
        }

        rows.append(event)

    return pd.DataFrame(rows, columns=STANDARD_COLUMNS)


def preprocess_host_logs(host_df, asset_map):
    rows = []

    if host_df.empty:
        return pd.DataFrame(columns=STANDARD_COLUMNS)

    for _, row in host_df.iterrows():
        host_ip = normalize_ip(row.get("host_ip", ""))
        asset_id, asset_importance = get_asset_info(asset_map, host_ip)

        event_type = str(row.get("event_type", ""))
        process_name = str(row.get("process_name", ""))
        command_line = str(row.get("command_line", ""))

        stage = str(row.get("attack_stage", ""))
        if stage == "" or stage.lower() in ["nan", "none", "unknown"]:
            stage = map_host_attack_stage(event_type, process_name, command_line)

        event = {
            "event_id": f"STD-HOST-{row.get('host_log_id', '')}",
            "timestamp": normalize_time(row.get("timestamp", "")),
            "source": "host",
            "src_ip": "",
            "dst_ip": host_ip,
            "src_port": "",
            "dst_port": "",
            "protocol": "LOCAL",
            "event_type": event_type,
            "attack_stage": stage,
            "severity": normalize_severity(row.get("severity", 1)),
            "asset_id": asset_id,
            "asset_importance": asset_importance,
            "description": f"{process_name} | {command_line}",
            "raw_log_id": str(row.get("host_log_id", "")),
            "label_chain_id": str(row.get("label_chain_id", "")) if not pd.isna(row.get("label_chain_id", "")) else "",
            "is_attack": int(row.get("is_attack", 0)) if not pd.isna(row.get("is_attack", 0)) else 0,
            "attack_family": str(row.get("attack_family", "normal"))
        }

        rows.append(event)

    return pd.DataFrame(rows, columns=STANDARD_COLUMNS)


def clean_and_deduplicate(df):
    """
    清洗和去重。
    """
    if df.empty:
        return pd.DataFrame(columns=STANDARD_COLUMNS)

    df = df.copy()

    df["timestamp"] = df["timestamp"].apply(normalize_time)
    df = df[df["timestamp"] != ""]

    for col in STANDARD_COLUMNS:
        if col not in df.columns:
            df[col] = ""

    df = df[STANDARD_COLUMNS]

    # 去重依据：来源、时间、源 IP、目标 IP、事件类型、描述
    df = df.drop_duplicates(
        subset=["timestamp", "source", "src_ip", "dst_ip", "event_type", "description"],
        keep="first"
    )

    df = df.sort_values("timestamp").reset_index(drop=True)

    return df


def process_one_dataset(dataset_name):
    input_dir = os.path.join(DATASET_ROOT, dataset_name)
    output_dir = os.path.join(OUTPUT_ROOT, dataset_name)
    ensure_dir(output_dir)

    print(f"\n========== 处理数据集：{dataset_name} ==========")

    asset_path = os.path.join(input_dir, "asset_info.csv")
    fw_path = os.path.join(input_dir, "firewall_logs.csv")
    ids_path = os.path.join(input_dir, "ids_alert_logs.csv")
    host_path = os.path.join(input_dir, "host_event_logs.csv")

    asset_df = safe_read_csv(asset_path)
    fw_df = safe_read_csv(fw_path)
    ids_df = safe_read_csv(ids_path)
    host_df = safe_read_csv(host_path)

    asset_map = build_asset_map(asset_df)

    fw_std = preprocess_firewall_logs(fw_df, asset_map)
    ids_std = preprocess_ids_logs(ids_df, asset_map)
    host_std = preprocess_host_logs(host_df, asset_map)

    standard_df = pd.concat([fw_std, ids_std, host_std], ignore_index=True)
    standard_df = clean_and_deduplicate(standard_df)

    output_path = os.path.join(output_dir, "processed_standard_events.csv")
    standard_df.to_csv(output_path, index=False, encoding="utf-8-sig")

    print(f"[OK] 标准化事件输出：{output_path}")
    print(f"[INFO] 防火墙标准事件数：{len(fw_std)}")
    print(f"[INFO] IDS 标准事件数：{len(ids_std)}")
    print(f"[INFO] 主机标准事件数：{len(host_std)}")
    print(f"[INFO] 去重后标准事件总数：{len(standard_df)}")

    # 输出一个简单统计文件，方便写论文
    stat = {
        "dataset": dataset_name,
        "firewall_events": len(fw_std),
        "ids_events": len(ids_std),
        "host_events": len(host_std),
        "standard_events_after_clean": len(standard_df),
        "attack_events_for_evaluation": int(standard_df["is_attack"].sum()) if "is_attack" in standard_df.columns else 0,
        "normal_events_for_evaluation": int((standard_df["is_attack"] == 0).sum()) if "is_attack" in standard_df.columns else len(standard_df)
    }

    stat_df = pd.DataFrame([stat])
    stat_path = os.path.join(output_dir, "preprocess_statistics.csv")
    stat_df.to_csv(stat_path, index=False, encoding="utf-8-sig")

    print(f"[OK] 预处理统计输出：{stat_path}")


def main():
    ensure_dir(OUTPUT_ROOT)

    for dataset_name in DATASET_NAMES:
        process_one_dataset(dataset_name)

    print("\n全部数据集预处理完成。")


if __name__ == "__main__":
    main()