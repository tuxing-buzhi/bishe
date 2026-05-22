import os
import pandas as pd


# 项目根目录：X:\project\Graduation Project
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_ROOT = os.path.join(BASE_DIR, "output")

DATASET_NAME = "test_mixed"

INPUT_FILE = os.path.join(OUTPUT_ROOT, DATASET_NAME, "fused_events.csv")
OUTPUT_CHAIN_FILE = os.path.join(OUTPUT_ROOT, DATASET_NAME, "rule_attack_chains.csv")
OUTPUT_STAT_FILE = os.path.join(OUTPUT_ROOT, DATASET_NAME, "rule_correlation_statistics.csv")


# 规则关联时间窗口，单位：秒
RULE_CHAIN_TIME_WINDOW = 20 * 60


STAGE_ORDER = {
    "Normal": 0,
    "Unknown": 0,

    "Reconnaissance": 1,
    "Credential Access": 2,
    "Initial Access": 3,
    "Exploitation": 3,
    "Execution": 4,
    "Discovery": 5,
    "Lateral Movement": 6,
    "Collection": 7,
    "Command and Control": 8,
}


CRITICAL_STAGES = {
    "Initial Access",
    "Exploitation",
    "Execution",
    "Lateral Movement",
    "Collection",
    "Command and Control"
}


HIGH_RISK_KEYWORDS = {
    "smb_exploit",
    "remote_command",
    "sql_injection",
    "webshell_upload",
    "reverse_shell",
    "ssh_bruteforce",
    "login_success",
    "database_discovery",
    "ms17-010",
    "cmd.exe",
    "accepted password",
    "webshell",
    "trojan",
    "mysql"
}


MEDIUM_RISK_KEYWORDS = {
    "attempt",
    "failed",
    "bruteforce_attempt",
    "sql_injection_attempt",
    "smb_exploit_attempt",
    "ssh_failed_login",
    "service_probe"
}


ATTACK_CHAIN_RULES = [
    {
        "rule_id": "RULE-SMB-001",
        "rule_name": "SMB漏洞利用攻击链",
        "attack_type": "SMB_MULTI_STEP",
        "stages": ["Reconnaissance", "Exploitation", "Execution", "Discovery"],
        "attack_tactics": [
            "Reconnaissance",
            "Initial Access",
            "Execution",
            "Discovery"
        ],
        "attack_techniques": [
            "T1046 Network Service Discovery",
            "T1210 Exploitation of Remote Services",
            "T1059 Command and Scripting Interpreter",
            "T1087 Account Discovery / T1018 Remote System Discovery"
        ],
        "keywords": [
            "port_scan",
            "smb_service_probe",
            "smb_exploit",
            "smb_exploit_attempt",
            "remote_command",
            "system_discovery",
            "445",
            "ms17-010",
            "smb",
            "cmd.exe",
            "whoami",
            "net view"
        ],
        "min_stage_score": 0.20,
        "min_keyword_score": 0.10,
        "min_confidence": 0.25
    },
    {
        "rule_id": "RULE-WEB-001",
        "rule_name": "Web注入到远程控制攻击链",
        "attack_type": "WEB_SQLI_RCE",
        "stages": ["Reconnaissance", "Initial Access", "Execution", "Command and Control"],
        "attack_tactics": [
            "Reconnaissance",
            "Initial Access",
            "Execution",
            "Command and Control"
        ],
        "attack_techniques": [
            "T1595 Active Scanning",
            "T1190 Exploit Public-Facing Application",
            "T1505.003 Web Shell",
            "T1105 Ingress Tool Transfer / T1071 Application Layer Protocol"
        ],
        "keywords": [
            "web_scan",
            "web_probe",
            "directory",
            "enumeration",
            "suspicious user-agent",
            "sql_injection",
            "sql_injection_attempt",
            "webshell_upload",
            "reverse_shell",
            "80",
            "8080",
            "4444",
            "sql",
            "webshell",
            "trojan",
            "reverse shell"
        ],
        "min_stage_score": 0.20,
        "min_keyword_score": 0.10,
        "min_confidence": 0.25
    },
    {
        "rule_id": "RULE-SSH-001",
        "rule_name": "SSH暴力破解攻击链",
        "attack_type": "SSH_BRUTE_FORCE",
        "stages": ["Reconnaissance", "Credential Access", "Initial Access", "Discovery"],
        "attack_tactics": [
            "Reconnaissance",
            "Credential Access",
            "Initial Access",
            "Discovery"
        ],
        "attack_techniques": [
            "T1046 Network Service Discovery",
            "T1110 Brute Force",
            "T1078 Valid Accounts",
            "T1046 Network Service Discovery"
        ],
        "keywords": [
            "ssh_scan",
            "ssh_failed_login",
            "ssh_bruteforce",
            "ssh_bruteforce_attempt",
            "login_success",
            "database_discovery",
            "22",
            "3306",
            "ssh",
            "failed",
            "brute",
            "accepted password",
            "mysql"
        ],
        "min_stage_score": 0.20,
        "min_keyword_score": 0.10,
        "min_confidence": 0.25
    }
]


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def safe_str(value):
    if pd.isna(value):
        return ""
    return str(value)


def split_values(value):
    value = safe_str(value)
    if not value:
        return set()

    result = set()
    for item in value.split(","):
        item = item.strip()
        if item and item not in ["...", "nan", "None", "null"]:
            result.add(item)

    return result


def read_fused_events():
    if not os.path.exists(INPUT_FILE):
        raise FileNotFoundError(f"未找到输入文件：{INPUT_FILE}")

    df = pd.read_csv(INPUT_FILE)

    if df.empty:
        return df

    df["start_time"] = pd.to_datetime(df["start_time"])
    df["end_time"] = pd.to_datetime(df["end_time"])

    numeric_cols = [
        "event_count",
        "max_severity",
        "avg_severity",
        "max_asset_importance",
        "fusion_confidence",
        "is_attack_for_evaluation"
    ]

    for col in numeric_cols:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    text_cols = [
        "sources",
        "src_ips",
        "dst_ips",
        "asset_ids",
        "dst_ports",
        "protocols",
        "event_types",
        "attack_stages",
        "description_summary",
        "label_chain_ids_for_evaluation",
        "attack_families_for_evaluation"
    ]

    for col in text_cols:
        if col in df.columns:
            df[col] = df[col].fillna("").astype(str)

    return df.sort_values("start_time").reset_index(drop=True)


def stage_set(row):
    return split_values(row.get("attack_stages", ""))


def event_text(row):
    fields = [
        row.get("sources", ""),
        row.get("event_types", ""),
        row.get("attack_stages", ""),
        row.get("dst_ports", ""),
        row.get("protocols", ""),
        row.get("description_summary", "")
    ]

    return " ".join([safe_str(x) for x in fields]).lower()


def has_shared_entity(row1, row2):
    src1 = split_values(row1.get("src_ips", ""))
    src2 = split_values(row2.get("src_ips", ""))

    dst1 = split_values(row1.get("dst_ips", ""))
    dst2 = split_values(row2.get("dst_ips", ""))

    asset1 = split_values(row1.get("asset_ids", ""))
    asset2 = split_values(row2.get("asset_ids", ""))

    if src1 and src2 and src1.intersection(src2):
        return True

    if dst1 and dst2 and dst1.intersection(dst2):
        return True

    if asset1 and asset2 and asset1.intersection(asset2):
        return True

    if dst1 and src2 and dst1.intersection(src2):
        return True

    if src1 and dst2 and src1.intersection(dst2):
        return True

    return False


def time_close(row1, row2):
    delta = abs((row2["start_time"] - row1["start_time"]).total_seconds())
    return delta <= RULE_CHAIN_TIME_WINDOW


def get_main_stage(row):
    stages = stage_set(row)
    valid_stages = [s for s in stages if s in STAGE_ORDER]

    if not valid_stages:
        return "Unknown"

    return max(valid_stages, key=lambda s: STAGE_ORDER.get(s, 0))


def stage_order_score(chain_rows):
    stages = []

    for row in chain_rows:
        main_stage = get_main_stage(row)
        stages.append(main_stage)

    if len(stages) <= 1:
        return 0.3

    valid_pairs = 0
    total_pairs = 0

    for i in range(len(stages) - 1):
        total_pairs += 1
        if STAGE_ORDER.get(stages[i + 1], 0) >= STAGE_ORDER.get(stages[i], 0):
            valid_pairs += 1

    if total_pairs == 0:
        return 0.3

    return valid_pairs / total_pairs


def rule_keyword_score(rule, chain_rows):
    text = " ".join([event_text(row) for row in chain_rows])

    if not rule["keywords"]:
        return 0

    hit = 0
    for keyword in rule["keywords"]:
        if keyword.lower() in text:
            hit += 1

    return hit / len(rule["keywords"])


def rule_stage_score(rule, chain_rows):
    all_stages = set()

    for row in chain_rows:
        all_stages.update(stage_set(row))

    expected_stages = set(rule["stages"])

    if not expected_stages:
        return 0

    return len(all_stages.intersection(expected_stages)) / len(expected_stages)


def calculate_rule_confidence(rule, chain_rows):
    stage_score = rule_stage_score(rule, chain_rows)
    keyword_score = rule_keyword_score(rule, chain_rows)
    order_score = stage_order_score(chain_rows)

    avg_fusion_conf = sum([float(row.get("fusion_confidence", 0)) for row in chain_rows]) / len(chain_rows)
    max_severity = max([float(row.get("max_severity", 1)) for row in chain_rows])
    severity_score = min(max_severity / 5.0, 1.0)

    confidence = (
        0.32 * stage_score
        + 0.28 * keyword_score
        + 0.18 * order_score
        + 0.12 * avg_fusion_conf
        + 0.10 * severity_score
    )

    return round(confidence, 4)


def chain_has_minimum_attack_features(chain_rows):
    if len(chain_rows) < 2:
        return False

    all_stages = set()
    max_severity = 0

    for row in chain_rows:
        all_stages.update(stage_set(row))
        max_severity = max(max_severity, float(row.get("max_severity", 0)))

    meaningful_stages = all_stages - {"Normal", "Unknown", ""}

    if not meaningful_stages:
        return False

    if max_severity < 1:
        return False

    return True


def build_candidate_chains(df):
    candidates = []

    work_df = df[
        ~df["attack_stages"].str.contains("Normal", na=False)
        | (df["max_severity"] >= 1)
        | (df["fusion_confidence"] >= 0.25)
    ].copy()

    work_df = work_df.sort_values("start_time").reset_index(drop=True)

    used = set()

    for i in range(len(work_df)):
        if i in used:
            continue

        chain_indices = [i]
        current = work_df.iloc[i]

        for j in range(i + 1, len(work_df)):
            nxt = work_df.iloc[j]

            if not time_close(current, nxt):
                continue

            if not has_shared_entity(current, nxt):
                continue

            current_stage = get_main_stage(current)
            next_stage = get_main_stage(nxt)

            current_order = STAGE_ORDER.get(current_stage, 0)
            next_order = STAGE_ORDER.get(next_stage, 0)

            if next_order + 1 < current_order:
                continue

            chain_indices.append(j)
            current = nxt

        chain_rows = [work_df.iloc[idx].to_dict() for idx in chain_indices]

        if chain_has_minimum_attack_features(chain_rows):
            candidates.append(chain_rows)
            for idx in chain_indices:
                used.add(idx)

    return candidates


def match_best_rule(chain_rows):
    best_rule = None
    best_conf = 0
    best_stage_score = 0
    best_keyword_score = 0

    for rule in ATTACK_CHAIN_RULES:
        stage_score = rule_stage_score(rule, chain_rows)
        keyword_score = rule_keyword_score(rule, chain_rows)
        conf = calculate_rule_confidence(rule, chain_rows)

        min_stage_score = float(rule.get("min_stage_score", 0.20))
        min_keyword_score = float(rule.get("min_keyword_score", 0.10))
        min_confidence = float(rule.get("min_confidence", 0.25))

        if stage_score < min_stage_score:
            continue

        if keyword_score < min_keyword_score:
            continue

        if conf < min_confidence:
            continue

        if conf > best_conf:
            best_conf = conf
            best_rule = rule
            best_stage_score = stage_score
            best_keyword_score = keyword_score

    return best_rule, best_conf, best_stage_score, best_keyword_score


def unique_join_from_rows(chain_rows, column, limit=10):
    values = []

    for row in chain_rows:
        values.extend(list(split_values(row.get(column, ""))))

    values = sorted(set([v for v in values if v]))

    if len(values) > limit:
        values = values[:limit] + ["..."]

    return ",".join(values)


def chain_has_critical_stage(chain_rows):
    all_stages = set()

    for row in chain_rows:
        all_stages.update(stage_set(row))

    return bool(all_stages.intersection(CRITICAL_STAGES))


def keyword_hit_count(chain_rows, keywords):
    text = " ".join([event_text(row) for row in chain_rows])
    count = 0

    for keyword in keywords:
        if keyword.lower() in text:
            count += 1

    return count


def calculate_risk_score(conf, stage_score, keyword_score, chain_rows):
    max_severity = max([float(row.get("max_severity", 1)) for row in chain_rows])
    max_asset_importance = max([float(row.get("max_asset_importance", 1)) for row in chain_rows])
    avg_fusion_conf = sum([float(row.get("fusion_confidence", 0)) for row in chain_rows]) / len(chain_rows)

    severity_score = min(max_severity / 5.0, 1.0)
    asset_score = min(max_asset_importance / 5.0, 1.0)

    has_critical = chain_has_critical_stage(chain_rows)
    high_keyword_hits = keyword_hit_count(chain_rows, HIGH_RISK_KEYWORDS)
    medium_keyword_hits = keyword_hit_count(chain_rows, MEDIUM_RISK_KEYWORDS)

    # 基础风险分数
    if has_critical or high_keyword_hits > 0:
        risk_score = (
            0.38 * conf
            + 0.25 * severity_score
            + 0.17 * asset_score
            + 0.10 * avg_fusion_conf
            + 0.10 * stage_score
        )
    elif medium_keyword_hits > 0 or max_severity >= 2:
        risk_score = (
            0.40 * conf
            + 0.25 * severity_score
            + 0.10 * asset_score
            + 0.10 * avg_fusion_conf
            + 0.15 * stage_score
        )
    else:
        risk_score = (
            0.38 * conf
            + 0.22 * severity_score
            + 0.08 * asset_score
            + 0.10 * avg_fusion_conf
            + 0.22 * stage_score
        )

    risk_score = round(risk_score, 4)

    # 早期探测类链条兜底限制：
    # 没有关键阶段且严重度低时，不应被资产重要度抬成高危。
    if not has_critical and max_severity <= 1:
        risk_score = min(risk_score, 0.49)

    if not has_critical and max_severity <= 2 and high_keyword_hits == 0:
        risk_score = min(risk_score, 0.59)

    return round(risk_score, 4)


def risk_level_from_score(risk_score):
    if risk_score >= 0.75:
        return "高危"
    elif risk_score >= 0.50:
        return "中危"
    else:
        return "低危"


def build_chain_result_rows(candidate_chains):
    result_rows = []

    for idx, chain_rows in enumerate(candidate_chains, start=1):
        best_rule, conf, stage_score, keyword_score = match_best_rule(chain_rows)

        if best_rule is None:
            continue

        start_time = min([row["start_time"] for row in chain_rows])
        end_time = max([row["end_time"] for row in chain_rows])

        max_severity = max([float(row.get("max_severity", 1)) for row in chain_rows])
        max_asset_importance = max([float(row.get("max_asset_importance", 1)) for row in chain_rows])
        avg_fusion_conf = sum([float(row.get("fusion_confidence", 0)) for row in chain_rows]) / len(chain_rows)

        stages = unique_join_from_rows(chain_rows, "attack_stages")
        event_types = unique_join_from_rows(chain_rows, "event_types")
        src_ips = unique_join_from_rows(chain_rows, "src_ips")
        dst_ips = unique_join_from_rows(chain_rows, "dst_ips")
        asset_ids = unique_join_from_rows(chain_rows, "asset_ids")
        fused_ids = ",".join([row["fused_id"] for row in chain_rows])

        risk_score = calculate_risk_score(conf, stage_score, keyword_score, chain_rows)
        risk_level = risk_level_from_score(risk_score)

        result_rows.append({
            "rule_chain_id": f"RULE-CHAIN-{idx:06d}",
            "matched_rule_id": best_rule["rule_id"],
            "matched_rule_name": best_rule["rule_name"],
            "attack_type": best_rule["attack_type"],
            "attack_tactics": ",".join(best_rule["attack_tactics"]),
            "attack_techniques": ",".join(best_rule["attack_techniques"]),
            "start_time": start_time.strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": end_time.strftime("%Y-%m-%d %H:%M:%S"),
            "fused_event_count": len(chain_rows),
            "fused_ids": fused_ids,
            "src_ips": src_ips,
            "dst_ips": dst_ips,
            "asset_ids": asset_ids,
            "event_types": event_types,
            "attack_stages": stages,
            "stage_score": round(stage_score, 4),
            "keyword_score": round(keyword_score, 4),
            "rule_confidence": conf,
            "avg_fusion_confidence": round(avg_fusion_conf, 4),
            "max_severity": int(max_severity),
            "max_asset_importance": int(max_asset_importance),
            "risk_score": risk_score,
            "risk_level": risk_level,

            # 以下字段只用于实验验证，不参与规则判断
            "label_chain_ids_for_evaluation": unique_join_from_rows(chain_rows, "label_chain_ids_for_evaluation"),
            "is_attack_for_evaluation": max([int(row.get("is_attack_for_evaluation", 0)) for row in chain_rows]),
            "attack_families_for_evaluation": unique_join_from_rows(chain_rows, "attack_families_for_evaluation")
        })

    return pd.DataFrame(result_rows)


def build_statistics(df, chain_df, candidate_count):
    total_fused = len(df)
    chain_count = len(chain_df)

    if chain_df.empty:
        return pd.DataFrame([{
            "dataset": DATASET_NAME,
            "total_fused_events": total_fused,
            "candidate_chain_count": candidate_count,
            "rule_attack_chain_count": 0,
            "high_risk_chain_count": 0,
            "medium_risk_chain_count": 0,
            "low_risk_chain_count": 0,
            "avg_rule_confidence": 0,
            "avg_stage_score": 0,
            "avg_keyword_score": 0,
            "avg_risk_score": 0,
            "attack_chain_count_for_evaluation": 0,
            "normal_chain_count_for_evaluation": 0
        }])

    return pd.DataFrame([{
        "dataset": DATASET_NAME,
        "total_fused_events": total_fused,
        "candidate_chain_count": candidate_count,
        "rule_attack_chain_count": chain_count,
        "high_risk_chain_count": int((chain_df["risk_level"] == "高危").sum()),
        "medium_risk_chain_count": int((chain_df["risk_level"] == "中危").sum()),
        "low_risk_chain_count": int((chain_df["risk_level"] == "低危").sum()),
        "avg_rule_confidence": round(float(chain_df["rule_confidence"].mean()), 4),
        "avg_stage_score": round(float(chain_df["stage_score"].mean()), 4),
        "avg_keyword_score": round(float(chain_df["keyword_score"].mean()), 4),
        "avg_risk_score": round(float(chain_df["risk_score"].mean()), 4),
        "attack_chain_count_for_evaluation": int((chain_df["is_attack_for_evaluation"] == 1).sum()),
        "normal_chain_count_for_evaluation": int((chain_df["is_attack_for_evaluation"] == 0).sum())
    }])


def print_family_distribution(chain_df):
    if chain_df.empty:
        return

    family_counter = {}

    for value in chain_df["attack_families_for_evaluation"].fillna("").astype(str):
        families = [x.strip() for x in value.split(",") if x.strip()]
        for family in families:
            family_counter[family] = family_counter.get(family, 0) + 1

    if family_counter:
        print("[INFO] 规则结果中的验证攻击族分布：")
        for family, count in sorted(family_counter.items(), key=lambda x: x[1], reverse=True):
            print(f"       {family}: {count}")


def main():
    print("========== 规则关联分析开始 ==========")

    ensure_dir(os.path.dirname(OUTPUT_CHAIN_FILE))

    df = read_fused_events()

    print(f"[INFO] 输入融合事件簇数：{len(df)}")

    candidate_chains = build_candidate_chains(df)
    print(f"[INFO] 候选攻击链数量：{len(candidate_chains)}")

    chain_df = build_chain_result_rows(candidate_chains)

    if not chain_df.empty:
        chain_df = chain_df.sort_values(
            ["risk_score", "rule_confidence"],
            ascending=[False, False]
        ).reset_index(drop=True)

    stat_df = build_statistics(df, chain_df, len(candidate_chains))

    chain_df.to_csv(OUTPUT_CHAIN_FILE, index=False, encoding="utf-8-sig")
    stat_df.to_csv(OUTPUT_STAT_FILE, index=False, encoding="utf-8-sig")

    print(f"[OK] 规则攻击链输出：{OUTPUT_CHAIN_FILE}")
    print(f"[OK] 规则统计输出：{OUTPUT_STAT_FILE}")

    if not chain_df.empty:
        print(f"[INFO] 规则识别攻击链数量：{len(chain_df)}")
        print(f"[INFO] 高危攻击链数量：{int((chain_df['risk_level'] == '高危').sum())}")
        print(f"[INFO] 中危攻击链数量：{int((chain_df['risk_level'] == '中危').sum())}")
        print(f"[INFO] 低危攻击链数量：{int((chain_df['risk_level'] == '低危').sum())}")
        print(f"[INFO] 平均规则置信度：{round(float(chain_df['rule_confidence'].mean()), 4)}")
        print(f"[INFO] 平均阶段覆盖度：{round(float(chain_df['stage_score'].mean()), 4)}")
        print(f"[INFO] 平均关键词命中度：{round(float(chain_df['keyword_score'].mean()), 4)}")
        print_family_distribution(chain_df)

    print("========== 规则关联分析完成 ==========")


if __name__ == "__main__":
    main()