import os
import sys
import json
import subprocess
from datetime import datetime
from collections import Counter

import pandas as pd
from flask import Flask, render_template, jsonify, request


# =========================
# 基础路径配置
# =========================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
DATASET_DIR = os.path.join(BASE_DIR, "dataset_v2")
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
MODEL_DIR = os.path.join(BASE_DIR, "model_output")

TEST_OUTPUT_DIR = os.path.join(OUTPUT_DIR, "test_mixed")

PYTHON_EXECUTABLE = sys.executable


# =========================
# Flask 初始化
# =========================

app = Flask(
    __name__,
    template_folder=os.path.join(BACKEND_DIR, "templates"),
    static_folder=os.path.join(BACKEND_DIR, "static")
)


# =========================
# 脚本路径配置
# =========================

SCRIPT_GENERATE_DATA = os.path.join(BACKEND_DIR, "generate_test.py")
SCRIPT_PREPROCESS = os.path.join(BACKEND_DIR, "preprocess_standardize.py")
SCRIPT_FUSION = os.path.join(BACKEND_DIR, "fusion_analysis.py")
SCRIPT_RULE = os.path.join(BACKEND_DIR, "rule_correlation.py")
SCRIPT_GNN = os.path.join(BACKEND_DIR, "gnn_anomaly_detection.py")
SCRIPT_FINAL = os.path.join(BACKEND_DIR, "final_fusion_assessment.py")


PIPELINE_SCRIPTS = [
    ("数据预处理与标准化", SCRIPT_PREPROCESS),
    ("多源事件融合", SCRIPT_FUSION),
    ("规则攻击链关联", SCRIPT_RULE),
    ("GNN 异常检测", SCRIPT_GNN),
    ("规则与 GNN 加权融合", SCRIPT_FINAL),
]


# =========================
# 结果文件路径
# =========================

FINAL_ATTACK_CHAINS_FILE = os.path.join(TEST_OUTPUT_DIR, "final_attack_chains.csv")
FINAL_SUMMARY_FILE = os.path.join(TEST_OUTPUT_DIR, "final_situation_summary.csv")
RULE_ATTACK_CHAINS_FILE = os.path.join(TEST_OUTPUT_DIR, "rule_attack_chains.csv")
GNN_CANDIDATE_CHAINS_FILE = os.path.join(TEST_OUTPUT_DIR, "gnn_candidate_chains.csv")
FUSED_EVENTS_FILE = os.path.join(TEST_OUTPUT_DIR, "fused_events.csv")
PREPROCESS_STAT_FILE = os.path.join(TEST_OUTPUT_DIR, "preprocess_statistics.csv")
FUSION_STAT_FILE = os.path.join(TEST_OUTPUT_DIR, "fusion_statistics.csv")


# =========================
# 通用工具函数
# =========================

def file_exists(path):
    return os.path.exists(path) and os.path.isfile(path)


def read_csv_safe(path):
    if not file_exists(path):
        return pd.DataFrame()

    try:
        return pd.read_csv(path)
    except Exception:
        return pd.DataFrame()


def safe_str(value):
    if pd.isna(value):
        return ""
    return str(value)


def split_values(value):
    if pd.isna(value):
        return []

    value = str(value).strip()
    if not value:
        return []

    items = []
    for item in value.split(","):
        item = item.strip()
        if item and item not in ["...", "nan", "None", "null"]:
            items.append(item)

    return items


# =========================
# 前端中文显示映射
# =========================

ATTACK_TYPE_CN_MAP = {
    "SMB_MULTI_STEP": "SMB漏洞利用多步攻击",
    "WEB_SQLI_RCE": "Web注入远程控制攻击",
    "SSH_BRUTE_FORCE": "SSH暴力破解攻击",
    "UNKNOWN_OR_COMPLEX": "未知或复杂攻击",
    "GNN_UNKNOWN_OR_COMPLEX": "未知或复杂攻击",
    "LOW_AND_SLOW_CROSS_HOST": "低慢速跨主机复杂攻击",
    "normal": "正常背景事件",
    "NORMAL": "正常背景事件",
    "": "未知类型"
}

SOURCE_METHOD_CN_MAP = {
    "RULE": "规则关联",
    "GNN": "GNN模型",
    "": "未知来源"
}

STAGE_CN_MAP = {
    "Reconnaissance": "侦察",
    "Initial Access": "初始访问",
    "Credential Access": "凭据访问",
    "Exploitation": "漏洞利用",
    "Execution": "命令执行",
    "Discovery": "主机探测",
    "Lateral Movement": "横向移动",
    "Collection": "数据收集",
    "Command and Control": "命令控制",
    "Normal": "正常行为",
    "Unknown": "未知阶段",
    "": "未知阶段"
}


def attack_type_to_cn(value):
    """
    将后端英文攻击类型转换为前端中文显示。
    """
    value = safe_str(value).strip()

    if not value:
        return "未知类型"

    return ATTACK_TYPE_CN_MAP.get(value, value)


def source_method_to_cn(value):
    """
    将后端来源方法转换为前端中文显示。
    """
    value = safe_str(value).strip()

    if not value:
        return "未知来源"

    return SOURCE_METHOD_CN_MAP.get(value, value)


def stage_to_cn(value):
    """
    将攻击阶段转换为中文显示。
    """
    value = safe_str(value).strip()

    if not value:
        return "未知阶段"

    return STAGE_CN_MAP.get(value, value)


def stage_list_to_cn(value):
    """
    将逗号拼接的攻击阶段列表转换为中文。
    """
    stages = split_values(value)

    if not stages:
        return ""

    return ",".join([stage_to_cn(stage) for stage in stages])


# =========================
# 脚本运行与状态统计
# =========================

def run_script(script_path):
    """
    运行单个后端脚本。
    """
    if not file_exists(script_path):
        return {
            "success": False,
            "script": script_path,
            "stdout": "",
            "stderr": f"脚本不存在：{script_path}",
            "returncode": -1
        }

    try:
        result = subprocess.run(
            [PYTHON_EXECUTABLE, script_path],
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace"
        )

        return {
            "success": result.returncode == 0,
            "script": script_path,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode
        }

    except Exception as e:
        return {
            "success": False,
            "script": script_path,
            "stdout": "",
            "stderr": str(e),
            "returncode": -1
        }


def count_file_rows(path):
    df = read_csv_safe(path)
    return len(df)


def get_dataset_status():
    """
    获取数据集生成状态。
    """
    datasets = ["train_normal", "val_normal", "test_mixed"]

    result = []

    for name in datasets:
        base = os.path.join(DATASET_DIR, name)

        asset_file = os.path.join(base, "asset_info.csv")
        fw_file = os.path.join(base, "firewall_logs.csv")
        ids_file = os.path.join(base, "ids_alert_logs.csv")
        host_file = os.path.join(base, "host_event_logs.csv")
        truth_file = os.path.join(base, "ground_truth_chains.csv")

        result.append({
            "dataset": name,
            "exists": os.path.isdir(base),
            "asset_count": count_file_rows(asset_file),
            "firewall_count": count_file_rows(fw_file),
            "ids_count": count_file_rows(ids_file),
            "host_count": count_file_rows(host_file),
            "truth_chain_count": count_file_rows(truth_file)
        })

    return result


def get_pipeline_status():
    """
    获取分析流程中间文件状态。
    """
    files = [
        ("预处理结果", os.path.join(TEST_OUTPUT_DIR, "processed_standard_events.csv")),
        ("预处理统计", PREPROCESS_STAT_FILE),
        ("多源融合结果", FUSED_EVENTS_FILE),
        ("多源融合统计", FUSION_STAT_FILE),
        ("规则攻击链", RULE_ATTACK_CHAINS_FILE),
        ("GNN 候选攻击链", GNN_CANDIDATE_CHAINS_FILE),
        ("最终攻击链", FINAL_ATTACK_CHAINS_FILE),
        ("态势汇总", FINAL_SUMMARY_FILE),
    ]

    status = []

    for name, path in files:
        status.append({
            "name": name,
            "path": path,
            "exists": file_exists(path),
            "rows": count_file_rows(path)
        })

    return status


# =========================
# 结果统计函数
# =========================

def get_final_summary():
    """
    读取最终态势汇总。
    """
    summary_df = read_csv_safe(FINAL_SUMMARY_FILE)

    if summary_df.empty:
        return {
            "exists": False,
            "overall_risk_score": "",
            "overall_risk_level": "",
            "final_chain_count": 0,
            "high_risk_count": 0,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "rule_chain_count": 0,
            "gnn_candidate_chain_count": 0,
            "top_attack_types": "",
            "top_attack_types_cn": "",
            "top_assets": "",
            "top_src_ips": ""
        }

    row = summary_df.iloc[0]

    top_attack_types = row.get("top_attack_types", "")
    top_attack_types_cn = ",".join([
        attack_type_to_cn(item)
        for item in split_values(top_attack_types)
    ])

    return {
        "exists": True,
        "overall_risk_score": row.get("overall_risk_score", ""),
        "overall_risk_level": row.get("overall_risk_level", ""),
        "final_chain_count": int(row.get("final_chain_count", 0)),
        "high_risk_count": int(row.get("high_risk_count", 0)),
        "medium_risk_count": int(row.get("medium_risk_count", 0)),
        "low_risk_count": int(row.get("low_risk_count", 0)),
        "rule_chain_count": int(row.get("rule_chain_count", 0)),
        "gnn_candidate_chain_count": int(row.get("gnn_candidate_chain_count", 0)),
        "top_attack_types": top_attack_types,
        "top_attack_types_cn": top_attack_types_cn,
        "top_assets": row.get("top_assets", ""),
        "top_src_ips": row.get("top_src_ips", "")
    }


def get_final_chains(limit=100):
    """
    获取最终攻击链表格数据，并将攻击类型、来源方法、攻击阶段转换为中文。
    """
    df = read_csv_safe(FINAL_ATTACK_CHAINS_FILE)

    if df.empty:
        return []

    columns = [
        "final_chain_id",
        "source_method",
        "chain_type",
        "attack_type",
        "src_ips",
        "dst_ips",
        "asset_ids",
        "attack_stages",
        "confidence_score",
        "risk_score",
        "risk_level",
        "start_time",
        "end_time",
        "evidence_summary"
    ]

    existing_columns = [col for col in columns if col in df.columns]
    result_df = df[existing_columns].fillna("").head(limit).copy()

    if "attack_type" in result_df.columns:
        result_df["attack_type_raw"] = result_df["attack_type"]
        result_df["attack_type"] = result_df["attack_type"].apply(attack_type_to_cn)

    if "source_method" in result_df.columns:
        result_df["source_method_raw"] = result_df["source_method"]
        result_df["source_method"] = result_df["source_method"].apply(source_method_to_cn)

    if "attack_stages" in result_df.columns:
        result_df["attack_stages_raw"] = result_df["attack_stages"]
        result_df["attack_stages"] = result_df["attack_stages"].apply(stage_list_to_cn)

    return result_df.to_dict(orient="records")


def get_distribution_data():
    """
    生成前端图表需要的分布数据。
    """
    df = read_csv_safe(FINAL_ATTACK_CHAINS_FILE)

    if df.empty:
        return {
            "risk_level": [],
            "source_method": [],
            "attack_type": [],
            "assets": [],
            "src_ips": []
        }

    risk_counter = Counter(
        df.get("risk_level", pd.Series(dtype=str)).fillna("").astype(str)
    )

    method_series = df.get("source_method", pd.Series(dtype=str)).fillna("").astype(str).apply(source_method_to_cn)
    method_counter = Counter(method_series)

    attack_series = df.get("attack_type", pd.Series(dtype=str)).fillna("").astype(str).apply(attack_type_to_cn)
    attack_counter = Counter(attack_series)

    asset_counter = Counter()
    if "asset_ids" in df.columns:
        for value in df["asset_ids"].fillna("").astype(str):
            for item in split_values(value):
                asset_counter[item] += 1

    src_counter = Counter()
    if "src_ips" in df.columns:
        for value in df["src_ips"].fillna("").astype(str):
            for item in split_values(value):
                src_counter[item] += 1

    return {
        "risk_level": [{"name": k, "value": v} for k, v in risk_counter.items() if k],
        "source_method": [{"name": k, "value": v} for k, v in method_counter.items() if k],
        "attack_type": [{"name": k, "value": v} for k, v in attack_counter.items() if k],
        "assets": [{"name": k, "value": v} for k, v in asset_counter.most_common(10)],
        "src_ips": [{"name": k, "value": v} for k, v in src_counter.most_common(10)]
    }


def build_attack_graph(chain_id=None):
    """
    根据 final_attack_chains.csv 构建 ECharts Graph 数据。
    图谱中的攻击类型、来源方法、攻击阶段全部使用中文展示。
    """
    df = read_csv_safe(FINAL_ATTACK_CHAINS_FILE)

    if df.empty:
        return {
            "nodes": [],
            "links": [],
            "categories": []
        }

    if chain_id:
        df = df[df["final_chain_id"] == chain_id]
    else:
        if "risk_score" in df.columns:
            df = df.sort_values("risk_score", ascending=False).head(10)
        else:
            df = df.head(10)

    nodes = {}
    links = []

    def add_node(node_id, name, category, value=1):
        if node_id not in nodes:
            nodes[node_id] = {
                "id": node_id,
                "name": name,
                "category": category,
                "symbolSize": 35 + min(value * 5, 30)
            }

    def add_link(source, target, label):
        links.append({
            "source": source,
            "target": target,
            "label": {
                "show": True,
                "formatter": label
            }
        })

    for _, row in df.iterrows():
        final_chain_id = safe_str(row.get("final_chain_id", ""))

        attack_type_raw = safe_str(row.get("attack_type", "UNKNOWN"))
        attack_type = attack_type_to_cn(attack_type_raw)

        risk_level = safe_str(row.get("risk_level", ""))

        source_method_raw = safe_str(row.get("source_method", ""))
        source_method = source_method_to_cn(source_method_raw)

        chain_node = f"chain::{final_chain_id}"
        attack_node = f"attack::{final_chain_id}::{attack_type_raw}"
        risk_node = f"risk::{final_chain_id}::{risk_level}"

        add_node(chain_node, f"{final_chain_id}\n{source_method}", "攻击链", 3)
        add_node(attack_node, f"攻击类型\n{attack_type}", "攻击类型", 3)
        add_node(risk_node, f"风险等级\n{risk_level}", "风险等级", 3)

        add_link(chain_node, attack_node, "类型")
        add_link(attack_node, risk_node, "风险")

        for src in split_values(row.get("src_ips", ""))[:3]:
            src_node = f"src::{src}"
            add_node(src_node, f"攻击源\n{src}", "攻击源", 2)
            add_link(src_node, chain_node, "发起")

        for asset in split_values(row.get("asset_ids", ""))[:3]:
            asset_node = f"asset::{asset}"
            add_node(asset_node, f"目标资产\n{asset}", "资产", 2)
            add_link(chain_node, asset_node, "影响")

        previous_stage_node = chain_node
        stages = split_values(row.get("attack_stages", ""))

        for stage in stages[:6]:
            stage_cn = stage_to_cn(stage)
            stage_node = f"stage::{final_chain_id}::{stage}"

            add_node(stage_node, stage_cn, "攻击阶段", 2)
            add_link(previous_stage_node, stage_node, "阶段")

            previous_stage_node = stage_node

    categories = [
        {"name": "攻击源"},
        {"name": "攻击链"},
        {"name": "攻击类型"},
        {"name": "资产"},
        {"name": "攻击阶段"},
        {"name": "风险等级"}
    ]

    return {
        "nodes": list(nodes.values()),
        "links": links,
        "categories": categories
    }


def generate_security_suggestions():
    """
    根据最终攻击链生成安全态势建议。
    这里仍然读取 CSV 中的英文 attack_type，便于规则判断。
    """
    df = read_csv_safe(FINAL_ATTACK_CHAINS_FILE)

    if df.empty:
        return [
            {
                "level": "info",
                "title": "暂无分析结果",
                "content": "当前尚未生成最终攻击链，请先执行数据生成和态势关联分析。"
            }
        ]

    suggestions = []

    attack_types = set(df.get("attack_type", pd.Series(dtype=str)).fillna("").astype(str).tolist())
    risk_levels = set(df.get("risk_level", pd.Series(dtype=str)).fillna("").astype(str).tolist())

    if "高危" in risk_levels:
        suggestions.append({
            "level": "danger",
            "title": "整体风险较高，建议优先处置高危攻击链",
            "content": "系统检测到高危攻击链，建议优先隔离受影响资产，保留关键日志，并对攻击源 IP、目标资产和异常进程进行溯源分析。"
        })

    if "SMB_MULTI_STEP" in attack_types:
        suggestions.append({
            "level": "danger",
            "title": "SMB漏洞利用多步攻击处置建议",
            "content": "检查 445 端口暴露情况，修复 MS17-010 等 SMB 相关漏洞，关闭不必要的 SMB 服务，并排查目标主机是否存在异常命令执行痕迹。"
        })

    if "SSH_BRUTE_FORCE" in attack_types:
        suggestions.append({
            "level": "warning",
            "title": "SSH暴力破解攻击处置建议",
            "content": "建议加强口令复杂度策略，限制 SSH 登录来源，启用登录失败锁定机制，并检查是否存在异常成功登录记录。"
        })

    if "WEB_SQLI_RCE" in attack_types:
        suggestions.append({
            "level": "danger",
            "title": "Web注入远程控制攻击处置建议",
            "content": "建议检查 Web 输入过滤、SQL 注入漏洞和文件上传逻辑，排查 WebShell、反弹 Shell、异常 Web 进程和外联连接。"
        })

    if "UNKNOWN_OR_COMPLEX" in attack_types or "GNN_UNKNOWN_OR_COMPLEX" in attack_types:
        suggestions.append({
            "level": "warning",
            "title": "未知或复杂攻击处置建议",
            "content": "GNN 模块发现疑似未知或复杂攻击事件簇，建议结合异常 DNS、PowerShell 执行、跨主机连接和数据库访问行为进行人工复核。"
        })

    if not suggestions:
        suggestions.append({
            "level": "success",
            "title": "当前未发现明显高危攻击链",
            "content": "当前分析结果未显示明显高危攻击链，建议持续监控安全日志并定期更新规则库和资产信息。"
        })

    return suggestions


# =========================
# 页面路由
# =========================

@app.route("/")
def index():
    summary = get_final_summary()
    pipeline_status = get_pipeline_status()

    return render_template(
        "index.html",
        summary=summary,
        pipeline_status=pipeline_status
    )


@app.route("/generate")
def generate_page():
    dataset_status = get_dataset_status()

    return render_template(
        "generate.html",
        dataset_status=dataset_status
    )


@app.route("/results")
def results_page():
    summary = get_final_summary()
    chains = get_final_chains(limit=100)
    distributions = get_distribution_data()

    return render_template(
        "results.html",
        summary=summary,
        chains=chains,
        distributions=json.dumps(distributions, ensure_ascii=False)
    )


@app.route("/graph")
def graph_page():
    chains = get_final_chains(limit=100)

    return render_template(
        "graph.html",
        chains=chains
    )


@app.route("/suggestions")
def suggestions_page():
    suggestions = generate_security_suggestions()
    summary = get_final_summary()

    return render_template(
        "suggestions.html",
        suggestions=suggestions,
        summary=summary
    )


# =========================
# API 路由
# =========================

@app.route("/api/status")
def api_status():
    return jsonify({
        "dataset_status": get_dataset_status(),
        "pipeline_status": get_pipeline_status(),
        "summary": get_final_summary()
    })


@app.route("/api/generate", methods=["POST"])
def api_generate():
    start = datetime.now()

    result = run_script(SCRIPT_GENERATE_DATA)

    end = datetime.now()

    return jsonify({
        "success": result["success"],
        "message": "数据生成完成" if result["success"] else "数据生成失败",
        "start_time": start.strftime("%Y-%m-%d %H:%M:%S"),
        "end_time": end.strftime("%Y-%m-%d %H:%M:%S"),
        "result": result,
        "dataset_status": get_dataset_status()
    })


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    logs = []
    success = True

    start = datetime.now()

    for step_name, script_path in PIPELINE_SCRIPTS:
        step_result = run_script(script_path)

        logs.append({
            "step": step_name,
            "success": step_result["success"],
            "stdout": step_result["stdout"],
            "stderr": step_result["stderr"],
            "returncode": step_result["returncode"]
        })

        if not step_result["success"]:
            success = False
            break

    end = datetime.now()

    return jsonify({
        "success": success,
        "message": "态势关联分析完成" if success else "态势关联分析失败",
        "start_time": start.strftime("%Y-%m-%d %H:%M:%S"),
        "end_time": end.strftime("%Y-%m-%d %H:%M:%S"),
        "logs": logs,
        "pipeline_status": get_pipeline_status(),
        "summary": get_final_summary()
    })


@app.route("/api/results")
def api_results():
    return jsonify({
        "summary": get_final_summary(),
        "chains": get_final_chains(limit=200),
        "distributions": get_distribution_data()
    })


@app.route("/api/graph")
def api_graph():
    chain_id = request.args.get("chain_id", "").strip()

    if not chain_id:
        chain_id = None

    return jsonify(build_attack_graph(chain_id=chain_id))


@app.route("/api/suggestions")
def api_suggestions():
    return jsonify({
        "summary": get_final_summary(),
        "suggestions": generate_security_suggestions()
    })


# =========================
# 启动入口
# =========================

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )