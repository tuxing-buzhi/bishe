import os
import json
import random
from collections import defaultdict, deque

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F


# 项目根目录：X:\project\Graduation Project
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_ROOT = os.path.join(BASE_DIR, "output")
MODEL_DIR = os.path.join(BASE_DIR, "model_output")

TRAIN_DATASET = "train_normal"
VAL_DATASET = "val_normal"
TEST_DATASET = "test_mixed"

TRAIN_FILE = os.path.join(OUTPUT_ROOT, TRAIN_DATASET, "fused_events.csv")
VAL_FILE = os.path.join(OUTPUT_ROOT, VAL_DATASET, "fused_events.csv")
TEST_FILE = os.path.join(OUTPUT_ROOT, TEST_DATASET, "fused_events.csv")

RULE_CHAIN_FILE = os.path.join(OUTPUT_ROOT, TEST_DATASET, "rule_attack_chains.csv")

MODEL_FILE = os.path.join(MODEL_DIR, "gnn_graph_autoencoder.pt")
PREPROCESS_FILE = os.path.join(MODEL_DIR, "gnn_preprocess.json")

TEST_NODE_SCORE_FILE = os.path.join(OUTPUT_ROOT, TEST_DATASET, "gnn_event_scores.csv")
TEST_COMPONENT_FILE = os.path.join(OUTPUT_ROOT, TEST_DATASET, "gnn_anomaly_components.csv")
TEST_CANDIDATE_CHAIN_FILE = os.path.join(OUTPUT_ROOT, TEST_DATASET, "gnn_candidate_chains.csv")
VAL_SCORE_FILE = os.path.join(OUTPUT_ROOT, VAL_DATASET, "gnn_validation_scores.csv")

RANDOM_SEED = 42

# 事件图构建时间窗口，单位：秒
GRAPH_TIME_WINDOW_SECONDS = 5 * 60

# 每个节点最多保留多少条边，避免图过密
MAX_EDGES_PER_NODE = 20

# GNN 参数
HIDDEN_DIM = 64
EMBED_DIM = 32
EPOCHS = 120
LEARNING_RATE = 0.01
NEGATIVE_SAMPLE_RATIO = 1.0

# 异常阈值分位数，使用 val_normal 的 95% 分位数
ANOMALY_QUANTILE = 0.95

torch.manual_seed(RANDOM_SEED)
np.random.seed(RANDOM_SEED)
random.seed(RANDOM_SEED)


ANOMALY_COMPONENT_COLUMNS = [
    "gnn_component_id",
    "start_time",
    "end_time",
    "event_count",
    "fused_ids",
    "sources",
    "src_ips",
    "dst_ips",
    "asset_ids",
    "event_types",
    "attack_stages",
    "max_severity",
    "max_asset_importance",
    "avg_fusion_confidence",
    "avg_gnn_anomaly_score",
    "max_gnn_anomaly_score",
    "gnn_threshold",
    "is_anomaly",
    "excluded_rule_covered_event_count",
    "label_chain_ids_for_evaluation",
    "is_attack_for_evaluation",
    "attack_families_for_evaluation"
]


GNN_CHAIN_COLUMNS = [
    "gnn_chain_id",
    "source_component_id",
    "chain_type",
    "start_time",
    "end_time",
    "fused_event_count",
    "fused_ids",
    "src_ips",
    "dst_ips",
    "asset_ids",
    "event_types",
    "attack_stages",
    "avg_gnn_anomaly_score",
    "max_gnn_anomaly_score",
    "candidate_confidence",
    "max_severity",
    "max_asset_importance",
    "risk_level",
    "label_chain_ids_for_evaluation",
    "is_attack_for_evaluation",
    "attack_families_for_evaluation"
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
        return []

    result = []
    for item in value.split(","):
        item = item.strip()
        if item and item not in ["...", "nan", "None", "null"]:
            result.append(item)

    return result


def unique_join(values, limit=10):
    cleaned = []

    for value in values:
        if pd.isna(value):
            continue

        for item in str(value).split(","):
            item = item.strip()
            if item and item not in ["...", "nan", "None", "null"]:
                cleaned.append(item)

    result = sorted(set(cleaned))

    if len(result) > limit:
        result = result[:limit] + ["..."]

    return ",".join(result)


def read_fused_events(path):
    if not os.path.exists(path):
        raise FileNotFoundError(f"未找到文件：{path}")

    df = pd.read_csv(path)

    if df.empty:
        return df

    df["start_time"] = pd.to_datetime(df["start_time"])
    df["end_time"] = pd.to_datetime(df["end_time"])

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

    return df.sort_values("start_time").reset_index(drop=True)


def load_rule_covered_fused_ids():
    """
    读取规则模块已经识别出的攻击链，提取其中使用过的 fused_id。
    GNN 候选链阶段排除这些事件簇，以符合“对未被规则覆盖的事件簇进行 GNN 异常检测”的设计。
    """
    if not os.path.exists(RULE_CHAIN_FILE):
        print(f"[WARN] 未找到规则攻击链文件：{RULE_CHAIN_FILE}")
        print("[WARN] GNN 将不会排除规则已覆盖事件。")
        return set()

    rule_df = pd.read_csv(RULE_CHAIN_FILE)

    if rule_df.empty or "fused_ids" not in rule_df.columns:
        return set()

    covered = set()

    for value in rule_df["fused_ids"].fillna("").astype(str):
        for fused_id in split_values(value):
            covered.add(fused_id)

    print(f"[INFO] 规则模块已覆盖 fused_id 数量：{len(covered)}")
    return covered


def build_vocab(train_df):
    """
    使用 train_normal 构建特征词表。
    测试集中出现的新事件类型、阶段、协议等会映射到 UNK。
    """
    multi_cols = [
        "sources",
        "protocols",
        "event_types",
        "attack_stages"
    ]

    vocab = {}

    for col in multi_cols:
        values = set()

        for item in train_df[col].fillna("").astype(str):
            for v in split_values(item):
                values.add(v)

        sorted_values = sorted(values)

        vocab[col] = {
            "values": sorted_values,
            "unk": f"{col}__UNK"
        }

    return vocab


def numeric_stats(train_df):
    numeric_cols = [
        "event_count",
        "max_severity",
        "avg_severity",
        "max_asset_importance",
        "fusion_confidence"
    ]

    stats = {}

    for col in numeric_cols:
        mean = float(train_df[col].mean())
        std = float(train_df[col].std())

        if std == 0 or np.isnan(std):
            std = 1.0

        stats[col] = {
            "mean": mean,
            "std": std
        }

    return stats


def make_features(df, vocab, stats):
    """
    将融合事件簇转换为节点特征。
    """
    features = []

    numeric_cols = [
        "event_count",
        "max_severity",
        "avg_severity",
        "max_asset_importance",
        "fusion_confidence"
    ]

    for _, row in df.iterrows():
        vec = []

        for col in numeric_cols:
            value = float(row.get(col, 0))
            mean = stats[col]["mean"]
            std = stats[col]["std"]
            vec.append((value - mean) / std)

        for col, info in vocab.items():
            values = split_values(row.get(col, ""))
            known_values = info["values"]
            value_set = set(values)

            for known in known_values:
                vec.append(1.0 if known in value_set else 0.0)

            has_unknown = any(v not in known_values for v in value_set)
            vec.append(1.0 if has_unknown else 0.0)

        features.append(vec)

    return torch.tensor(np.array(features, dtype=np.float32), dtype=torch.float32)


def share_entity(row1, row2):
    """
    判断两个融合事件簇是否共享实体。

    改进点：
    1. 不再因为“端口相同”就连边；
    2. 保留 src_ip、dst_ip、asset_id 相同关系；
    3. 增加 src_ip 与 dst_ip 的交叉关系，用于发现横向移动。
       例如：A 被攻陷后，A 又访问 B。
    """
    src1 = set(split_values(row1.get("src_ips", "")))
    src2 = set(split_values(row2.get("src_ips", "")))

    dst1 = set(split_values(row1.get("dst_ips", "")))
    dst2 = set(split_values(row2.get("dst_ips", "")))

    asset1 = set(split_values(row1.get("asset_ids", "")))
    asset2 = set(split_values(row2.get("asset_ids", "")))

    # 源 IP 相同
    if src1 and src2 and src1.intersection(src2):
        return True

    # 目标 IP 相同
    if dst1 and dst2 and dst1.intersection(dst2):
        return True

    # 资产相同
    if asset1 and asset2 and asset1.intersection(asset2):
        return True

    # 横向移动关系：前一个目标变成后一个源
    if dst1 and src2 and dst1.intersection(src2):
        return True

    # 横向移动关系：后一个目标曾经是前一个源
    if src1 and dst2 and src1.intersection(dst2):
        return True

    return False


def build_edges(df):
    """
    根据时空邻近和共享实体构建事件图。
    节点：融合事件簇
    边：时间相近且共享源 IP、目标 IP 或资产 ID。
    """
    n = len(df)

    if n <= 1:
        return torch.empty((2, 0), dtype=torch.long)

    edges = set()

    df = df.sort_values("start_time").reset_index(drop=True)
    timestamps = df["start_time"].astype("int64") // 10**9
    ts = timestamps.to_numpy()

    for i in range(n):
        edge_count = 0

        for j in range(i + 1, n):
            delta = ts[j] - ts[i]

            if delta > GRAPH_TIME_WINDOW_SECONDS:
                break

            if share_entity(df.iloc[i], df.iloc[j]):
                edges.add((i, j))
                edges.add((j, i))
                edge_count += 1

            if edge_count >= MAX_EDGES_PER_NODE:
                break

    # 如果边过少，只添加“同资产的时间相邻边”，不添加全局相邻边
    if len(edges) < max(1, n // 10):
        asset_groups = defaultdict(list)

        for idx, row in df.iterrows():
            assets = split_values(row.get("asset_ids", ""))
            if not assets:
                continue

            for asset in assets:
                asset_groups[asset].append(idx)

        for indices in asset_groups.values():
            indices = sorted(indices, key=lambda x: ts[x])

            for a, b in zip(indices, indices[1:]):
                if abs(ts[b] - ts[a]) <= GRAPH_TIME_WINDOW_SECONDS:
                    edges.add((a, b))
                    edges.add((b, a))

    if not edges:
        return torch.empty((2, 0), dtype=torch.long)

    return torch.tensor(list(edges), dtype=torch.long).t().contiguous()


def normalize_adj(edge_index, num_nodes):
    adj = torch.zeros((num_nodes, num_nodes), dtype=torch.float32)

    if edge_index.numel() > 0:
        adj[edge_index[0], edge_index[1]] = 1.0

    adj += torch.eye(num_nodes)

    degree = adj.sum(dim=1)
    degree_inv_sqrt = torch.pow(degree, -0.5)
    degree_inv_sqrt[torch.isinf(degree_inv_sqrt)] = 0.0

    d_mat = torch.diag(degree_inv_sqrt)
    return d_mat @ adj @ d_mat


def sample_negative_edges(num_nodes, positive_edges, negative_count):
    positive_set = set((int(a), int(b)) for a, b in positive_edges)
    negative_edges = set()

    max_attempts = negative_count * 20
    attempts = 0

    while len(negative_edges) < negative_count and attempts < max_attempts:
        i = random.randint(0, num_nodes - 1)
        j = random.randint(0, num_nodes - 1)

        attempts += 1

        if i == j:
            continue

        if (i, j) in positive_set:
            continue

        negative_edges.add((i, j))

    if not negative_edges:
        return torch.empty((2, 0), dtype=torch.long)

    return torch.tensor(list(negative_edges), dtype=torch.long).t().contiguous()


class GCNLayer(nn.Module):
    def __init__(self, in_dim, out_dim):
        super().__init__()
        self.linear = nn.Linear(in_dim, out_dim)

    def forward(self, x, adj_norm):
        return self.linear(adj_norm @ x)


class GraphAutoEncoder(nn.Module):
    """
    轻量级 GNN 图自编码器。
    Encoder：两层 GCN
    Decoder：节点向量内积重构边
    """
    def __init__(self, input_dim, hidden_dim, embed_dim):
        super().__init__()
        self.gcn1 = GCNLayer(input_dim, hidden_dim)
        self.gcn2 = GCNLayer(hidden_dim, embed_dim)

    def encode(self, x, adj_norm):
        h = F.relu(self.gcn1(x, adj_norm))
        z = self.gcn2(h, adj_norm)
        return z

    def decode_edges(self, z, edge_index):
        src = edge_index[0]
        dst = edge_index[1]
        logits = (z[src] * z[dst]).sum(dim=1)
        return torch.sigmoid(logits)

    def forward(self, x, adj_norm, edge_index):
        z = self.encode(x, adj_norm)
        edge_prob = self.decode_edges(z, edge_index)
        return edge_prob, z


def train_gnn_model(train_df):
    print("\n========== GNN 训练开始 ==========")

    vocab = build_vocab(train_df)
    stats = numeric_stats(train_df)

    x = make_features(train_df, vocab, stats)
    edge_index = build_edges(train_df)
    adj_norm = normalize_adj(edge_index, len(train_df))

    if edge_index.shape[1] == 0:
        raise RuntimeError("训练图没有边，无法训练 GNN。请检查 train_normal 融合事件。")

    model = GraphAutoEncoder(
        input_dim=x.shape[1],
        hidden_dim=HIDDEN_DIM,
        embed_dim=EMBED_DIM
    )

    optimizer = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE)

    positive_edges = list(zip(edge_index[0].tolist(), edge_index[1].tolist()))
    negative_count = int(edge_index.shape[1] * NEGATIVE_SAMPLE_RATIO)

    for epoch in range(1, EPOCHS + 1):
        model.train()
        optimizer.zero_grad()

        neg_edge_index = sample_negative_edges(
            num_nodes=len(train_df),
            positive_edges=positive_edges,
            negative_count=negative_count
        )

        train_edge_index = torch.cat([edge_index, neg_edge_index], dim=1)

        labels = torch.cat([
            torch.ones(edge_index.shape[1]),
            torch.zeros(neg_edge_index.shape[1])
        ])

        pred, _ = model(x, adj_norm, train_edge_index)

        loss = F.binary_cross_entropy(pred, labels)

        loss.backward()
        optimizer.step()

        if epoch == 1 or epoch % 10 == 0:
            print(f"[GNN] Epoch {epoch:03d}/{EPOCHS}, Loss = {loss.item():.4f}")

    ensure_dir(MODEL_DIR)

    torch.save(model.state_dict(), MODEL_FILE)

    preprocess_info = {
        "vocab": vocab,
        "stats": stats,
        "input_dim": x.shape[1],
        "hidden_dim": HIDDEN_DIM,
        "embed_dim": EMBED_DIM
    }

    with open(PREPROCESS_FILE, "w", encoding="utf-8") as f:
        json.dump(preprocess_info, f, ensure_ascii=False, indent=2)

    print(f"[OK] GNN 模型保存：{MODEL_FILE}")
    print(f"[OK] 预处理信息保存：{PREPROCESS_FILE}")
    print("========== GNN 训练完成 ==========")

    return model, vocab, stats


def calculate_unknown_bonus(df, vocab):
    bonuses = []

    for _, row in df.iterrows():
        total_cols = 0
        unknown_cols = 0

        for col, info in vocab.items():
            known_values = set(info["values"])
            values = set(split_values(row.get(col, "")))

            if not values:
                continue

            total_cols += 1

            if any(value not in known_values for value in values):
                unknown_cols += 1

        if total_cols == 0:
            bonuses.append(0.0)
        else:
            bonuses.append(unknown_cols / total_cols)

    return np.array(bonuses, dtype=np.float32)


def calculate_node_anomaly_scores(model, df, vocab, stats):
    x = make_features(df, vocab, stats)
    edge_index = build_edges(df)
    adj_norm = normalize_adj(edge_index, len(df))

    if edge_index.numel() == 0:
        scores = calculate_unknown_bonus(df, vocab)
        return scores, edge_index

    model.eval()

    with torch.no_grad():
        edge_prob, _ = model(x, adj_norm, edge_index)

    node_scores = np.zeros(len(df), dtype=np.float32)
    node_counts = np.zeros(len(df), dtype=np.float32)

    for idx, (src, dst) in enumerate(zip(edge_index[0].tolist(), edge_index[1].tolist())):
        edge_anomaly = 1.0 - float(edge_prob[idx])

        node_scores[src] += edge_anomaly
        node_scores[dst] += edge_anomaly

        node_counts[src] += 1
        node_counts[dst] += 1

    node_scores = node_scores / np.maximum(node_counts, 1.0)

    unknown_bonus = calculate_unknown_bonus(df, vocab)

    final_scores = 0.85 * node_scores + 0.15 * unknown_bonus
    final_scores = np.clip(final_scores, 0, 1)

    return final_scores, edge_index


def connected_components_from_nodes(nodes, edge_index):
    """
    只在给定 nodes 内部求连通分量。
    用于“异常节点子图”的分簇。
    """
    node_set = set(nodes)
    graph = defaultdict(list)

    if edge_index.numel() > 0:
        for src, dst in zip(edge_index[0].tolist(), edge_index[1].tolist()):
            if src in node_set and dst in node_set:
                graph[src].append(dst)

    visited = set()
    components = []

    for node in nodes:
        if node in visited:
            continue

        q = deque([node])
        visited.add(node)
        comp = []

        while q:
            u = q.popleft()
            comp.append(u)

            for v in graph[u]:
                if v not in visited:
                    visited.add(v)
                    q.append(v)

        components.append(comp)

    return components


def determine_threshold(model, val_df, vocab, stats):
    val_scores, _ = calculate_node_anomaly_scores(model, val_df, vocab, stats)

    threshold = float(np.quantile(val_scores, ANOMALY_QUANTILE))

    val_out = val_df.copy()
    val_out["gnn_anomaly_score"] = val_scores
    val_out.to_csv(VAL_SCORE_FILE, index=False, encoding="utf-8-sig")

    print(f"[OK] 验证集 GNN 分数输出：{VAL_SCORE_FILE}")
    print(f"[INFO] GNN 异常阈值（val_normal {int(ANOMALY_QUANTILE * 100)}% 分位数）：{round(threshold, 4)}")

    return threshold


def build_anomaly_components(test_df, scores, edge_index, threshold, rule_covered_fused_ids):
    """
    根据 GNN 异常分数生成异常事件簇。

    改进点：
    1. 仍然排除规则已覆盖事件；
    2. 优先选取超过阈值的异常节点；
    3. 如果某些高危未知攻击分数略低于阈值，但具有高严重度、高融合置信度或关键攻击阶段，也纳入候选；
    4. 允许高风险单节点异常输出，避免未知攻击被拆散后全部丢失。
    """
    abnormal_nodes = []
    excluded_rule_covered_count = 0

    for idx, row in test_df.iterrows():
        fused_id = safe_str(row.get("fused_id", ""))

        if fused_id in rule_covered_fused_ids:
            excluded_rule_covered_count += 1
            continue

        score = float(scores[idx])
        max_severity = float(row.get("max_severity", 0))
        fusion_confidence = float(row.get("fusion_confidence", 0))
        attack_stages = safe_str(row.get("attack_stages", ""))

        is_score_anomaly = score >= threshold

        is_semantic_anomaly = (
            max_severity >= 3
            and fusion_confidence >= 0.25
            and "Normal" not in attack_stages
        )

        is_high_value_stage = any(stage in attack_stages for stage in [
            "Execution",
            "Lateral Movement",
            "Collection",
            "Command and Control"
        ])

        if is_score_anomaly or is_semantic_anomaly or is_high_value_stage:
            abnormal_nodes.append(idx)

    components = connected_components_from_nodes(abnormal_nodes, edge_index)

    rows = []

    for idx, comp in enumerate(components, start=1):
        comp_df = test_df.iloc[comp].copy()
        comp_scores = scores[comp]

        avg_score = float(np.mean(comp_scores))
        max_score = float(np.max(comp_scores))
        max_severity = int(comp_df["max_severity"].max())
        avg_fusion_confidence = float(comp_df["fusion_confidence"].mean())

        if len(comp) < 2:
            single_stage = safe_str(comp_df.iloc[0].get("attack_stages", ""))
            if not (
                max_score >= threshold
                or max_severity >= 4
                or any(stage in single_stage for stage in [
                    "Execution",
                    "Lateral Movement",
                    "Collection",
                    "Command and Control"
                ])
            ):
                continue

        start_time = comp_df["start_time"].min()
        end_time = comp_df["end_time"].max()

        row = {
            "gnn_component_id": f"GNN-COMP-{idx:06d}",
            "start_time": start_time.strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": end_time.strftime("%Y-%m-%d %H:%M:%S"),
            "event_count": len(comp_df),
            "fused_ids": ",".join(comp_df["fused_id"].astype(str).tolist()),
            "sources": unique_join(comp_df["sources"]),
            "src_ips": unique_join(comp_df["src_ips"]),
            "dst_ips": unique_join(comp_df["dst_ips"]),
            "asset_ids": unique_join(comp_df["asset_ids"]),
            "event_types": unique_join(comp_df["event_types"]),
            "attack_stages": unique_join(comp_df["attack_stages"]),
            "max_severity": max_severity,
            "max_asset_importance": int(comp_df["max_asset_importance"].max()),
            "avg_fusion_confidence": round(avg_fusion_confidence, 4),
            "avg_gnn_anomaly_score": round(avg_score, 4),
            "max_gnn_anomaly_score": round(max_score, 4),
            "gnn_threshold": round(threshold, 4),
            "is_anomaly": 1,
            "excluded_rule_covered_event_count": excluded_rule_covered_count,

            # 以下字段只用于实验验证
            "label_chain_ids_for_evaluation": unique_join(comp_df["label_chain_ids_for_evaluation"]),
            "is_attack_for_evaluation": int(comp_df["is_attack_for_evaluation"].max()),
            "attack_families_for_evaluation": unique_join(comp_df["attack_families_for_evaluation"])
        }

        rows.append(row)

    if not rows:
        return pd.DataFrame(columns=ANOMALY_COMPONENT_COLUMNS)

    result = pd.DataFrame(rows, columns=ANOMALY_COMPONENT_COLUMNS)

    result = result.sort_values(
        ["avg_gnn_anomaly_score", "max_gnn_anomaly_score", "max_severity"],
        ascending=[False, False, False]
    ).reset_index(drop=True)

    return result


def build_gnn_candidate_chains(component_df):
    """
    将 GNN 异常事件簇整理为候选攻击链。
    """
    if component_df.empty:
        return pd.DataFrame(columns=GNN_CHAIN_COLUMNS)

    rows = []

    for idx, row in component_df.iterrows():
        anomaly_score = float(row["avg_gnn_anomaly_score"])
        severity_score = min(float(row["max_severity"]) / 5.0, 1.0)
        asset_score = min(float(row["max_asset_importance"]) / 5.0, 1.0)
        fusion_score = float(row["avg_fusion_confidence"])

        candidate_confidence = (
            0.50 * anomaly_score
            + 0.20 * severity_score
            + 0.20 * asset_score
            + 0.10 * fusion_score
        )
        candidate_confidence = round(candidate_confidence, 4)

        if candidate_confidence >= 0.75:
            risk_level = "高危"
        elif candidate_confidence >= 0.50:
            risk_level = "中危"
        else:
            risk_level = "低危"

        rows.append({
            "gnn_chain_id": f"GNN-CHAIN-{idx + 1:06d}",
            "source_component_id": row["gnn_component_id"],
            "chain_type": "GNN_UNKNOWN_OR_COMPLEX",
            "start_time": row["start_time"],
            "end_time": row["end_time"],
            "fused_event_count": row["event_count"],
            "fused_ids": row["fused_ids"],
            "src_ips": row["src_ips"],
            "dst_ips": row["dst_ips"],
            "asset_ids": row["asset_ids"],
            "event_types": row["event_types"],
            "attack_stages": row["attack_stages"],
            "avg_gnn_anomaly_score": row["avg_gnn_anomaly_score"],
            "max_gnn_anomaly_score": row["max_gnn_anomaly_score"],
            "candidate_confidence": candidate_confidence,
            "max_severity": row["max_severity"],
            "max_asset_importance": row["max_asset_importance"],
            "risk_level": risk_level,

            # 以下字段只用于实验验证
            "label_chain_ids_for_evaluation": row["label_chain_ids_for_evaluation"],
            "is_attack_for_evaluation": row["is_attack_for_evaluation"],
            "attack_families_for_evaluation": row["attack_families_for_evaluation"]
        })

    return pd.DataFrame(rows, columns=GNN_CHAIN_COLUMNS)


def print_family_distribution(component_df):
    if component_df.empty:
        return

    family_counter = {}

    for value in component_df["attack_families_for_evaluation"].fillna("").astype(str):
        for item in value.split(","):
            item = item.strip()
            if item:
                family_counter[item] = family_counter.get(item, 0) + 1

    if family_counter:
        print("[INFO] GNN 异常结果中的验证攻击族分布：")
        for family, count in sorted(family_counter.items(), key=lambda x: x[1], reverse=True):
            print(f"       {family}: {count}")


def main():
    print("========== GNN 异常检测开始 ==========")

    ensure_dir(MODEL_DIR)

    train_df = read_fused_events(TRAIN_FILE)
    val_df = read_fused_events(VAL_FILE)
    test_df = read_fused_events(TEST_FILE)

    print(f"[INFO] train_normal 融合事件簇数：{len(train_df)}")
    print(f"[INFO] val_normal 融合事件簇数：{len(val_df)}")
    print(f"[INFO] test_mixed 融合事件簇数：{len(test_df)}")

    rule_covered_fused_ids = load_rule_covered_fused_ids()

    model, vocab, stats = train_gnn_model(train_df)

    threshold = determine_threshold(model, val_df, vocab, stats)

    test_scores, test_edge_index = calculate_node_anomaly_scores(
        model,
        test_df,
        vocab,
        stats
    )

    test_score_df = test_df.copy()
    test_score_df["gnn_anomaly_score"] = test_scores
    test_score_df["gnn_threshold"] = threshold
    test_score_df["is_gnn_anomaly"] = (test_score_df["gnn_anomaly_score"] >= threshold).astype(int)
    test_score_df["is_rule_covered"] = test_score_df["fused_id"].astype(str).apply(
        lambda x: 1 if x in rule_covered_fused_ids else 0
    )

    test_score_df.to_csv(TEST_NODE_SCORE_FILE, index=False, encoding="utf-8-sig")
    print(f"[OK] 测试集 GNN 事件分数输出：{TEST_NODE_SCORE_FILE}")

    component_df = build_anomaly_components(
        test_df,
        test_scores,
        test_edge_index,
        threshold,
        rule_covered_fused_ids
    )

    component_df.to_csv(TEST_COMPONENT_FILE, index=False, encoding="utf-8-sig")
    print(f"[OK] GNN 异常事件簇输出：{TEST_COMPONENT_FILE}")

    candidate_chain_df = build_gnn_candidate_chains(component_df)

    candidate_chain_df.to_csv(TEST_CANDIDATE_CHAIN_FILE, index=False, encoding="utf-8-sig")
    print(f"[OK] GNN 候选攻击链输出：{TEST_CANDIDATE_CHAIN_FILE}")

    if not component_df.empty:
        print(f"[INFO] GNN 异常事件簇数量：{len(component_df)}")
        print(f"[INFO] GNN 候选攻击链数量：{len(candidate_chain_df)}")
        print(f"[INFO] 平均 GNN 异常分数：{round(float(component_df['avg_gnn_anomaly_score'].mean()), 4)}")
        print_family_distribution(component_df)
    else:
        print("[INFO] 未发现满足条件的 GNN 异常事件簇。")

    print("========== GNN 异常检测完成 ==========")


if __name__ == "__main__":
    main()