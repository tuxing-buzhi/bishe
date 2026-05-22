import csv
import os
import random
import uuid
from datetime import datetime, timedelta


# 项目根目录：X:\project\Graduation Project
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 数据集输出目录：X:\project\Graduation Project\dataset_v2
OUTPUT_DIR = os.path.join(BASE_DIR, "dataset_v2")


# =========================
# 随机数据规模配置
# =========================

# 不固定随机种子：每次运行都会随机生成不同规模的数据
random.seed()

# 正常事件数量范围
TRAIN_NORMAL_EVENTS_RANGE = (1000, 1400)
VAL_NORMAL_EVENTS_RANGE = (250, 400)
TEST_NORMAL_EVENTS_RANGE = (700, 1000)

# 已知攻击链总数量范围
TEST_KNOWN_TOTAL_CHAINS_RANGE = (70, 100)

# 在已知攻击链总数中随机分配高危 / 中危 / 低危强度
HIGH_RISK_RATIO_RANGE = (0.30, 0.50)
MEDIUM_RISK_RATIO_RANGE = (0.25, 0.40)
# 剩余部分自动作为低危

# 未知复杂攻击链数量范围
TEST_UNKNOWN_CHAINS_RANGE = (25, 45)


# =========================
# 基础工具函数
# =========================

def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def write_csv(path, rows, fieldnames):
    ensure_dir(os.path.dirname(path))
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"[OK] {path} -> {len(rows)} rows")


def dt_str(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def uid(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def rand_internal_ip():
    return f"192.168.83.{random.randint(2, 254)}"


def rand_external_ip():
    return random.choice([
        "45.77.12.21",
        "103.45.67.89",
        "8.219.88.10",
        "185.199.108.153",
        "202.120.36.11",
        "156.245.88.23",
        "77.88.55.10"
    ])


# =========================
# 资产信息
# =========================

def create_assets():
    return [
        {
            "asset_id": "Windows7漏洞主机",
            "ip": "192.168.83.149",
            "hostname": "win7-victim",
            "os": "Windows 7",
            "asset_type": "漏洞测试服务器",
            "importance": 5,
            "open_ports": "135,139,445,3389,80",
            "vulnerabilities": "MS17-010,CVE-2017-0144"
        },
        {
            "asset_id": "Web服务器",
            "ip": "192.168.83.150",
            "hostname": "web-server",
            "os": "Ubuntu 20.04",
            "asset_type": "Web应用服务器",
            "importance": 4,
            "open_ports": "22,80,443,8080",
            "vulnerabilities": "SQL Injection,Weak Password"
        },
        {
            "asset_id": "数据库服务器",
            "ip": "192.168.83.151",
            "hostname": "db-server",
            "os": "CentOS 7",
            "asset_type": "数据库服务器",
            "importance": 5,
            "open_ports": "22,3306",
            "vulnerabilities": "Weak Password"
        },
        {
            "asset_id": "安全网关",
            "ip": "192.168.83.1",
            "hostname": "opnsense-gateway",
            "os": "OPNsense",
            "asset_type": "防火墙网关",
            "importance": 5,
            "open_ports": "53,80,443",
            "vulnerabilities": ""
        },
        {
            "asset_id": "办公终端",
            "ip": "192.168.83.160",
            "hostname": "office-pc",
            "os": "Windows 10",
            "asset_type": "办公主机",
            "importance": 2,
            "open_ports": "135,139,445",
            "vulnerabilities": ""
        }
    ]


def asset_by_ip(assets, ip):
    for asset in assets:
        if asset["ip"] == ip:
            return asset
    return None


# =========================
# 日志添加函数
# =========================

def add_firewall(fw_rows, timestamp, src_ip, dst_ip, src_port, dst_port,
                 protocol, action, chain_id, is_attack, attack_family,
                 description):
    fw_rows.append({
        "fw_log_id": uid("FW"),
        "timestamp": dt_str(timestamp),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "action": action,
        "bytes": random.randint(100, 20000),
        "duration": round(random.uniform(0.05, 15.0), 2),
        "description": description,
        "label_chain_id": chain_id,
        "is_attack": is_attack,
        "attack_family": attack_family
    })


def add_ids(ids_rows, timestamp, src_ip, dst_ip, src_port, dst_port,
            protocol, signature, category, chain_id, is_attack,
            attack_family, stage, severity, description):
    ids_rows.append({
        "ids_log_id": uid("IDS"),
        "timestamp": dt_str(timestamp),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "signature": signature,
        "category": category,
        "severity": severity,
        "attack_stage": stage,
        "description": description,
        "label_chain_id": chain_id,
        "is_attack": is_attack,
        "attack_family": attack_family
    })


def add_host(host_rows, timestamp, host_ip, username, event_type,
             process_name, parent_process, command_line, chain_id,
             is_attack, attack_family, stage, severity, description):
    host_rows.append({
        "host_log_id": uid("HOST"),
        "timestamp": dt_str(timestamp),
        "host_ip": host_ip,
        "username": username,
        "event_type": event_type,
        "process_name": process_name,
        "parent_process": parent_process,
        "command_line": command_line,
        "severity": severity,
        "attack_stage": stage,
        "description": description,
        "label_chain_id": chain_id,
        "is_attack": is_attack,
        "attack_family": attack_family
    })


# =========================
# 正常事件生成
# =========================

def generate_normal_events(assets, count, base_time):
    fw_rows, ids_rows, host_rows = [], [], []

    normal_processes = [
        ("chrome.exe", "explorer.exe", "browser activity"),
        ("svchost.exe", "services.exe", "system service"),
        ("nginx", "systemd", "web service"),
        ("mysqld", "systemd", "database service"),
        ("python.exe", "cmd.exe", "script execution"),
    ]

    for _ in range(count):
        ts = base_time + timedelta(seconds=random.randint(0, 8 * 3600))
        dst_asset = random.choice(assets)
        dst_ip = dst_asset["ip"]
        src_ip = random.choice([rand_internal_ip(), rand_external_ip()])
        src_port = random.randint(30000, 60000)
        dst_port = random.choice([22, 53, 80, 443, 445, 3306, 3389])

        source_type = random.choices(
            ["firewall", "ids", "host"],
            weights=[0.55, 0.15, 0.30],
            k=1
        )[0]

        if source_type == "firewall":
            add_firewall(
                fw_rows,
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol="TCP",
                action=random.choice(["ALLOW", "ALLOW", "DENY"]),
                chain_id="",
                is_attack=0,
                attack_family="normal",
                description="Normal or unrelated network connection"
            )

        elif source_type == "ids":
            add_ids(
                ids_rows,
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol="TCP",
                signature=random.choice([
                    "ET INFO External IP Lookup",
                    "ET POLICY Suspicious User-Agent",
                    "ET INFO DNS Query",
                    "ET POLICY Possible Self Signed SSL Certificate"
                ]),
                category="low_risk_alert",
                chain_id="",
                is_attack=0,
                attack_family="normal",
                stage="Normal",
                severity=1,
                description="Low-risk or informational IDS alert"
            )

        else:
            process, parent, cmd = random.choice(normal_processes)
            add_host(
                host_rows,
                timestamp=ts,
                host_ip=dst_ip,
                username=random.choice(["user", "admin", "system", "www-data"]),
                event_type="normal_process",
                process_name=process,
                parent_process=parent,
                command_line=cmd,
                chain_id="",
                is_attack=0,
                attack_family="normal",
                stage="Normal",
                severity=1,
                description="Normal host activity"
            )

    return fw_rows, ids_rows, host_rows


# =========================
# 已知攻击链生成
# =========================

def select_family():
    return random.choice(["SMB_MULTI_STEP", "WEB_SQLI_RCE", "SSH_BRUTE_FORCE"])


def get_attack_steps_by_family(family, risk_strength):
    """
    根据攻击类型和风险强度生成步骤。

    risk_strength:
    - HIGH: 完整攻击链，高危为主
    - MEDIUM: 未完全成功攻击链，中危为主
    - LOW: 早期扫描/探测链，低危为主

    注意：
    LOW/MEDIUM/HIGH 不是攻击类型，只代表同一攻击类型的完成程度。
    """
    if family == "SMB_MULTI_STEP":
        target_ip = "192.168.83.149"

        if risk_strength == "HIGH":
            steps = [
                ("Reconnaissance", "port_scan", 445, 2, "ET SCAN Nmap SMB Scan", "ids"),
                ("Exploitation", "smb_exploit", 445, 5, "ET EXPLOIT Possible MS17-010 SMB Exploit", "ids"),
                ("Execution", "remote_command", 445, 5, "cmd.exe /c whoami", "host"),
                ("Discovery", "system_discovery", 445, 3, "cmd.exe /c net view", "host"),
            ]

        elif risk_strength == "MEDIUM":
            steps = [
                ("Reconnaissance", "port_scan", 445, 2, "ET SCAN Possible SMB Port Scan", "ids"),
                ("Exploitation", "smb_exploit_attempt", 445, 3, "ET EXPLOIT Possible SMB Exploit Attempt", "ids"),
                ("Discovery", "smb_service_probe", 445, 2, "SMB service enumeration without command execution", "ids"),
            ]

        else:
            steps = [
                ("Reconnaissance", "port_scan", 445, 1, "ET SCAN Possible SMB Port Scan", "ids"),
                ("Reconnaissance", "smb_service_probe", 445, 1, "ET INFO SMB Service Probe", "ids"),
            ]

    elif family == "WEB_SQLI_RCE":
        target_ip = "192.168.83.150"

        if risk_strength == "HIGH":
            steps = [
                ("Reconnaissance", "web_scan", 80, 2, "ET WEB_SERVER Directory Scan", "ids"),
                ("Initial Access", "sql_injection", 80, 4, "ET WEB_SERVER SQL Injection Attempt", "ids"),
                ("Execution", "webshell_upload", 80, 5, "ET WEB_SERVER Possible Webshell Upload", "ids"),
                ("Command and Control", "reverse_shell", 4444, 5, "ET TROJAN Possible Reverse Shell", "ids"),
            ]

        elif risk_strength == "MEDIUM":
            steps = [
                ("Reconnaissance", "web_scan", 80, 2, "ET WEB_SERVER Directory Enumeration Attempt", "ids"),
                ("Initial Access", "sql_injection_attempt", 80, 3, "ET WEB_SERVER SQL Injection Attempt", "ids"),
                ("Discovery", "web_probe", 8080, 2, "ET POLICY Suspicious User-Agent", "ids"),
            ]

        else:
            steps = [
                ("Reconnaissance", "web_scan", 80, 1, "ET WEB_SERVER Directory Enumeration Attempt", "ids"),
                ("Reconnaissance", "web_probe", 8080, 1, "ET POLICY Suspicious User-Agent", "ids"),
            ]

    else:
        target_ip = "192.168.83.151"

        if risk_strength == "HIGH":
            steps = [
                ("Reconnaissance", "ssh_scan", 22, 2, "ET SCAN SSH Scan", "ids"),
                ("Credential Access", "ssh_bruteforce", 22, 4, "ET POLICY SSH Brute Force Attempt", "ids"),
                ("Initial Access", "login_success", 22, 5, "Accepted password for root", "host"),
                ("Discovery", "database_discovery", 3306, 4, "mysql -u root -p -h 127.0.0.1", "host"),
            ]

        elif risk_strength == "MEDIUM":
            steps = [
                ("Reconnaissance", "ssh_scan", 22, 2, "ET SCAN SSH Scan", "ids"),
                ("Credential Access", "ssh_bruteforce_attempt", 22, 3, "ET POLICY SSH Brute Force Attempt", "ids"),
                ("Credential Access", "ssh_failed_login", 22, 2, "ET POLICY SSH Multiple Failed Login Attempts", "ids"),
            ]

        else:
            steps = [
                ("Reconnaissance", "ssh_scan", 22, 1, "ET SCAN SSH Scan", "ids"),
                ("Credential Access", "ssh_failed_login", 22, 1, "ET POLICY SSH Failed Login Attempts", "ids"),
            ]

    return target_ip, steps


def generate_known_attack_chain(chain_no, assets, base_time, risk_strength):
    """
    已知攻击链生成函数。

    attack_family 仍然只取：
    - SMB_MULTI_STEP
    - WEB_SQLI_RCE
    - SSH_BRUTE_FORCE

    risk_strength 只代表攻击完成程度，不作为攻击类型。
    """
    fw_rows, ids_rows, host_rows = [], [], []
    truth_rows = []

    family = select_family()
    target_ip, steps = get_attack_steps_by_family(family, risk_strength)
    target = asset_by_ip(assets, target_ip)

    chain_id = f"KNOWN-{risk_strength}-{chain_no:05d}"
    attacker_ip = random.choice([rand_external_ip(), rand_internal_ip(), "192.168.83.147"])

    start = base_time + timedelta(minutes=chain_no * random.randint(5, 8))

    for idx, (stage, event_type, dst_port, severity, msg, log_kind) in enumerate(steps):
        ts = start + timedelta(seconds=idx * random.randint(25, 55))
        src_port = random.randint(30000, 60000)

        add_firewall(
            fw_rows,
            timestamp=ts - timedelta(seconds=1),
            src_ip=attacker_ip,
            dst_ip=target["ip"],
            src_port=src_port,
            dst_port=dst_port,
            protocol="TCP",
            action=random.choice(["ALLOW", "ALLOW", "DENY"]) if risk_strength == "LOW" else "ALLOW",
            chain_id=chain_id,
            is_attack=1,
            attack_family=family,
            description=f"{risk_strength} risk connection related to {event_type}"
        )

        if log_kind == "ids":
            add_ids(
                ids_rows,
                timestamp=ts,
                src_ip=attacker_ip,
                dst_ip=target["ip"],
                src_port=src_port,
                dst_port=dst_port,
                protocol="TCP",
                signature=msg,
                category=event_type,
                chain_id=chain_id,
                is_attack=1,
                attack_family=family,
                stage=stage,
                severity=severity,
                description=f"{risk_strength} risk IDS event related to {event_type}"
            )

        else:
            if "cmd" in msg:
                process_name = "cmd.exe"
            elif "mysql" in msg:
                process_name = "mysql"
            elif "Accepted password" in msg:
                process_name = "sshd"
            else:
                process_name = "unknown"

            parent_process = "services.exe" if target["os"].startswith("Windows") else "systemd"

            add_host(
                host_rows,
                timestamp=ts + timedelta(seconds=4),
                host_ip=target["ip"],
                username=random.choice(["windows", "root", "www-data", "admin"]),
                event_type="process_create" if event_type != "login_success" else "auth_event",
                process_name=process_name,
                parent_process=parent_process,
                command_line=msg,
                chain_id=chain_id,
                is_attack=1,
                attack_family=family,
                stage=stage,
                severity=severity,
                description=f"{risk_strength} risk host event related to {event_type}"
            )

    truth_rows.append({
        "chain_id": chain_id,
        "attack_family": family,
        "risk_strength": risk_strength,
        "is_unknown": 0,
        "attacker_ip": attacker_ip,
        "target_ip": target["ip"],
        "asset_id": target["asset_id"],
        "start_time": dt_str(start),
        "end_time": dt_str(start + timedelta(minutes=5))
    })

    return fw_rows, ids_rows, host_rows, truth_rows


# =========================
# 未知复杂攻击链生成
# =========================

def generate_unknown_attack_chain(chain_no, assets, base_time):
    """
    未知/复杂攻击：不完全匹配规则库。
    特点：低危告警、DNS/外联、异常进程、跨资产访问组合。
    """
    fw_rows, ids_rows, host_rows = [], [], []
    truth_rows = []

    chain_id = f"UNKNOWN-{chain_no:05d}"
    family = "LOW_AND_SLOW_CROSS_HOST"
    attacker_ip = rand_external_ip()
    target1 = asset_by_ip(assets, "192.168.83.160")
    target2 = asset_by_ip(assets, "192.168.83.151")

    start = base_time + timedelta(minutes=chain_no * 11)

    events = [
        {
            "offset": 0,
            "kind": "fw",
            "target": target1,
            "src_ip": attacker_ip,
            "dst_port": 443,
            "stage": "Initial Access",
            "severity": 2,
            "desc": "Repeated HTTPS access with uncommon user behavior"
        },
        {
            "offset": 50,
            "kind": "ids",
            "target": target1,
            "src_ip": attacker_ip,
            "dst_port": 53,
            "stage": "Command and Control",
            "severity": 2,
            "signature": "ET INFO Unusual DNS TXT Query",
            "category": "dns_anomaly",
            "desc": "Unusual DNS TXT query pattern"
        },
        {
            "offset": 95,
            "kind": "host",
            "target": target1,
            "stage": "Execution",
            "severity": 4,
            "process": "powershell.exe",
            "parent": "WINWORD.EXE",
            "cmd": "powershell -nop -w hidden -enc <encoded>",
            "desc": "Suspicious encoded PowerShell"
        },
        {
            "offset": 150,
            "kind": "fw",
            "target": target2,
            "src_ip": target1["ip"],
            "dst_port": 3306,
            "stage": "Lateral Movement",
            "severity": 3,
            "desc": "Cross-host database connection from compromised host"
        },
        {
            "offset": 210,
            "kind": "host",
            "target": target2,
            "stage": "Collection",
            "severity": 4,
            "process": "mysqldump",
            "parent": "bash",
            "cmd": "mysqldump -u root important_db",
            "desc": "Suspicious database dump"
        },
    ]

    for event in events:
        ts = start + timedelta(seconds=event["offset"])
        src_port = random.randint(30000, 60000)

        if event["kind"] == "fw":
            add_firewall(
                fw_rows,
                timestamp=ts,
                src_ip=event["src_ip"],
                dst_ip=event["target"]["ip"],
                src_port=src_port,
                dst_port=event["dst_port"],
                protocol="TCP",
                action="ALLOW",
                chain_id=chain_id,
                is_attack=1,
                attack_family=family,
                description=event["desc"]
            )

        elif event["kind"] == "ids":
            add_ids(
                ids_rows,
                timestamp=ts,
                src_ip=event["src_ip"],
                dst_ip=event["target"]["ip"],
                src_port=src_port,
                dst_port=event["dst_port"],
                protocol="UDP",
                signature=event["signature"],
                category=event["category"],
                chain_id=chain_id,
                is_attack=1,
                attack_family=family,
                stage=event["stage"],
                severity=event["severity"],
                description=event["desc"]
            )

        else:
            add_host(
                host_rows,
                timestamp=ts,
                host_ip=event["target"]["ip"],
                username=random.choice(["user", "admin", "root"]),
                event_type="process_create",
                process_name=event["process"],
                parent_process=event["parent"],
                command_line=event["cmd"],
                chain_id=chain_id,
                is_attack=1,
                attack_family=family,
                stage=event["stage"],
                severity=event["severity"],
                description=event["desc"]
            )

    truth_rows.append({
        "chain_id": chain_id,
        "attack_family": family,
        "risk_strength": "UNKNOWN",
        "is_unknown": 1,
        "attacker_ip": attacker_ip,
        "target_ip": f"{target1['ip']}->{target2['ip']}",
        "asset_id": f"{target1['asset_id']}->{target2['asset_id']}",
        "start_time": dt_str(start),
        "end_time": dt_str(start + timedelta(minutes=5))
    })

    return fw_rows, ids_rows, host_rows, truth_rows


# =========================
# 保存数据集
# =========================

def save_dataset(name, assets, fw_rows, ids_rows, host_rows, truth_rows=None):
    base = os.path.join(OUTPUT_DIR, name)

    fw_rows.sort(key=lambda row: row["timestamp"])
    ids_rows.sort(key=lambda row: row["timestamp"])
    host_rows.sort(key=lambda row: row["timestamp"])

    write_csv(
        os.path.join(base, "asset_info.csv"),
        assets,
        ["asset_id", "ip", "hostname", "os", "asset_type", "importance", "open_ports", "vulnerabilities"]
    )

    write_csv(
        os.path.join(base, "firewall_logs.csv"),
        fw_rows,
        ["fw_log_id", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
         "action", "bytes", "duration", "description", "label_chain_id", "is_attack", "attack_family"]
    )

    write_csv(
        os.path.join(base, "ids_alert_logs.csv"),
        ids_rows,
        ["ids_log_id", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
         "signature", "category", "severity", "attack_stage", "description",
         "label_chain_id", "is_attack", "attack_family"]
    )

    write_csv(
        os.path.join(base, "host_event_logs.csv"),
        host_rows,
        ["host_log_id", "timestamp", "host_ip", "username", "event_type", "process_name",
         "parent_process", "command_line", "severity", "attack_stage", "description",
         "label_chain_id", "is_attack", "attack_family"]
    )

    if truth_rows is not None:
        write_csv(
            os.path.join(base, "ground_truth_chains.csv"),
            truth_rows,
            ["chain_id", "attack_family", "risk_strength", "is_unknown", "attacker_ip", "target_ip",
             "asset_id", "start_time", "end_time"]
        )


# =========================
# 主函数
# =========================

def main():
    ensure_dir(OUTPUT_DIR)
    assets = create_assets()

    train_normal_events = random.randint(*TRAIN_NORMAL_EVENTS_RANGE)
    val_normal_events = random.randint(*VAL_NORMAL_EVENTS_RANGE)
    test_normal_events = random.randint(*TEST_NORMAL_EVENTS_RANGE)

    known_total_chains = random.randint(*TEST_KNOWN_TOTAL_CHAINS_RANGE)

    high_ratio = random.uniform(*HIGH_RISK_RATIO_RANGE)
    medium_ratio = random.uniform(*MEDIUM_RISK_RATIO_RANGE)

    high_count = int(known_total_chains * high_ratio)
    medium_count = int(known_total_chains * medium_ratio)
    low_count = known_total_chains - high_count - medium_count

    # 防止比例极端导致某一类为 0
    if low_count < 5:
        low_count = 5
        if high_count > medium_count:
            high_count = known_total_chains - medium_count - low_count
        else:
            medium_count = known_total_chains - high_count - low_count

    unknown_chains = random.randint(*TEST_UNKNOWN_CHAINS_RANGE)

    print("========== 本次随机生成参数 ==========")
    print(f"train_normal 正常事件数：{train_normal_events}")
    print(f"val_normal 正常事件数：{val_normal_events}")
    print(f"test_mixed 正常事件数：{test_normal_events}")
    print(f"test_mixed 已知攻击链总数：{known_total_chains}")
    print(f"  - 高危强度完整攻击链数：{high_count}")
    print(f"  - 中危强度未完成攻击链数：{medium_count}")
    print(f"  - 低危强度早期探测链数：{low_count}")
    print(f"test_mixed 未知复杂攻击链数：{unknown_chains}")
    print("=====================================")

    train_fw, train_ids, train_host = generate_normal_events(
        assets,
        train_normal_events,
        datetime(2026, 3, 1, 8, 0, 0)
    )

    save_dataset(
        "train_normal",
        assets,
        train_fw,
        train_ids,
        train_host
    )

    val_fw, val_ids, val_host = generate_normal_events(
        assets,
        val_normal_events,
        datetime(2026, 3, 2, 8, 0, 0)
    )

    save_dataset(
        "val_normal",
        assets,
        val_fw,
        val_ids,
        val_host
    )

    test_fw, test_ids, test_host = generate_normal_events(
        assets,
        test_normal_events,
        datetime(2026, 3, 3, 8, 0, 0)
    )

    truth_all = []

    chain_no = 1

    for _ in range(high_count):
        fw, ids, host, truth = generate_known_attack_chain(
            chain_no,
            assets,
            datetime(2026, 3, 3, 10, 0, 0),
            risk_strength="HIGH"
        )

        test_fw.extend(fw)
        test_ids.extend(ids)
        test_host.extend(host)
        truth_all.extend(truth)
        chain_no += 1

    for _ in range(medium_count):
        fw, ids, host, truth = generate_known_attack_chain(
            chain_no,
            assets,
            datetime(2026, 3, 3, 15, 0, 0),
            risk_strength="MEDIUM"
        )

        test_fw.extend(fw)
        test_ids.extend(ids)
        test_host.extend(host)
        truth_all.extend(truth)
        chain_no += 1

    for _ in range(low_count):
        fw, ids, host, truth = generate_known_attack_chain(
            chain_no,
            assets,
            datetime(2026, 3, 3, 20, 0, 0),
            risk_strength="LOW"
        )

        test_fw.extend(fw)
        test_ids.extend(ids)
        test_host.extend(host)
        truth_all.extend(truth)
        chain_no += 1

    for i in range(1, unknown_chains + 1):
        fw, ids, host, truth = generate_unknown_attack_chain(
            i,
            assets,
            datetime(2026, 3, 4, 8, 0, 0)
        )

        test_fw.extend(fw)
        test_ids.extend(ids)
        test_host.extend(host)
        truth_all.extend(truth)

    save_dataset(
        "test_mixed",
        assets,
        test_fw,
        test_ids,
        test_host,
        truth_all
    )

    print("\n数据集生成完成。")
    print("train_normal：只包含正常事件，后续可用于训练 GNN。")
    print("val_normal：只包含正常事件，后续可用于确定异常阈值。")
    print("test_mixed：包含正常事件、不同风险强度的已知攻击链和未知复杂攻击，后续用于规则分析、GNN 异常检测和最终验证。")
    print("注意：label_chain_id、is_attack、attack_family、risk_strength 只能用于实验验证，不能作为规则直接判断条件。")
    print("注意：本脚本不再生成 standard_events.csv，标准化事件由预处理脚本生成。")


if __name__ == "__main__":
    main()