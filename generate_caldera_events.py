#!/usr/bin/env python3
"""Generate an expanded (~1 GB) Caldera cybersecurity telemetry dataset for LLM training.

Preserves all original events from caldera_events.orig.json and streams diverse,
schema-consistent synthetic Caldera ECS events balanced across MITRE ATT&CK
tactics and techniques until the target byte size is reached.

Execution Steps:
    1. Default run (generates ~1 GiB into caldera_events.json from caldera_events.orig.json):
           python3 generate_caldera_events.py

    2. Increase dataset size (e.g., 2 GiB):
           python3 generate_caldera_events.py --target-bytes 2147483648

    3. Generate an additional shard with a different random seed:
           python3 generate_caldera_events.py --output caldera_events_part2.json --target-bytes 1073741824 --seed 43

    4. Use a custom/updated seed events file:
           python3 generate_caldera_events.py --input your_new_seed_events.json --output caldera_events.json --target-bytes 1073741824

Notes:
    - Requires the input JSON file (default: caldera_events.orig.json) in the working directory
      or passed via --input.
    - Check free disk space before scaling up: replacement writes to <output>.tmp first, so
      regenerating over an existing file temporarily requires space for both files.
    - Each event is written on its own line inside the JSON array so multi-GB outputs can be
      streamed line-by-line instead of loading the full file into RAM.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import os
import random
import re
import uuid
from collections import defaultdict
from typing import Any

TARGET_1GB_BYTES = 1024 * 1024 * 1024  # 1 GiB (1,073,741,824 bytes)

TACTIC_ID_MAP = {
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege-escalation": "TA0004",
    "defense-evasion": "TA0005",
    "credential-access": "TA0006",
    "discovery": "TA0007",
    "lateral-movement": "TA0008",
    "collection": "TA0009",
    "exfiltration": "TA0010",
    "command-and-control": "TA0011",
    "impact": "TA0040",
}

GEO_LOCATIONS = [
    {"country_iso_code": "IND", "country_name": "India", "state": "Delhi", "city": "Delhi", "longitude": 28.6687, "latitude": 77.2304, "timezone": "IST"},
    {"country_iso_code": "IND", "country_name": "India", "state": "Karnataka", "city": "Bengaluru", "longitude": 77.5946, "latitude": 12.9716, "timezone": "IST"},
    {"country_iso_code": "IND", "country_name": "India", "state": "Maharashtra", "city": "Mumbai", "longitude": 72.8777, "latitude": 19.0760, "timezone": "IST"},
    {"country_iso_code": "IND", "country_name": "India", "state": "Telangana", "city": "Hyderabad", "longitude": 78.4867, "latitude": 17.3850, "timezone": "IST"},
    {"country_iso_code": "USA", "country_name": "United States", "state": "Virginia", "city": "Ashburn", "longitude": -77.4875, "latitude": 39.0438, "timezone": "EST"},
    {"country_iso_code": "USA", "country_name": "United States", "state": "California", "city": "San Jose", "longitude": -121.8863, "latitude": 37.3382, "timezone": "PST"},
    {"country_iso_code": "GBR", "country_name": "United Kingdom", "state": "England", "city": "London", "longitude": -0.1276, "latitude": 51.5072, "timezone": "GMT"},
    {"country_iso_code": "DEU", "country_name": "Germany", "state": "Hesse", "city": "Frankfurt", "longitude": 8.6821, "latitude": 50.1109, "timezone": "CET"},
    {"country_iso_code": "SGP", "country_name": "Singapore", "state": "Central", "city": "Singapore", "longitude": 103.8198, "latitude": 1.3521, "timezone": "SGT"},
    {"country_iso_code": "JPN", "country_name": "Japan", "state": "Tokyo", "city": "Tokyo", "longitude": 139.6503, "latitude": 35.6762, "timezone": "JST"},
    {"country_iso_code": "CAN", "country_name": "Canada", "state": "Ontario", "city": "Toronto", "longitude": -79.3832, "latitude": 43.6532, "timezone": "EST"},
    {"country_iso_code": "AUS", "country_name": "Australia", "state": "New South Wales", "city": "Sydney", "longitude": 151.2093, "latitude": -33.8688, "timezone": "AEST"},
]

SOURCE_OPERATORS = [
    {"ip": "192.168.2.36", "hostname": "mac", "os": "mac", "asset_type": "workstation", "criticality": "high", "owner": "", "location": ""},
    {"ip": "192.168.2.41", "hostname": "caldera-c2-01", "os": "linux", "asset_type": "server", "criticality": "critical", "owner": "redteam", "location": "lab-dc-1"},
    {"ip": "192.168.2.58", "hostname": "redops-mbp", "os": "mac", "asset_type": "workstation", "criticality": "high", "owner": "secops", "location": "hq-floor-3"},
    {"ip": "10.10.4.12", "hostname": "caldera-srv-02", "os": "linux", "asset_type": "server", "criticality": "critical", "owner": "adversary-sim", "location": "aws-ap-south-1"},
    {"ip": "10.10.4.25", "hostname": "kali-op-01", "os": "linux", "asset_type": "workstation", "criticality": "high", "owner": "redteam", "location": "vpn-pool"},
    {"ip": "10.10.8.19", "hostname": "bastion-red-01", "os": "linux", "asset_type": "bastion", "criticality": "high", "owner": "pentest", "location": "dmz-a"},
    {"ip": "172.20.1.15", "hostname": "c2-relay-west", "os": "linux", "asset_type": "server", "criticality": "medium", "owner": "purple-team", "location": "us-east-1"},
    {"ip": "172.20.3.44", "hostname": "op-win-jump01", "os": "windows", "asset_type": "workstation", "criticality": "high", "owner": "redteam", "location": "corp-vlan-12"},
    {"ip": "192.168.50.10", "hostname": "caldera-eu-01", "os": "linux", "asset_type": "server", "criticality": "critical", "owner": "sec-eng", "location": "eu-central-1"},
    {"ip": "10.8.0.14", "hostname": "vpn-op-mac02", "os": "mac", "asset_type": "workstation", "criticality": "medium", "owner": "analyst-2", "location": "remote"},
]

LINUX_TARGETS = [
    ("10.0.2.15", "ubuntu-vb", "ubuntu", "workstation", "high", "red", "amd64"),
    ("10.0.2.18", "ubuntu-dev-01", "ubuntu", "workstation", "medium", "red", "amd64"),
    ("10.0.5.21", "prod-web-01", "www-data", "server", "critical", "corp-linux", "amd64"),
    ("10.0.5.22", "prod-web-02", "deploy", "server", "critical", "corp-linux", "amd64"),
    ("10.0.6.11", "db-pg-primary", "postgres", "database", "critical", "db-tier", "amd64"),
    ("10.0.6.12", "db-pg-replica", "postgres", "database", "high", "db-tier", "amd64"),
    ("10.0.7.30", "k8s-worker-01", "kube", "container_host", "high", "k8s", "amd64"),
    ("10.0.7.31", "k8s-worker-02", "kube", "container_host", "high", "k8s", "arm64"),
    ("10.0.9.45", "ci-runner-03", "runner", "server", "medium", "devops", "amd64"),
    ("10.0.12.8", "app-api-01", "svc_api", "server", "high", "staging", "amd64"),
    ("10.0.12.9", "app-api-02", "svc_api", "server", "high", "staging", "arm64"),
    ("172.16.4.14", "rhel-bastion-01", "ops", "bastion", "critical", "infra", "amd64"),
    ("172.16.4.29", "centos-log-02", "logadmin", "server", "medium", "infra", "amd64"),
    ("172.16.8.51", "deb-auth-01", "sysadmin", "server", "critical", "identity", "amd64"),
    ("172.16.10.66", "ubuntu-ml-04", "mluser", "workstation", "medium", "research", "amd64"),
    ("192.168.10.22", "lab-linux-05", "tester", "workstation", "low", "red", "amd64"),
    ("192.168.10.37", "mail-relay-01", "postfix", "server", "high", "dmz", "amd64"),
    ("192.168.20.14", "cache-redis-01", "redis", "server", "medium", "corp-linux", "amd64"),
]

WINDOWS_TARGETS = [
    ("10.0.2.20", "DESKTOP-0A76R29", "DESKTOP-0A76R29\\window10", "workstation", "high", "red", "amd64"),
    ("10.0.2.25", "WIN10-ENG-04", "WIN10-ENG-04\\j.smith", "workstation", "medium", "corp-win", "amd64"),
    ("10.0.2.29", "WIN11-FIN-12", "CORP\\m.patel", "workstation", "high", "finance", "amd64"),
    ("10.0.3.10", "SRV-DC-01", "CORP\\administrator", "domain_controller", "critical", "identity", "amd64"),
    ("10.0.3.11", "SRV-DC-02", "CORP\\svc_ad", "domain_controller", "critical", "identity", "amd64"),
    ("10.0.4.18", "SRV-APP-07", "SRV-APP-07\\svc_iis", "server", "high", "dmz", "amd64"),
    ("10.0.4.22", "SRV-SQL-03", "CORP\\svc_mssql", "database", "critical", "db-tier", "amd64"),
    ("10.0.8.15", "LAPTOP-HR-09", "CORP\\a.sharma", "workstation", "medium", "hr", "amd64"),
    ("10.0.8.42", "WS-DEV-22", "WS-DEV-22\\developer", "workstation", "medium", "eng", "amd64"),
    ("10.0.11.7", "SRV-FILE-01", "CORP\\backup_svc", "server", "high", "infra", "amd64"),
    ("172.16.2.19", "WIN10-SEC-02", "CORP\\soc_analyst", "workstation", "high", "blue", "amd64"),
    ("172.16.5.33", "SRV-BUILD-04", "SRV-BUILD-04\\ci_agent", "server", "medium", "devops", "amd64"),
    ("172.16.9.12", "VDI-SALES-18", "CORP\\r.kapoor", "workstation", "low", "vdi", "amd64"),
    ("192.168.15.20", "LAB-WIN-01", "LAB-WIN-01\\admin", "workstation", "low", "red", "amd64"),
    ("192.168.15.21", "SRV-PRINT-02", "CORP\\spool_svc", "server", "medium", "corp-win", "amd64"),
    ("192.168.25.40", "EXCH-HYB-01", "CORP\\svc_exch", "server", "critical", "messaging", "amd64"),
]

FILE_EXTENSIONS = ["wav", "png", "yml", "yaml", "conf", "log", "txt", "csv", "json", "xml", "ini", "bak", "sql", "env", "pem", "key"]
LINUX_PROCESS_GREPS = [
    "avahi", "backup", "colord", "cups-pk-helper", "daemon", "dnsmasq", "gdm", "mail",
    "messagebus", "nobody", "proxy", "pulse", "root", "rtkit", "sssd", "syslog",
    "systemd-network", "systemd-resolve", "tcpdump", "ubuntu", "www-data", "sshd",
    "nginx", "postgres", "redis", "dockerd", "containerd", "python3", "java", "cron",
    "rsyslogd", "httpd", "mysqld", "kubelet", "node", "auditd", "chronyd", "fail2ban",
]
STAGING_DIRS = ["staged", "stage_tmp", "collect_cache", "art_stage", "out_pkg", ".tmp_stage", "backup_stage"]
ARCHIVE_NAMES = ["staged", "bundle_01", "collected_logs", "host_dump", "sys_export", "archive_tmp"]
OWNERS = ["", "secops", "platform-team", "infra", "it-admin", "devsecops", "finops"]
LOCATIONS = ["", "dc-west", "dc-east", "blr-office", "del-hq", "aws-ap-south-1", "azure-central"]

LINUX_TEMP_USERS = ["art", "svc_test", "audit_tmp", "maint_user", "backup_op"]
TARGET_IPS_SAFE = ["127.0.0.1", "localhost", "10.0.2.15", "10.0.2.20", "10.0.5.21", "192.168.10.22"]
SCAN_PORTS_SETS = [
    "@(22, 53, 80, 445)",
    "@(22, 80, 443, 3389)",
    "@(21, 22, 80, 443, 8080)",
    "@(53, 88, 135, 389, 445)",
    "@(22, 3306, 5432, 6379)",
]


def fast_uuid4(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def derive_process_name(command_line: str, fallback: str) -> str:
    s = command_line.strip()
    if not s:
        return fallback
    first_tok = s.split()[0]
    first_tok = first_tok.strip("\"'")
    return first_tok[:15] if len(first_tok) > 15 and "\\" in first_tok else first_tok


def parameterize_command(
    cmd: str,
    platform: str,
    target_user: str,
    rng: random.Random,
) -> tuple[str, list[str], list[str]]:
    """Return a realistically varied command line and updated suspicious indicators."""
    out = cmd
    linux_home = "/root" if target_user == "root" else f"/home/{target_user}"
    win_short = target_user.split("\\")[-1]

    if platform == "linux":
        out = out.replace("/home/ubuntu", linux_home)
        out = re.sub(r"-l ubuntu\b", f"-l {target_user}", out)
        # Vary ps aux | grep <proc>
        if out.startswith("ps aux | grep "):
            proc = rng.choice(LINUX_PROCESS_GREPS)
            flags = rng.choice(["ps aux", "ps -ef", "ps -e -o user,pid,cmd"])
            out = f"{flags} | grep {proc}"
        elif out == "ps":
            out = rng.choice(["ps", "ps aux", "ps -ef", "ps -eo pid,ppid,user,comm"])
        # Vary find file extension & head count
        if "find / -name '*." in out:
            ext = rng.choice(FILE_EXTENSIONS)
            n = rng.choice(["5", "10", "15", "20"])
            out = re.sub(r"\*\.[a-z0-9]+", f"*.{ext}", out, count=1)
            out = re.sub(r"head -\d+", f"head -{n}", out)
        # Vary staging directory / archive names
        if "staged" in out:
            stage_dir = rng.choice(STAGING_DIRS)
            arch = rng.choice(ARCHIVE_NAMES)
            out = out.replace("staged.tar.gz", f"{arch}.tar.gz")
            out = re.sub(r"\bstaged\b", stage_dir, out)
        # Vary timeout & localhost target in flood/test commands
        if "hping3" in out:
            secs = rng.choice(["5s", "10s", "15s", "20s"])
            tgt = rng.choice(["127.0.0.1", "localhost", "10.0.2.15"])
            out = re.sub(r"\b10s\b", secs, out)
            out = out.replace("127.0.0.1", tgt).replace("localhost", tgt)
        if "slowhttptest" in out:
            conns = rng.choice(["250", "500", "1000", "1500"])
            dur = rng.choice(["15", "30", "45", "60"])
            out = out.replace("-c 1000", f"-c {conns}").replace("-l 30", f"-l {dur}")
        # Vary useradd temporary name in atomic test commands
        if "useradd " in out and " art" in out:
            tmp_u = rng.choice(LINUX_TEMP_USERS)
            out = out.replace(" art", f" {tmp_u}").replace('" art', f'" {tmp_u}')
    else:
        out = out.replace("C:\\Users\\window10", f"C:\\Users\\{win_short}")
        if "Get-ChildItem C:\\Users -Recurse -Include *." in out:
            ext = rng.choice(FILE_EXTENSIONS)
            n = rng.choice(["5", "10", "15", "20"])
            out = re.sub(r"\*\.[a-z0-9]+", f"*.{ext}", out, count=1)
            out = re.sub(r"Select-Object -first \d+", f"Select-Object -first {n}", out)
        if "staged" in out:
            stage_dir = rng.choice(STAGING_DIRS)
            arch = rng.choice(ARCHIVE_NAMES)
            out = out.replace("staged.zip", f"{arch}.zip")
            out = re.sub(r"\bstaged\b", stage_dir, out)
        if "$ports = @(" in out:
            out = re.sub(r"\$ports = @\([^)]+\)", f"$ports = {rng.choice(SCAN_PORTS_SETS)}", out)
        if "Test-NetConnection -ComputerName 8.8.8.8" in out:
            out = out.replace("8.8.8.8", rng.choice(["8.8.8.8", "1.1.1.1", "9.9.9.9", "10.0.3.10"]))
        if "Test-NetConnection -CommonTCPPort HTTP -ComputerName www.google.com" in out:
            host = rng.choice(["www.google.com", "www.microsoft.com", "github.com", "internal.corp.local"])
            port = rng.choice(["HTTP", "HTTPS", "SMB"])
            out = f"Test-NetConnection -CommonTCPPort {port} -ComputerName {host}"
        if out.strip().lower() in ("get-process", "tasklist"):
            out = rng.choice(["Get-Process", "get-process", "Get-Process | Select-Object Name,Id,CPU", "tasklist /v"])

    return out, [], []


def maybe_network_info(template: dict[str, Any], rng: random.Random) -> dict[str, Any]:
    cmd = template["process"]["command_line"].lower()
    tech = template["mitre"][0]["technique_id"]
    is_net = any(
        k in cmd
        for k in ("curl", "wget", "ssh", "hydra", "http", "webclient", "iwr", "test-netconnection", "netstat", "hping3", "slowhttptest", "bitsadmin", "plink")
    ) or tech in ("T1046", "T1049", "T1071", "T1095", "T1041", "T1498", "T1499", "T1021", "T1197", "T1016")

    if not is_net or rng.random() < 0.30:
        return {"protocol": "", "transport": "", "direction": "", "packets": 0, "bytes": 0}

    if "ssh" in cmd or "hydra" in cmd or "plink" in cmd or tech == "T1021":
        proto, transport, direction = "ssh", "tcp", rng.choice(["outbound", "internal"])
    elif "dns" in cmd or tech == "T1071":
        proto, transport, direction = "dns", "udp", "outbound"
    elif "hping3" in cmd:
        proto, transport, direction = rng.choice(["udp", "tcp"]), rng.choice(["udp", "tcp"]), "internal"
        return {
            "protocol": proto,
            "transport": transport,
            "direction": direction,
            "packets": rng.randint(500, 25000),
            "bytes": rng.randint(32000, 1600000),
        }
    elif "http" in cmd or "curl" in cmd or "iwr" in cmd or "webclient" in cmd or "bitsadmin" in cmd or "slowhttptest" in cmd:
        proto = "https" if "https://" in cmd else "http"
        transport, direction = "tcp", "outbound"
    else:
        proto = rng.choice(["tcp", "http", "icmp"])
        transport = "icmp" if proto == "icmp" else "tcp"
        direction = rng.choice(["outbound", "internal"])

    pkts = rng.randint(4, 420)
    b = pkts * rng.randint(64, 1400)
    return {"protocol": proto, "transport": transport, "direction": direction, "packets": pkts, "bytes": b}


def build_event(
    template: dict[str, Any],
    timestamp_str: str | None,
    src_profile: dict[str, Any],
    src_geo: dict[str, Any],
    dst_tuple: tuple[str, str, str, str, str, str, str],
    dst_geo: dict[str, Any],
    rng: random.Random,
) -> dict[str, Any]:
    dst_ip, dst_host, dst_user, dst_type, dst_crit, dst_group, dst_arch = dst_tuple
    platform = template["host"]["platform"]

    ev = copy.deepcopy(template)

    # 1. Event metadata
    ev["event"]["id"] = fast_uuid4(rng)
    if timestamp_str is not None:
        ev["event"]["timestamp"] = timestamp_str
    elif "timestamp" in ev["event"]:
        del ev["event"]["timestamp"]

    # 2. Network
    ev["network"] = maybe_network_info(template, rng)

    # 3. Source (Caldera C2 / operator)
    src_port = rng.choice([0, 0, 0, 8888, 8443, 443, rng.randint(40000, 65000)])
    ev["source"] = {
        "ip": src_profile["ip"],
        "port": src_port,
        "address": src_profile["ip"] if rng.random() < 0.25 else "",
        "geo_ip": {**src_geo, "is_private": True},
        "asset": {
            "asset_type": src_profile["asset_type"],
            "criticality": src_profile["criticality"],
            "owner": src_profile["owner"],
            "hostname": src_profile["hostname"],
            "os": src_profile["os"],
            "location": src_profile["location"],
            "is_external": False,
        },
    }

    # 4. Destination & Host (Caldera agent target)
    dst_port = rng.choice([0, 0, 0, 22, 443, 445, 5985]) if ev["network"]["protocol"] else 0
    ev["destination"] = {
        "ip": dst_ip,
        "port": dst_port,
        "address": dst_ip if rng.random() < 0.25 else "",
        "geo_ip": {**dst_geo, "is_private": True},
        "asset": {
            "asset_type": dst_type,
            "criticality": dst_crit,
            "owner": rng.choice(OWNERS),
            "hostname": dst_host,
            "os": platform,
            "location": rng.choice(LOCATIONS),
            "is_external": False,
        },
    }

    ev["host"] = {
        "user": dst_user,
        "hostname": dst_host,
        "group": dst_group,
        "platform": platform,
        "architecture": dst_arch,
    }

    # 5. Process & command parameterization
    new_cmd, _, _ = parameterize_command(template["process"]["command_line"], platform, dst_user, rng)
    status = "success" if rng.random() < 0.58 else "failed"
    if status == "success":
        exit_code = -1 if rng.random() < 0.65 else 0
    else:
        exit_code = -1 if rng.random() < 0.65 else rng.choice([1, 2, 126, 127, 255])

    pid = 0 if (status == "failed" and rng.random() < 0.08) else rng.randint(400, 65000)
    ppid = 0 if rng.random() < 0.25 else rng.choice([1, 4, rng.randint(300, 9500)])

    ev["process"] = {
        "pid": pid,
        "ppid": ppid,
        "name": derive_process_name(new_cmd, template["process"]["name"]),
        "command_line": new_cmd,
        "executor": template["process"]["executor"],
        "user": dst_user,
        "host": dst_host,
        "exit_code": exit_code,
        "status": status,
    }

    # 6. MITRE enrichment: fill canonical tactic_id if empty for single-tactic rows
    for m in ev["mitre"]:
        if not m.get("tactic_id") and m.get("tactic_name") in TACTIC_ID_MAP:
            m["tactic_id"] = TACTIC_ID_MAP[m["tactic_name"]]

    return ev


def build_sampling_pools(originals: list[dict[str, Any]]) -> tuple[list[list[dict[str, Any]]], list[dict[str, Any]]]:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    unique_cmds: dict[tuple[str, str, str], dict[str, Any]] = {}
    for ev in originals:
        m = ev["mitre"][0]
        g_key = (m["tactic_name"], m["technique_id"], m["sub_technique_id"])
        groups[g_key].append(ev)
        c_key = (ev["host"]["platform"], ev["process"]["executor"], ev["process"]["command_line"])
        unique_cmds.setdefault(c_key, ev)
    return list(groups.values()), list(unique_cmds.values())


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Expand caldera_events.json up to target size (~1 GB).")
    parser.add_argument("--input", default="caldera_events.orig.json", help="Path to original Caldera events JSON.")
    parser.add_argument("--output", default="caldera_events.json", help="Output JSON array path.")
    parser.add_argument("--target-bytes", type=int, default=TARGET_1GB_BYTES, help="Target minimum size in bytes.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    rng = random.Random(args.seed)

    with open(args.input, "r", encoding="utf-8") as f:
        originals: list[dict[str, Any]] = json.load(f)

    if not originals:
        raise ValueError(f"No events found in {args.input}")

    mitre_groups, unique_templates = build_sampling_pools(originals)
    tmp_output = f"{args.output}.tmp"

    base_start = dt.datetime(2025, 11, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
    total_span_seconds = int(dt.timedelta(days=270).total_seconds())

    bytes_written = 0
    total_events = 0

    with open(tmp_output, "w", encoding="utf-8", buffering=4 * 1024 * 1024) as out_f:
        out_f.write("[\n")
        bytes_written += 2

        # 1. Write all original events verbatim first
        for idx, ev in enumerate(originals):
            line = json.dumps(ev, ensure_ascii=False)
            if idx > 0:
                out_f.write(",\n")
                bytes_written += 2
            out_f.write(line)
            bytes_written += len(line.encode("utf-8"))
            total_events += 1

        # 2. Stream synthetic campaign bursts until target size is reached
        while bytes_written < args.target_bytes - 4:
            # Simulate a Caldera operation burst of 3-10 events
            burst_len = rng.randint(3, 10)
            burst_time = base_start + dt.timedelta(seconds=rng.randint(0, total_span_seconds))
            src_profile = rng.choice(SOURCE_OPERATORS)
            src_geo = rng.choice(GEO_LOCATIONS)
            dst_geo = src_geo if rng.random() < 0.7 else rng.choice(GEO_LOCATIONS)
            linux_target = rng.choice(LINUX_TARGETS)
            win_target = rng.choice(WINDOWS_TARGETS)

            for _ in range(burst_len):
                if bytes_written >= args.target_bytes - 4:
                    break

                # 75% balanced across MITRE tactic/technique groups, 25% uniform across unique command templates
                if rng.random() < 0.75:
                    template = rng.choice(rng.choice(mitre_groups))
                else:
                    template = rng.choice(unique_templates)

                burst_time += dt.timedelta(seconds=rng.randint(1, 35))
                ts_str = None if rng.random() < 0.02 else burst_time.strftime("%Y-%m-%dT%H:%M:%SZ")
                dst_tuple = linux_target if template["host"]["platform"] == "linux" else win_target

                synthetic = build_event(
                    template=template,
                    timestamp_str=ts_str,
                    src_profile=src_profile,
                    src_geo=src_geo,
                    dst_tuple=dst_tuple,
                    dst_geo=dst_geo,
                    rng=rng,
                )
                line = json.dumps(synthetic, ensure_ascii=False)
                out_f.write(",\n")
                out_f.write(line)
                bytes_written += 2 + len(line.encode("utf-8"))
                total_events += 1

        out_f.write("\n]\n")
        bytes_written += 3

    os.replace(tmp_output, args.output)
    final_size = os.path.getsize(args.output)
    print(f"Wrote {total_events:,} events ({len(originals)} original + {total_events - len(originals):,} synthetic)")
    print(f"Output file: {args.output} ({final_size:,} bytes / {final_size / (1024**3):.4f} GiB / {final_size / 1e9:.4f} GB)")


if __name__ == "__main__":
    main()
