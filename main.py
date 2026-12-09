import argparse
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Dict, List


SSH_FAIL_RE = re.compile(
    r"(?:Failed password for (?:invalid user )?(?P<user>\S+)|Invalid user (?P<inv_user>\S+))\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})",
    re.IGNORECASE,
)
FTP_FAIL_RE = re.compile(
    r"(?:FAIL LOGIN|authentication failure).*?(?:Client\s+\"|\brhost=)(?P<ip>(?:\d{1,3}\.){3}\d{1,3})",
    re.IGNORECASE,
)


def demo_auth_lines() -> List[str]:
    return [
        "Dec 09 09:10:01 srv sshd[101]: Failed password for root from 203.0.113.55 port 51200 ssh2",
        "Dec 09 09:10:02 srv sshd[102]: Failed password for root from 203.0.113.55 port 51201 ssh2",
        "Dec 09 09:10:03 srv sshd[103]: Failed password for admin from 203.0.113.55 port 51202 ssh2",
        "Dec 09 09:10:04 srv sshd[104]: Invalid user deploy from 203.0.113.55 port 51203 ssh2",
        "Dec 09 09:10:05 srv sshd[105]: Failed password for root from 203.0.113.55 port 51204 ssh2",
        "Dec 09 09:10:06 srv sshd[106]: Failed password for ubuntu from 203.0.113.55 port 51205 ssh2",
        "Dec 09 09:11:10 srv vsftpd[201]: [admin] FAIL LOGIN: Client \"198.51.100.77\"",
        "Dec 09 09:11:12 srv vsftpd[202]: [ftp] FAIL LOGIN: Client \"198.51.100.77\"",
        "Dec 09 09:11:14 srv vsftpd[203]: [root] FAIL LOGIN: Client \"198.51.100.77\"",
        "Dec 09 09:11:16 srv vsftpd[204]: [test] FAIL LOGIN: Client \"198.51.100.77\"",
        "Dec 09 09:11:18 srv vsftpd[205]: [admin] FAIL LOGIN: Client \"198.51.100.77\"",
        "Dec 09 09:12:00 srv sshd[301]: Failed password for alice from 192.0.2.15 port 44100 ssh2",
    ]


def analyze_auth_logs(lines: List[str], source: str, threshold: int = 5) -> Dict:
    ip_counts = Counter()
    ip_services = defaultdict(set)
    ip_users = defaultdict(set)

    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        m_ssh = SSH_FAIL_RE.search(line)
        if m_ssh:
            ip = m_ssh.group("ip")
            user = m_ssh.group("user") or m_ssh.group("inv_user") or "unknown"
            ip_counts[ip] += 1
            ip_services[ip].add("SSH")
            ip_users[ip].add(user)
            continue

        m_ftp = FTP_FAIL_RE.search(line)
        if m_ftp:
            ip = m_ftp.group("ip")
            ip_counts[ip] += 1
            ip_services[ip].add("FTP")

    alerts = []
    for ip, count in ip_counts.most_common():
        if count >= threshold:
            severity = "CRITICAL" if count >= threshold * 2 else "HIGH"
            alerts.append({
                "ip": ip,
                "failed_attempts": count,
                "services": sorted(ip_services[ip]),
                "targeted_users": sorted(ip_users[ip]),
                "severity": severity,
                "recommended_block": f"sudo ufw deny from {ip} to any",
            })

    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "source": source,
        "lines_scanned": len(lines),
        "threshold": threshold,
        "total_failed_attempts": sum(ip_counts.values()),
        "alerts": alerts,
    }


def print_report(report: Dict) -> None:
    print("=" * 70)
    print(f"AUTH BRUTE-FORCE DETECTOR | {report['source']}")
    print("=" * 70)
    print(
        f"Lines scanned: {report['lines_scanned']} | "
        f"Failed logins: {report['total_failed_attempts']} | "
        f"Threshold: {report['threshold']}\n"
    )
    if not report["alerts"]:
        print("[OK] No brute-force activity exceeded the threshold.")
        return

    print(f"[!] ALERT: {len(report['alerts'])} source IP(s) flagged for brute-force behavior:\n")
    for a in report["alerts"]:
        services = ", ".join(a["services"])
        users = ", ".join(a["targeted_users"]) if a["targeted_users"] else "N/A"
        print(f"  [{a['severity']}] {a['ip']} — {a['failed_attempts']} failed attempts ({services})")
        print(f"      Targeted users : {users}")
        print(f"      Mitigation     : {a['recommended_block']}\n")


def parse_args():
    parser = argparse.ArgumentParser(
        prog="auth-bruteforce-detector",
        description="Defensive Blue Team CLI to detect SSH & FTP brute-force attacks in auth logs.",
    )
    parser.add_argument("--file", help="Path to auth.log / vsftpd.log file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed login threshold to trigger alert (default: 5)")
    parser.add_argument("--json", dest="json_out", help="Export detection report to a JSON file")
    parser.add_argument("--demo", action="store_true", help="Run offline with simulated SSH/FTP brute-force logs")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.demo or not args.file:
        report = analyze_auth_logs(demo_auth_lines(), "demo_auth.log", threshold=args.threshold)
    else:
        with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
            report = analyze_auth_logs(f.readlines(), args.file, threshold=args.threshold)

    print_report(report)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"[+] JSON report saved to: {args.json_out}")


if __name__ == "__main__":
    main()
