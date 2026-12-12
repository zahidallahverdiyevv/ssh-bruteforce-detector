#!/usr/bin/env python3
"""
SSH Brute-Force Detector - analyses Linux auth.log files and flags attacking IPs.

Detection rules:
  * BRUTE_FORCE      - N or more failed logins from one IP inside a time window
  * USER_ENUMERATION - one IP trying many different (often invalid) usernames
  * SUCCESS_AFTER_FAIL - a successful login from an IP that was brute-forcing (possible compromise)
"""
import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta

FAILED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*sshd\[\d+\]: Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
INVALID = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*sshd\[\d+\]: Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")
ACCEPTED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*sshd\[\d+\]: Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.]+)")

SEVERITY = {"BRUTE_FORCE": "HIGH", "USER_ENUMERATION": "MEDIUM", "SUCCESS_AFTER_FAIL": "CRITICAL"}
MITRE = {"BRUTE_FORCE": "T1110.001", "USER_ENUMERATION": "T1087", "SUCCESS_AFTER_FAIL": "T1078"}


def parse_ts(raw: str, year: int) -> datetime:
    return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")


def parse_log(path: str, year: int):
    failures, accepted, users = defaultdict(list), defaultdict(list), defaultdict(set)
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if m := FAILED.search(line):
                ts = parse_ts(m["ts"], year)
                failures[m["ip"]].append(ts)
                users[m["ip"]].add(m["user"])
            elif m := INVALID.search(line):
                users[m["ip"]].add(m["user"])
            elif m := ACCEPTED.search(line):
                accepted[m["ip"]].append((parse_ts(m["ts"], year), m["user"]))
    return failures, accepted, users


def max_in_window(times, window):
    """Largest number of events that fit inside any sliding window."""
    times = sorted(times)
    best, start = 0, 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def detect(failures, accepted, users, threshold, window_min, enum_threshold):
    window = timedelta(minutes=window_min)
    alerts = []
    attackers = set()
    for ip, times in failures.items():
        peak = max_in_window(times, window)
        if peak >= threshold:
            attackers.add(ip)
            alerts.append({"rule": "BRUTE_FORCE", "ip": ip, "failed_attempts": len(times),
                           "peak_in_window": peak, "first_seen": str(min(times)), "last_seen": str(max(times))})
    for ip, names in users.items():
        if len(names) >= enum_threshold:
            alerts.append({"rule": "USER_ENUMERATION", "ip": ip, "distinct_users": len(names),
                           "sample_users": sorted(names)[:8]})
    for ip, logins in accepted.items():
        if ip in attackers:
            for ts, user in logins:
                if ts >= min(failures[ip]):
                    alerts.append({"rule": "SUCCESS_AFTER_FAIL", "ip": ip, "user": user, "time": str(ts)})
    for a in alerts:
        a["severity"] = SEVERITY[a["rule"]]
        a["mitre"] = MITRE[a["rule"]]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    return sorted(alerts, key=lambda a: order[a["severity"]])


def main():
    p = argparse.ArgumentParser(description="Detect SSH brute-force attacks in auth.log")
    p.add_argument("logfile")
    p.add_argument("-t", "--threshold", type=int, default=5, help="failed logins to trigger (default 5)")
    p.add_argument("-w", "--window", type=int, default=10, help="time window in minutes (default 10)")
    p.add_argument("-e", "--enum-threshold", type=int, default=4, help="distinct usernames for enumeration")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year of the log (syslog has none)")
    p.add_argument("--json", action="store_true", help="output JSON (for SIEM ingestion)")
    p.add_argument("--blocklist", help="write attacking IPs to a file (one per line)")
    args = p.parse_args()

    failures, accepted, users = parse_log(args.logfile, args.year)
    alerts = detect(failures, accepted, users, args.threshold, args.window, args.enum_threshold)

    if args.blocklist:
        ips = sorted({a["ip"] for a in alerts})
        with open(args.blocklist, "w") as fh:
            fh.write("\n".join(ips) + "\n")

    if args.json:
        print(json.dumps(alerts, indent=2))
        return

    print(f"Analysed {sum(len(v) for v in failures.values())} failed logins from {len(failures)} IPs")
    print(f"Alerts: {len(alerts)}\n")
    for a in alerts:
        details = ", ".join(f"{k}={v}" for k, v in a.items() if k not in ("rule", "ip", "severity", "mitre"))
        print(f"[{a['severity']:<8}] {a['rule']:<19} {a['ip']:<16} ({a['mitre']})  {details}")


if __name__ == "__main__":
    main()
