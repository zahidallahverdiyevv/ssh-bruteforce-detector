# SSH Brute-Force Detector

Analyses Linux `auth.log` files and flags SSH attacks with severity levels and **MITRE ATT&CK** mapping. It works like a lightweight version of the detection rules you would write in Wazuh or ELK.

## Detection rules

| Rule | Logic | Severity | MITRE |
|---|---|---|---|
| `BRUTE_FORCE` | ≥ N failed logins from one IP inside a sliding time window | HIGH | T1110.001 |
| `USER_ENUMERATION` | one IP trying many different usernames | MEDIUM | T1087 |
| `SUCCESS_AFTER_FAIL` | successful login from an IP that was brute-forcing (possible compromise) | CRITICAL | T1078 |

## Usage

```bash
python detector.py samples/auth.log --year 2026
python detector.py /var/log/auth.log -t 10 -w 5          # 10 failures in 5 minutes
python detector.py samples/auth.log --json                # JSON for SIEM ingestion
python detector.py samples/auth.log --blocklist block.txt # export attacker IPs
```

## Example output

```
Analysed 25 failed logins from 4 IPs
Alerts: 4

[CRITICAL] SUCCESS_AFTER_FAIL  185.220.101.45   (T1078)  user=root, time=2026-12-11 10:03:30
[HIGH    ] BRUTE_FORCE         185.220.101.45   (T1110.001)  failed_attempts=14, peak_in_window=14, ...
[HIGH    ] BRUTE_FORCE         45.142.212.100   (T1110.001)  failed_attempts=7, peak_in_window=7, ...
[MEDIUM  ] USER_ENUMERATION    45.142.212.100   (T1087)  distinct_users=7, sample_users=[...]
```

The slow scanner `103.77.20.9` (3 attempts over 40 minutes) stays below the threshold, and normal admin typos don't trigger alerts.

## How it works

1. Parses `Failed password`, `Invalid user` and `Accepted` events from sshd with regex
2. Uses a **sliding window** to find the peak number of failures per IP
3. Correlates successful logins with earlier brute-force activity
4. Sorts alerts by severity and can export a blocklist for `iptables` / `fail2ban`

No dependencies, just the Python 3.8+ standard library.

> `samples/auth.log` is synthetic test data.
