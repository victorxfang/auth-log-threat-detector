# Auth Log Threat Detector

[![CI](https://github.com/victorxfang/auth-log-threat-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/victorxfang/auth-log-threat-detector/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![MITRE ATT&CK T1110](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110-red)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

A command-line detector for credential attacks in authentication logs. It reads Linux SSH logs or Windows Security events (4624/4625) and raises MITRE ATT&CK-mapped alerts for brute force, password spraying, and the most important case: a successful login right after a burst of failures. Each alert comes with a severity, the evidence behind it and a response step. Reports are written as JSON or Markdown.

## Overview

Brute-force and password-spraying attempts hit almost every internet-facing SSH server and Active Directory environment. The raw logs are noisy: thousands of failures, mostly harmless, with the one that matters buried among them. A SOC analyst needs answers to three questions fast:

1. Is one source hammering one account? (**brute force**)
2. Is one source trying a few passwords across many accounts? (**password spraying**, which is designed to stay under lockout thresholds)
3. **Did any of it work?**

This tool answers those questions offline from an exported log, using the sliding-window correlation a SIEM rule would use.

## Goals and scope

**Goals**

- Correlate failures per source IP over a configurable time window, and alert on the threshold crossing, not on every event.
- Escalate to critical when a success follows the failure threshold from the same source.
- Handle real-world log problems: yearless syslog timestamps, New Year rollover, time zones, malformed or oversized lines, and hostile usernames.
- Stream the input, so large logs never have to fit in memory.

**Out of scope**

- Live tailing and alert delivery (email, Slack, SIEM forwarding).
- Geolocation or threat-intel enrichment of source IPs.
- Distributed attacks spread over many source IPs (per-account correlation is listed under future work).

## How it works

```mermaid
flowchart LR
    log["auth.log (sshd)<br/>or Windows CSV (4624/4625)"] --> parse["Streaming parser<br/>line by line, 64 KiB cap,<br/>timestamps normalized to UTC"]
    parse --> win["Per-IP sliding window<br/>deque of failures +<br/>counter of distinct accounts"]
    win -->|"failures = threshold"| bf["MEDIUM · T1110.001<br/>Brute force"]
    win -->|"distinct accounts = threshold"| sp["HIGH · T1110.003<br/>Password spraying"]
    win -->|"success after threshold"| va["CRITICAL · T1078<br/>Valid account used"]
    bf & sp & va --> out["Console summary<br/>JSON / Markdown report"]
```

A single global expiry queue removes old failures from every IP's window, including IPs that never send another event, so memory stays bounded by the window rather than the log size.

## Detection rules

| Severity | Technique | Trigger (defaults) | Response guidance in the report |
| --- | --- | --- | --- |
| Medium | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | Failures from one IP reach `--failures` (5) within `--window` seconds (300) | Review failed accounts and confirm the source with their owners |
| High | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | Distinct accounts tried by one IP reach `--users` (4) within the window | Check targeted accounts for related activity and verify MFA coverage |
| Critical | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | A successful login from an IP that has reached the failure threshold within the window | Verify the login with the account owner and review the resulting session |

Brute-force and spraying alerts fire once per threshold crossing, not once per event, which keeps the report readable. Every qualifying success raises its own critical alert.

## Technologies

Python 3.11+ standard library only (`collections.deque`, `Counter`, `csv`, `datetime`, `ipaddress`, `re`), `unittest`, and GitHub Actions CI on Ubuntu and Windows across Python 3.11 to 3.13.

## Usage

```powershell
python detector.py samples/auth.log --year 2025 --window 30 --failures 3 --users 3 `
    --json reports/auth.json --markdown reports/auth.md
python detector.py samples/windows.csv
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--window` | 300 | Correlation window in seconds |
| `--failures` | 5 | Failures from one IP that raise a brute-force alert |
| `--users` | 4 | Distinct accounts from one IP that raise a spraying alert |
| `--year` | current year | Starting year for yearless syslog timestamps |
| `--json`, `--markdown` | none | Write a report file in addition to the console summary |

## Sample output

Real output for the bundled synthetic sample, which uses documentation IPs. One source tries three accounts across midnight on New Year's Eve, then logs in as one of them:

```text
5 events | 0 skipped | 3 alerts
MEDIUM T1110.001 198.51.100.7 | 3 failures | analyst, guest, operator
  2025-12-31T23:59:40+00:00 to 2026-01-01T00:00:01+00:00 | Review failed accounts and confirm the source with their owners.
HIGH T1110.003 198.51.100.7 | 3 failures | analyst, guest, operator
  2025-12-31T23:59:40+00:00 to 2026-01-01T00:00:01+00:00 | Check targeted accounts for related activity and verify MFA coverage.
CRITICAL T1078 198.51.100.7 | 3 failures | analyst, guest, operator | login guest
  2025-12-31T23:59:40+00:00 to 2026-01-01T00:00:02+00:00 | Verify the login with the account owner and review the resulting session.
```

The fifth event, a public-key login from an unrelated IP, correctly raises nothing. The Windows sample (one typo, then a successful login) prints `2 events | 0 skipped | 0 alerts`.

## Supported inputs

**Linux SSH (`auth.log`, `secure`, or `journalctl -u ssh` output):** sshd `Failed`/`Accepted` lines for password and keyboard-interactive logins, including `invalid user` attempts, plus successful public-key logins. Both classic syslog timestamps (`Dec 31 23:59:40`) and ISO timestamps are accepted. Failed public-key attempts are ignored, because they are key probing, not password guessing. Lines from other processes are skipped.

**Windows Security events (`.csv`):** a header with `TimeCreated`, `EventID`, `TargetUserName` and `IpAddress` in any order, where EventID is 4624 (success) or 4625 (failure). One way to export it from a Windows host, as an administrator:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625 } |
  Sort-Object TimeCreated |
  ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{
      TimeCreated    = $_.TimeCreated.ToUniversalTime().ToString('o')
      EventID        = $_.Id
      TargetUserName = $d.TargetUserName
      IpAddress      = $d.IpAddress
    }
  } | Export-Csv events.csv -NoTypeInformation
```

Local logons with an `IpAddress` of `-` are counted as skipped, since there is no network source to correlate.

## Security and robustness

Log files can contain attacker-controlled text: usernames come straight from login attempts.

- **Escaped output.** Non-printable characters are stripped from usernames, so a username containing terminal escape codes cannot rewrite the console. Markdown special characters are escaped in Markdown reports.
- **Bounded input.** Lines longer than 64 KiB are skipped without being loaded whole. Invalid UTF-8, invalid IP addresses and out-of-order timestamps are skipped and counted, never fatal.
- **Check the skipped count first.** A high skipped count means part of the log was not analyzed.

## Testing

```powershell
python -m unittest -v
```

The 14 tests cover each rule at and below its threshold, window expiry including the exact boundary, per-source isolation, IPv6 normalization, out-of-order and malformed records, oversized lines, terminal-escape and Markdown escaping, `invalid user` and failed-public-key handling, year rollover, time-zone offsets, the exact CSV format `Export-Csv` produces, and the CLI (report files and argument validation). I confirmed they catch real bugs by deliberately breaking the brute-force threshold, which made the suite fail. CI runs them on Ubuntu and Windows with Python 3.11, 3.12 and 3.13, then runs the detector on both samples.

## Limitations and future work

- **One source IP is not one attacker.** A NAT or VPN address can represent many users, and a distributed attack spreads across many IPs. Next step: a per-account correlation rule, to catch many IPs against one account.
- Thresholds are global. Per-account or per-subnet baselines would cut false positives from shared addresses.
- The input must be in chronological order (`Get-WinEvent` returns newest first, hence the `Sort-Object`).
- Windows input is CSV, not native `.evtx`. Reading EVTX or Sysmon/JSON exports directly is planned.
- Credential stuffing (T1110.004) is not distinguished from spraying yet.

## Lessons learned

- **Alert on crossings, not events.** The first instinct is to alert on every failure past the threshold. Firing once per crossing keeps the report readable and matches how SIEM correlation rules behave.
- **Timestamps are the hardest part of log parsing.** Syslog has no year, so a log spanning New Year's Eve would go back in time without explicit rollover handling. Mixed time zones have to be normalized before any window math.
- **The success matters more than the failures.** Thousands of failed logins are background noise on any public SSH server. A success from the same source is the one alert worth waking someone up for, which is why it is the only critical rule.

## License

MIT
