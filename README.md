# Auth Log Threat Detector

[![CI](https://github.com/victorxfang/auth-log-threat-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/victorxfang/auth-log-threat-detector/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![MITRE ATT&CK T1110](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110-red)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

An offline Python 3.11+ command-line tool for triaging authentication records. It shows which accounts a source tried, when the attempts happened, and whether a login followed. The samples are synthetic and use documentation IP addresses.

## Run the samples

From the repository root with Python 3.12, run:

```sh
python -m unittest
python -c "from pathlib import Path; Path('reports').mkdir(exist_ok=True)"
python detector.py samples/auth.log --year 2025 --window 30 --failures 3 --users 3 --json reports/auth.json --markdown reports/auth.md
python detector.py samples/windows.csv
```

The SSH summary begins:

```text
5 events | 0 skipped | 3 alerts
MEDIUM T1110.001 198.51.100.7 | 3 failures | analyst, guest, operator
  2025-12-31T23:59:40+00:00 to 2026-01-01T00:00:01+00:00 | Review failed accounts and confirm the source with their owners.
```

The Windows sample prints `2 events | 0 skipped | 0 alerts`. A single typing mistake followed by a successful login falls below the default threshold.

## Inputs and methodology

Supply one chronologically ordered UTF-8 file. The standard-library parser reads one line at a time. A `.csv` extension selects Windows mode. CSV needs a header with these exact names, in any order, and one record per physical line:

| Column | Expected value |
| --- | --- |
| TimeCreated | ISO timestamp, preferably with offset |
| EventID | 4624 (success) or 4625 (failure) |
| TargetUserName | Account name |
| IpAddress | IPv4 or IPv6 source address |

For SSH, supply sshd password or keyboard-interactive outcomes, or a successful public-key login, with timestamp, hostname and process tag as in the sample. Offset-free timestamps are interpreted as UTC. Yearless syslog uses English month names and the local current year by default. Set `--year` to the starting year of archived logs. A December-to-January transition advances the year.

For each source IP, a queue holds its recent failures and a counter tracks distinct account names. Expired failures leave both structures. This preserves attempts either side of a clock-minute boundary. The default window includes events exactly 300 seconds apart.

| Alert | Trigger | Interpretation |
| --- | --- | --- |
| Medium, T1110.001 | Failure count reaches `--failures` (default 5) | Repeated guessing from one source |
| High, T1110.003 | Distinct accounts reach `--users` (default 4) | One source may be trying a password across accounts |
| Critical, T1078 | A success follows at least the failure threshold from that IP within the window | A session now exists to investigate |

The first two alerts fire on threshold crossings. Each qualifying success generates its own alert. Reports include the time range, source, failed accounts, failure count, successful account when applicable, and a response suggestion.

## Troubleshooting and limitations

Check the skipped count first. Unsupported records, invalid UTF-8, invalid addresses, out-of-order events and lines over 64 KiB are skipped. During review, the SSH parser was tightened to require an sshd record prefix and exclude failed public-key authentication from password-guessing evidence.

The unittest suite covers both formats, year rollover, exact window expiry, benign traffic, malformed records and Markdown escaping. Input is streamed, while recent failures and emitted findings occupy memory. A high-volume collection may need incremental report writing.

A shared source IP can represent many people. The highest severity prioritizes session review, but the successful account can differ from the targeted accounts. Verify source ownership and MFA or endpoint evidence before treating it as a compromise.
