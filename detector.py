"""Offline authentication log triage."""
import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path

PASSWORD = re.compile(r"^(?:[A-Za-z]{3} +\d{1,2} \d{2}:\d{2}:\d{2}|\S+) \S+ sshd(?:\[\d+\])?: (Failed|Accepted) (password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?(\S+) from (\S+) port \d+")
RULES = {
    "T1110.001": ("medium", "Review failed accounts and confirm the source with their owners."),
    "T1110.003": ("high", "Check targeted accounts for related activity and verify MFA coverage."),
    "T1078": ("critical", "Verify the login with the account owner and review the resulting session."),
}


def clean(value):
    return "".join(c for c in value if c.isprintable())


def iso(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def analyze(path, year, window, failures, users):
    # A global expiry queue removes inactive IPs even if they never reappear.
    expiry = deque()
    groups = {}
    alerts = []
    skipped = parsed = 0
    previous = None
    month = None
    is_csv = path.suffix.lower() == ".csv"
    with path.open("rb") as stream:
        header = None
        while line := stream.readline(65537):
            if len(line) > 65536:
                while line and not line.endswith(b"\n"):
                    line = stream.readline(65537)
                skipped += 1
                continue
            try:
                raw = line.decode("utf-8-sig").strip()
                if is_csv:
                    fields = next(csv.reader([raw], strict=True))
                    if header is None:
                        if not {"TimeCreated", "EventID", "TargetUserName", "IpAddress"} <= set(fields):
                            raise ValueError
                        header = fields
                        continue
                    row = dict(zip(header, fields, strict=True))
                    stamp = iso(row["TimeCreated"])
                    ok = {"4624": True, "4625": False}[row["EventID"]]
                    user, address = row["TargetUserName"], row["IpAddress"]
                else:
                    match = PASSWORD.search(raw)
                    if not match:
                        raise ValueError
                    action, method, user, address = match.groups()
                    if action == "Failed" and method == "publickey":
                        raise ValueError
                    ok = action == "Accepted"
                    parts = raw.split()
                    if parts[0].isalpha():
                        next_year = year + int(month == 12 and parts[0] == "Jan")
                        stamp = datetime.strptime(" ".join([str(next_year), *parts[:3]]),
                                                  "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
                    else:
                        stamp = iso(parts[0])
                address = str(ipaddress.ip_address(address))
                user = clean(user.strip())
                if not user or (previous and stamp < previous):
                    raise ValueError
            except (ValueError, IndexError, KeyError, OverflowError, csv.Error, StopIteration):
                skipped += 1
                continue
            year, month = stamp.year, stamp.month
            previous = stamp
            parsed += 1
            while expiry and (stamp - expiry[0][0]).total_seconds() > window:
                _, old_ip = expiry.popleft()
                events, counts = groups[old_ip]
                _, name = events.popleft()
                counts[name] -= 1
                if not counts[name]:
                    del counts[name]
                if not events:
                    del groups[old_ip]
            events, counts = groups.get(address, ((), {}))
            rules = []
            if ok:
                if len(events) >= failures:
                    rules.append("T1078")
            else:
                if not events:
                    events, counts = groups[address] = (deque(), Counter())
                new_user = user not in counts
                events.append((stamp, user))
                counts[user] += 1
                expiry.append((stamp, address))
                if len(events) == failures:
                    rules.append("T1110.001")
                if new_user and len(counts) == users:
                    rules.append("T1110.003")
            for rule in rules:
                severity, response = RULES[rule]
                alerts.append(dict(rule=rule, severity=severity, ip=address,
                                   first_seen=events[0][0].isoformat(), last_seen=stamp.isoformat(),
                                   failures=len(events), users=sorted(counts), login_user=user if ok else None,
                                   response=response))
    return dict(parsed=parsed, skipped=skipped, alerts=alerts)


def summary(report, markdown=False):
    lines = [f"{report['parsed']} events | {report['skipped']} skipped | {len(report['alerts'])} alerts"]
    for a in report["alerts"]:
        def display(value):
            return re.sub(r"([^\w\s])", r"\\\1", value) if markdown else value
        names = ", ".join(map(display, a["users"]))
        login = " | login " + display(a["login_user"]) if a["login_user"] else ""
        lines.extend([f"{a['severity'].upper()} {a['rule']} {a['ip']} | {a['failures']} failures | {names}{login}",
                      f"  {a['first_seen']} to {a['last_seen']} | {a['response']}"])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--year", type=int, default=datetime.now().year)
    for name, default in [("window", 300), ("failures", 5), ("users", 4)]:
        parser.add_argument("--" + name, type=int, default=default)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args()
    if min(args.window, args.failures, args.users) < 1 or not 1 <= args.year <= 9999:
        parser.error("thresholds must be positive and year must be 1 through 9999")
    report = analyze(args.input, args.year, args.window, args.failures, args.users)
    sys.stdout.reconfigure(errors="backslashreplace")
    print(summary(report))
    if args.json:
        args.json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(summary(report, True).replace("\n", "  \n"), encoding="utf-8")


if __name__ == "__main__":
    main()
