import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from detector import analyze, summary

HERE = Path(__file__).parent
SAMPLES = HERE / "samples"
HEADER = "TimeCreated,EventID,TargetUserName,IpAddress\n"


def run_csv(rows, window=60, failures=3, users=3):
    """Analyze Windows CSV rows given as (second offset, event id, user, ip)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "events.csv"
        path.write_text(HEADER + "".join(
            f"2025-03-01T00:{s // 60:02d}:{s % 60:02d}Z,{event},{user},{ip}\n"
            for s, event, user, ip in rows), encoding="utf-8")
        return analyze(path, 2025, window, failures, users)


def rules(report):
    return [a["rule"] for a in report["alerts"]]


class DetectorTests(unittest.TestCase):
    def test_rollover_sequence_and_unrelated_success(self):
        r = analyze(SAMPLES / "auth.log", 2025, 30, 3, 3)
        self.assertEqual((r["parsed"], r["skipped"]), (5, 0))
        self.assertEqual([a["rule"] for a in r["alerts"]], ["T1110.001", "T1110.003", "T1078"])
        a = r["alerts"][-1]
        self.assertTrue(a["first_seen"].startswith("2025-12"))
        self.assertTrue(a["last_seen"].startswith("2026-01"))
        self.assertEqual(a["login_user"], "guest")
        self.assertEqual(a["failures"], 3)

    def test_benign_windows(self):
        r = analyze(SAMPLES / "windows.csv", 2026, 300, 3, 3)
        self.assertEqual(r, {"parsed": 2, "skipped": 0, "alerts": []})

    def test_window_edge_bad_records_and_safe_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.csv"
            path.write_bytes(b"TimeCreated,EventID,TargetUserName,IpAddress\n"
                             b"\xff\n" + b"x" * 70000 + b"\n" +
                             b"2025-03-01T00:00:00Z,4625,aa\x1b*bb,192.0.2.1\n"
                             b"2025-03-01T00:00:10Z,4625,aa*bb,192.0.2.1\n"
                             b"2025-03-01T00:00:11Z,4624,aa*bb,192.0.2.1\n")
            r = analyze(path, 2025, 10, 2, 2)
        self.assertEqual(r["skipped"], 2)
        self.assertEqual([a["rule"] for a in r["alerts"]], ["T1110.001"])
        self.assertIn(r"aa\*bb", summary(r, True))
        self.assertNotIn("\x1b", summary(r))

    def test_windows_alerts_keep_sources_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.csv"
            path.write_text(
                "TimeCreated,EventID,TargetUserName,IpAddress\n"
                "2025-03-01T00:00:00Z,4625,one,192.0.2.1\n"
                "2025-03-01T00:00:01Z,4625,two,192.0.2.1\n"
                "2025-03-01T00:00:02Z,4624,three,192.0.2.2\n"
                "2025-03-01T02:00:03+02:00,4624,three,192.0.2.1\n",
                encoding="utf-8")
            report = analyze(path, 2025, 30, 2, 2)
        self.assertEqual([a["rule"] for a in report["alerts"]],
                         ["T1110.001", "T1110.003", "T1078"])
        success = report["alerts"][-1]
        self.assertEqual((success["ip"], success["login_user"]), ("192.0.2.1", "three"))


class RuleThresholdTests(unittest.TestCase):
    def test_brute_force_fires_once_at_threshold(self):
        below = run_csv([(i, 4625, "admin", "192.0.2.9") for i in range(2)])
        self.assertEqual(rules(below), [])
        at = run_csv([(i, 4625, "admin", "192.0.2.9") for i in range(6)])
        self.assertEqual(rules(at), ["T1110.001"])
        self.assertEqual(at["alerts"][0]["failures"], 3)
        self.assertEqual(at["alerts"][0]["severity"], "medium")

    def test_spraying_needs_distinct_accounts(self):
        same_user = run_csv([(i, 4625, "admin", "192.0.2.9") for i in range(5)], failures=10)
        self.assertEqual(rules(same_user), [])
        spray = run_csv([(i, 4625, f"user{i}", "192.0.2.9") for i in range(5)], failures=10)
        self.assertEqual(rules(spray), ["T1110.003"])
        self.assertEqual(spray["alerts"][0]["users"], ["user0", "user1", "user2"])
        self.assertEqual(spray["alerts"][0]["severity"], "high")

    def test_success_after_failures_requires_threshold(self):
        few = run_csv([(0, 4625, "admin", "192.0.2.9"), (1, 4625, "admin", "192.0.2.9"),
                       (2, 4624, "admin", "192.0.2.9")])
        self.assertEqual(rules(few), [])
        many = run_csv([*((i, 4625, "admin", "192.0.2.9") for i in range(3)),
                        (3, 4624, "admin", "192.0.2.9")])
        self.assertEqual(rules(many), ["T1110.001", "T1078"])
        self.assertEqual(many["alerts"][-1]["severity"], "critical")
        self.assertEqual(many["alerts"][-1]["login_user"], "admin")

    def test_failures_outside_window_expire(self):
        slow = run_csv([(i * 40, 4625, "admin", "192.0.2.9") for i in range(5)], window=60)
        self.assertEqual(rules(slow), [])
        edge = run_csv([(0, 4625, "admin", "192.0.2.9"), (30, 4625, "admin", "192.0.2.9"),
                        (60, 4625, "admin", "192.0.2.9")], window=60)
        self.assertEqual(rules(edge), ["T1110.001"])

    def test_ipv6_is_normalized_and_bad_ip_skipped(self):
        report = run_csv([(i, 4625, "admin", "2001:DB8:0:0::1") for i in range(3)]
                         + [(4, 4625, "admin", "not-an-ip")])
        self.assertEqual(report["alerts"][0]["ip"], "2001:db8::1")
        self.assertEqual(report["skipped"], 1)

    def test_out_of_order_records_are_skipped(self):
        report = run_csv([(10, 4625, "a", "192.0.2.9"), (5, 4625, "b", "192.0.2.9")])
        self.assertEqual((report["parsed"], report["skipped"]), (1, 1))


class PowerShellExportTests(unittest.TestCase):
    def test_export_csv_quoting_7_digit_fractions_and_local_logons(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.csv"
            path.write_text(
                '"TimeCreated","EventID","TargetUserName","IpAddress"\r\n'
                '"2026-12-11T19:00:00.1234567Z","4625","admin","10.0.0.5"\r\n'
                '"2026-12-11T19:00:01.7654321Z","4625","admin","10.0.0.5"\r\n'
                '"2026-12-11T19:00:02.0000000Z","4624","SYSTEM","-"\r\n',
                encoding="ascii")
            report = analyze(path, 2026, 60, 2, 9)
        self.assertEqual((report["parsed"], report["skipped"]), (2, 1))
        self.assertEqual(rules(report), ["T1110.001"])


class SshFormatTests(unittest.TestCase):
    def analyze_lines(self, *lines, **thresholds):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth.log"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return analyze(path, 2025, thresholds.get("window", 60),
                           thresholds.get("failures", 2), thresholds.get("users", 9))

    def test_invalid_user_iso_timestamp_and_publickey_failure(self):
        report = self.analyze_lines(
            "2025-05-01T10:00:00+00:00 web sshd[1]: Failed password for invalid user oracle from 203.0.113.4 port 1 ssh2",
            "2025-05-01T10:00:01+00:00 web sshd[2]: Failed publickey for root from 203.0.113.4 port 2 ssh2",
            "2025-05-01T10:00:02+00:00 web sshd[3]: Failed keyboard-interactive/pam for oracle from 203.0.113.4 port 3 ssh2",
            "2025-05-01T10:00:03+00:00 web cron[4]: Failed password for root from 203.0.113.4 port 4 ssh2",
        )
        self.assertEqual((report["parsed"], report["skipped"]), (2, 2))
        self.assertEqual(rules(report), ["T1110.001"])
        self.assertEqual(report["alerts"][0]["users"], ["oracle"])


class CliTests(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, str(HERE / "detector.py"), *map(str, args)],
                              capture_output=True, text=True)

    def test_writes_json_and_markdown_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_json, out_md = Path(tmp) / "r.json", Path(tmp) / "r.md"
            result = self.cli(SAMPLES / "auth.log", "--year", 2025, "--window", 30,
                              "--failures", 3, "--users", 3, "--json", out_json, "--markdown", out_md)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.startswith("5 events | 0 skipped | 3 alerts"))
            self.assertEqual(len(json.loads(out_json.read_text(encoding="utf-8"))["alerts"]), 3)
            self.assertIn("T1078", out_md.read_text(encoding="utf-8"))

    def test_rejects_non_positive_thresholds(self):
        result = self.cli(SAMPLES / "auth.log", "--failures", 0)
        self.assertEqual(result.returncode, 2)
        self.assertIn("thresholds must be positive", result.stderr)
