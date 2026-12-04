from pathlib import Path
import tempfile
import unittest

from detector import analyze, summary


class DetectorTests(unittest.TestCase):
    def test_rollover_sequence_and_unrelated_success(self):
        r = analyze(Path("samples/auth.log"), 2025, 30, 3, 3)
        self.assertEqual((r["parsed"], r["skipped"]), (5, 0))
        self.assertEqual([a["rule"] for a in r["alerts"]], ["T1110.001", "T1110.003", "T1078"])
        a = r["alerts"][-1]
        self.assertTrue(a["first_seen"].startswith("2025-12"))
        self.assertTrue(a["last_seen"].startswith("2026-01"))
        self.assertEqual(a["login_user"], "guest")
        self.assertEqual(a["failures"], 3)

    def test_benign_windows(self):
        r = analyze(Path("samples/windows.csv"), 2026, 300, 3, 3)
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
