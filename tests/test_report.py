import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from src.report import report

SAMPLES = [
    ("recon", "headers", "A05:2021", "CWE-16", "T1595", False, "2026-01-01T00:00:01Z"),
    ("scan", "ports", "A05:2021", "CWE-200", "T1046", True, "2026-01-01T00:00:02Z"),
    ("sqli", "union", "A03:2021", "CWE-89", "T1190", True, "2026-01-01T00:00:03Z"),
    ("sqli", "blind", "A03:2021", "CWE-89", "T1190", False, "2026-01-01T00:00:04Z"),
    ("auth", "bruteforce", "A07:2021", "CWE-307", "T1110", True, "2026-01-01T00:00:05Z"),
]


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.ev = self.tmp / "evidence"
        for module, test, owasp, cwe, attack, vuln, ts in SAMPLES:
            d = self.ev / module
            d.mkdir(parents=True, exist_ok=True)
            data = {"timestamp_utc": ts, "module": module, "test": test, "owasp": owasp,
                    "cwe": cwe, "attack": attack, "vulnerable": vuln}
            (d / (ts.replace(":", "") + "-" + test + ".json")).write_text(json.dumps(data), encoding="utf-8")
        (self.ev / "auth" / "corrupto.json").write_text("{no es json", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_load_evidence(self):
        entries = report.load_evidence(self.ev)
        self.assertEqual(len(entries), 5)
        self.assertEqual(entries[0]["test"], "headers")

    def test_load_missing_dir(self):
        self.assertEqual(report.load_evidence(self.tmp / "nope"), [])

    def test_summarize(self):
        s = report.summarize(report.load_evidence(self.ev))
        self.assertEqual(s["total"], 5)
        self.assertEqual(s["vulnerable"], 3)
        self.assertEqual(s["by_module"], {"auth": 1, "recon": 1, "scan": 1, "sqli": 2})
        self.assertEqual(s["by_owasp"]["A03:2021"], 2)
        self.assertEqual(len(s["findings"]), 5)

    def test_format_text(self):
        text = report.format_text(report.summarize(report.load_evidence(self.ev)))
        self.assertIn("Total de hallazgos: 5", text)
        self.assertIn("Vulnerables: 3", text)
        self.assertIn("sqli: 2", text)
        self.assertIn("[VULNERABLE] sqli/union", text)

    def test_format_text_empty(self):
        self.assertIn("sin evidencia", report.format_text(report.summarize([])))

    def test_run_writes_report(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            report.run(evidence_dir=self.ev)
        data = json.loads((self.ev / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(data["total"], 5)
        self.assertEqual(data["vulnerable"], 3)
        self.assertEqual(data["by_module"]["sqli"], 2)
        self.assertIn("Total de hallazgos: 5", buf.getvalue())
        # una segunda corrida no cuenta report.json como hallazgo
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(report.run(evidence_dir=self.ev)["total"], 5)

    def test_run_without_evidence(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            result = report.run(evidence_dir=self.tmp / "vacio")
        self.assertIn("sin evidencia", buf.getvalue())
        self.assertEqual(result["total"], 0)
        self.assertFalse((self.tmp / "vacio" / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
