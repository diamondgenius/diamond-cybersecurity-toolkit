import contextlib
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from diamond_toolkit.cli import main, normalize


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "input.csv"

    def write_rows(self, rows):
        with self.source.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Plugin ID", "Risk", "Host", "Protocol", "Port", "Name", "CVE"])
            writer.writerows(rows)

    def test_duplicates_merge_cves_and_keep_highest_severity(self):
        self.write_rows([
            ["1", "Medium", "example.test", "tcp", "443", "Demo", "CVE-2099-0001"],
            ["1", "High", "EXAMPLE.TEST", "TCP", "443", "Demo", "CVE-2099-0002"],
            ["1", "Low", "example.test", "udp", "443", "Demo", ""],
        ])
        findings = normalize(self.source)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["occurrences"], 2)
        self.assertEqual(findings[0]["cves"], ["CVE-2099-0001", "CVE-2099-0002"])

    def test_invalid_input_creates_no_output(self):
        output = self.root / "output.json"
        for risk, port in [("Urgent", "443"), ("High", "65536"), ("High", "abc")]:
            with self.subTest(risk=risk, port=port):
                self.write_rows([["1", risk, "192.0.2.1", "tcp", port, "Demo", ""]])
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main([str(self.source), "--output", str(output)]), 2)
                self.assertFalse(output.exists())

    def test_missing_columns(self):
        self.source.write_text("Host\n192.0.2.1\n")
        with self.assertRaisesRegex(ValueError, "Missing Nessus columns"):
            normalize(self.source)

    def test_json_roundtrip_and_existing_output_protected(self):
        self.write_rows([["1", "High", "192.0.2.1", "tcp", "443", "Demo", ""]])
        output = self.root / "output.json"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.source), "--output", str(output)]), 0)
        original = output.read_bytes()
        self.assertEqual(json.loads(original)["findings"][0]["port"], 443)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([str(self.source), "--output", str(output)]), 2)
        self.assertEqual(output.read_bytes(), original)

    def test_csv_formulas_are_neutralized(self):
        self.write_rows([["1", "Low", "192.0.2.1", "tcp", "80", "  =1+1", ""]])
        output = self.root / "output.csv"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.source), "--format", "csv", "--output", str(output)]), 0)
        with output.open(newline="") as f:
            self.assertEqual(next(csv.DictReader(f))["title"], "'=1+1")

    def test_quoted_multiline_fields(self):
        self.write_rows([["1", "Low", "192.0.2.1", "tcp", "80", "Demo, line one\nline two", ""]])
        self.assertEqual(normalize(self.source)[0]["title"], "Demo, line one\nline two")


if __name__ == "__main__":
    unittest.main()
