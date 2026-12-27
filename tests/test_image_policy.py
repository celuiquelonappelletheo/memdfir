from unittest.mock import patch
from pathlib import Path
import runpy
import unittest


check = runpy.run_path(str(Path(__file__).resolve().parents[1] / ".github" / "check_image.py"))["check"]


class ImagePolicyTests(unittest.TestCase):
    def setUp(self):
        self.issue = dict(VulnerabilityID="CVE-2026-124747", Severity="HIGH",
                          PkgName="busybox", InstalledVersion="1.38.0-r9")
        self.base = dict(Type="alpine", Class="os-pkgs", Packages=[
            dict(Name="busybox", Version="1.38.0-r9"), dict(Name="python3", Version="3.14")],
            Vulnerabilities=[self.issue])
        self.python = dict(Type="python-pkg", Class="lang-pkgs", Packages=[
            dict(Name="memdfir", Version="dev"), dict(Name="volatility3", Version="2")])
        self.report = {"Metadata": {"OS": {"Family": "alpine", "Name": "3.25.1"}},
                       "Results": [self.base, self.python]}
        output = patch("builtins.print")
        output.start()
        self.addCleanup(output.stop)

    def test_exact_exception_and_clean_scan(self):
        self.assertTrue(check(self.report))
        self.base.pop("Vulnerabilities")
        self.assertTrue(check(self.report))

    def test_new_or_changed_findings_block(self):
        for change in (dict(VulnerabilityID="CVE-2099-0001"), dict(Severity="CRITICAL"),
                       dict(PkgName="other"), dict(InstalledVersion="1.38.0-r10")):
            with self.subTest(change=change):
                self.base["Vulnerabilities"] = [self.issue, dict(self.issue, **change)]
                self.assertFalse(check(self.report))

    def test_no_exception_for_python_or_changed_base(self):
        self.python["Vulnerabilities"] = [self.issue]
        self.assertFalse(check(self.report))
        self.python.pop("Vulnerabilities")
        self.report["Metadata"]["OS"]["Name"] = "3.25.2"
        self.assertFalse(check(self.report))

    def test_missing_inventory_blocks(self):
        self.report["Results"].pop()
        with self.assertRaises(ValueError):
            check(self.report)
