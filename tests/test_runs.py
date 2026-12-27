import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from analyzer.cli import main
from analyzer.core.context import NormalizationContext
from analyzer.core.runs import current_files
from analyzer.orchestrator import Orchestrator


class RunTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.net = self.root / "image.vmem_netscan.json"
        self.net.write_text("[]")
        self.ctx = NormalizationContext("A", "H")
        self.log = io.StringIO()

    def cli(self, command="detect", case="A", extra=()):
        with redirect_stdout(self.log):
            return main([command, "--case-id", case, "--host-id", "H",
                         "--input-dir", str(self.root), "--output-dir", str(self.root), *extra])

    def files(self):
        return current_files(self.root, self.ctx)

    def test_empty_input_invalidates_previous_success(self):
        self.assertEqual(self.cli(), 0)
        old, = self.files()
        self.assertEqual(old.read_bytes(), b"")
        self.net.unlink()
        self.assertEqual(self.cli(), 1)
        self.assertIn("ok=0 skipped=6 failed=0", self.log.getvalue())
        with self.assertRaises(ValueError):
            self.files()
        self.assertTrue(old.exists())

    def test_cases_and_hosts(self):
        self.assertEqual(self.cli(), 0)
        before = self.files()
        self.net.unlink()
        self.assertEqual(self.cli(case="B"), 1)
        self.assertEqual(before, self.files())
        for ctx in [NormalizationContext("B", "H"), NormalizationContext("A", "other")]:
            with self.assertRaises(ValueError):
                current_files(self.root, ctx)

    def test_partial_and_filtered_runs(self):
        mal = self.root / "image.vmem_malfind.json"
        mal.write_text("[]")
        self.assertEqual(self.cli(), 0)
        self.assertEqual(len(self.files()), 2)
        self.assertEqual(self.cli(extra=["--detector", "network_suspicious"]), 0)
        self.assertEqual([f.stem for f in self.files()], ["network_suspicious"])
        self.net.unlink()
        self.assertEqual(self.cli(), 0)
        self.assertEqual([f.stem for f in self.files()], ["process_injection_suspicious"])

    def test_redirected_finding_is_rejected(self):
        self.assertEqual(self.cli(), 0)
        finding, = self.files()
        target = self.root / "other.ndjson"
        finding.rename(target)
        try:
            finding.symlink_to(target)
        except OSError:
            self.skipTest("Symbolic links unavailable")
        with self.assertRaisesRegex(ValueError, "Redirected case path"):
            self.files()

    def test_json_analysis_requires_explicit_connector(self):
        with patch.object(Orchestrator, "ingest_all") as ingest:
            self.assertEqual(self.cli("analyze"), 0)
            ingest.assert_not_called()
            ingest.return_value = {"elk": {"total_ok": 0, "total_err": 0}}
            self.assertEqual(self.cli("analyze", extra=["--connector", "elk", "--no-setup-views"]), 0)
            ingest.assert_called_once()

    def test_corrupt_plugin_blocks_analyze(self):
        self.assertEqual(self.cli(), 0)
        (self.root / "image.vmem_malfind.json").write_text("{")
        with patch.object(Orchestrator, "ingest_all") as ingest:
            self.assertEqual(self.cli("analyze"), 1)
            ingest.assert_not_called()
        self.assertIn("ok=1 skipped=4 failed=1", self.log.getvalue())
        with self.assertRaises(ValueError):
            self.files()

    def test_legacy_and_unlisted_files(self):
        legacy = self.root / "findings"
        legacy.mkdir()
        (legacy / "old.ndjson").write_text("{}")
        with self.assertRaises(ValueError):
            self.files()
        self.assertEqual(self.cli(), 0)
        (self.files()[0].parent / "old.ndjson").write_text("{}")
        with self.assertRaises(ValueError):
            self.files()
