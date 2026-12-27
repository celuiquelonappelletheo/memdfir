import io
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from analyzer.cli import _do_ingest, _do_status, main
from analyzer.diagnostics import backend_issue, plugin_issue


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def run_failure(self, *args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main([*args, "--output-dir", str(self.root)]), 1)
        self.assertIn("Next:", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        return err.getvalue()

    def test_image_vs_volatility(self):
        image = self.root / "example.raw"
        args = ["analyze", "--image", str(image)]
        self.assertIn("--image", self.run_failure(*args))
        image.touch()
        self.assertIn("empty", self.run_failure(*args))
        image.write_bytes(b"sample")
        self.assertIn("--vol-path", self.run_failure(*args, "--vol-path", str(self.root / "missing")))

    def test_no_export_or_case(self):
        self.assertIn("--input-dir", self.run_failure("detect", "--input-dir", str(self.root)))
        self.assertIn("--all-runs", self.run_failure("investigate", "--case", "UNKNOWN"))

    def test_symbol_layer_and_timeout(self):
        log = self.root / "diagnostics"
        log.write_text("OfflineException: private-data")
        result = plugin_issue(ValueError("exit code 1"), log, 1, True)
        self.assertIn("--vol-offline", result)
        self.assertNotIn("private-data", result)
        log.write_text("unsatisfied requirement: kernel.layer_name")
        self.assertIn("companion", plugin_issue(ValueError("exit code 1"), log, 1, False))
        result = plugin_issue(subprocess.TimeoutExpired("private-data", 5), log, 5, False)
        self.assertIn("--vol-timeout", result)
        self.assertNotIn("private-data", result)

    def test_backend_diagnostics_omit_credentials(self):
        for reason, hint in [("401", "authentication"), ("403", "privileges"),
                             ("certificate", "CA path"), ("connection refused", "port"),
                             ("Image export set changed", "case"), ("unexpected failure", "logs")]:
            result = backend_issue(RuntimeError(reason + " https://user:" + "private-data@example.invalid"))
            self.assertIn(hint, result)
            self.assertNotIn("private-data", result)

    def test_status_and_ingest_logs(self):
        client, log, args = Mock(), Mock(), Mock()
        client.status.return_value = {"elastic": {"url": "https://private-data@host"},
                                      "kibana": {"error": "401 private-data"}}
        _do_status(client, log)
        args.source = ["all"]
        args.input_dir = args.output_dir = str(self.root)
        client.ingest.side_effect = ValueError("private-data")
        self.assertEqual(_do_ingest(client, args, log), 5)
        self.assertNotIn("private-data", str(log.method_calls))
        self.assertIn("Next:", str(log.method_calls))
