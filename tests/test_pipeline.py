import io
import json
from contextlib import redirect_stdout, redirect_stderr, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from analyzer.cli import main
from analyzer.connector.elk.connector import ELKConnector
from analyzer.core.context import NormalizationContext
from analyzer.core.runs import start_run, publish_run


class PipelineTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.report = self.root / "job.json"
        self.ctx = NormalizationContext("A", "H")
        self.run = start_run(self.root / "findings" / "case-A")
        (self.run / "exports").mkdir()
        (self.run / "exports/image.vmem_netscan.json").write_text('[{"PID":7}]')
        (self.run / "net.ndjson").write_text("")
        publish_run(self.run, self.ctx, {"net": 0})

    def invoke(self, *args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return main([*args, "--output-dir", str(self.root), "--report", str(self.report)])

    def test_local_does_not_load_env(self):
        with patch("analyzer.cli._load_dotenv") as load, redirect_stdout(io.StringIO()):
            main(["doctor", "--local", "--input-dir", str(self.root), "--output-dir", str(self.root)])
            load.assert_not_called()

    def test_backend_outage_preserves_replay(self):
        from analyzer.connector.base import ConnectorConnectionError
        backend = Mock()
        backend.test_connection.side_effect = ConnectorConnectionError("offline")
        client = ELKConnector(backend, ctx=self.ctx)
        options = dict(output_dir=self.root, sources=["raw"], from_run=True, skip_template=True)
        with self.assertRaises(ConnectorConnectionError):
            client.ingest(**options)
        backend.ingest_docs.assert_not_called()
        self.assertEqual((self.run / "exports/image.vmem_netscan.json").read_text(), '[{"PID":7}]')
        backend.test_connection.side_effect = None
        backend.ingest_docs.return_value = {"success": 1, "errors": []}
        self.assertEqual(client.ingest(**options)["total_ok"], 1)
        backend.ingest_docs.assert_called_once()

    def test_bad_output(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["doctor", "--local", "--output-dir", str(self.run / "net.ndjson")]), 1)

    def test_auto_host_and_preview(self):
        client = Mock()
        factory = lambda env, **kw: ELKConnector(client, ctx=kw["ctx"])
        with patch.object(ELKConnector, "from_env", side_effect=factory), patch("analyzer.cli.setup_logging"):
            code = self.invoke("elk", "ingest", "--case-id", "A", "--from-run", "--source", "raw",
                               "--dry-run", "--api-key", "private-test-value")
        self.assertEqual(code, 0)
        data = json.loads(self.report.read_text())
        self.assertEqual((data["run"], data["host"]), (self.run.name, "H"))
        self.assertEqual(data["ingestion"]["elk"]["raw"]["planned"], 1)
        self.assertNotIn("private-test-value", self.report.read_text())
        client.test_connection.assert_not_called()
        client.ingest_docs.assert_not_called()

    def test_host_mismatch_before_connection(self):
        with patch.object(ELKConnector, "from_env") as factory, patch("analyzer.cli.setup_logging"):
            self.assertEqual(self.invoke("elk", "ingest", "--case-id", "A", "--from-run",
                                         "--host-id", "wrong"), 5)
            factory.assert_not_called()
        self.assertEqual(json.loads(self.report.read_text())["status"], "failed")

    def test_no_overwrite(self):
        self.report.write_text("original")
        with patch("analyzer.cli._cmd_analyze") as start:
            self.assertEqual(self.invoke("analyze", "--no-connectors"), 1)
            start.assert_not_called()
        self.assertEqual(self.report.read_text(), "original")

    def test_report_for_local_analysis(self):
        self.assertEqual(self.invoke("analyze", "--input-dir", "examples/demo", "--no-connectors",
                                     "--no-show", "--detector", "network_suspicious"), 0)
        data = json.loads(self.report.read_text())
        self.assertEqual(data["findings"], 1)
        self.assertEqual(data["exit_code"], 0)

    def test_progress_does_not_index_twice(self):
        client = Mock()
        client.ingest_docs.return_value = {"success": 1, "errors": []}
        connector = ELKConnector(client, ctx=self.ctx)
        meter = Mock()
        with patch("analyzer.progress.ingestion_panel", return_value=nullcontext(meter)):
            result = connector.ingest(self.root, ["raw"], from_run=True, progress=True)
        self.assertEqual(result["total_ok"], 1)
        client.ingest_docs.assert_called_once()
        meter.update.assert_called_with(meter.add_task.return_value, completed=1, errors=0)

    def test_replaced_run_blocked(self):
        client = Mock()
        connector = ELKConnector(client, ctx=self.ctx)
        with self.assertRaisesRegex(ValueError, "manifest changed"):
            connector.ingest(self.root, ["raw"], from_run=True, expected_run="a" * 32)
        client.test_connection.assert_not_called()
