import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from analyzer.cli import main
from analyzer.core.context import NormalizationContext
from analyzer.core.extraction import PLUGINS, TRIAGE_PLUGINS, plugin_plan
from analyzer.detectors import REGISTRY
from analyzer.core.runs import current_files
from analyzer.orchestrator import Orchestrator


class ImageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.vol = self.root / "fake vol.py"
        self.image = self.root / "test & image.raw"
        self.image.write_bytes(b"synthetic")
        self.ctx = NormalizationContext("DEMO", "pc")
        self.vol.write_text("""
import sys
from pathlib import Path
assert Path(sys.argv[sys.argv.index('-f') + 1]).read_bytes() == b'synthetic'
assert '--offline' in sys.argv and sys.argv[sys.argv.index('-r') + 1] == 'json'
if sys.argv[-1] == 'windows.info.Info':
    print('[{"Variable":"SystemTime","Value":"2025-01-15T12:00:00Z"}]')
elif sys.argv[-1] == 'windows.netscan.NetScan':
    print('[{"Proto":"TCPv4","State":"LISTENING","LocalAddr":"0.0.0.0","LocalPort":3389,"PID":4242,"Owner":"demo.exe"}]')
else:
    print('[]')
""")

    def analyze(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return main(["analyze", "--case-id", "DEMO", "--host-id", "pc",
                         "--image", str(self.image), "--vol-path", str(self.vol),
                         "--vol-offline", "--output-dir", str(self.root), *args])

    def metadata(self):
        root = self.root / "findings" / "case-DEMO"
        return json.loads((root / (root / "current").read_text() / "run.json").read_bytes())

    def test_image_summary(self):
        screen = io.StringIO()
        with contextlib.redirect_stdout(screen):
            code = main(["analyze", "--image", str(self.image), "--vol-path", str(self.vol),
                         "--vol-offline", "--plugins", "info,netscan", "--case-id", "DEMO",
                         "--host-id", "pc", "--output-dir", str(self.root)])
        self.assertEqual(code, 0)
        for text in ("INVESTIGATION SUMMARY", "2/2", "2 top-level rows", "SEVERITY",
                     "TOP 1 FINDINGS", "memdfir investigate --case DEMO"):
            self.assertIn(text, screen.getvalue())
        report = current_files(self.root, self.ctx)[0].parent / "extraction.json"
        self.assertEqual(json.loads(report.read_bytes())["counts"], {"info": 1, "netscan": 1})

    def test_run_metadata(self):
        self.assertEqual(self.analyze("--profile", "triage"), 0)
        meta = self.metadata()
        self.assertEqual(meta["profile"], "triage")
        self.assertEqual(meta["status"], "completed")
        self.assertGreaterEqual(meta["seconds"], 0)
        self.assertTrue(meta["started"].endswith("+00:00"))
        with patch.object(Orchestrator, "_detect", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                Orchestrator(self.ctx, output_dir=self.root).detect()
        self.assertEqual(self.metadata()["status"], "interrupted")

    def test_selected_only_and_local_by_default(self):
        with patch.object(Orchestrator, "ingest_all") as ingest:
            self.assertEqual(self.analyze("--detector", "network_suspicious"), 0)
            ingest.assert_not_called()
        finding, = current_files(self.root, self.ctx)
        self.assertEqual(json.loads(finding.read_text())["evidence"]["pid"], 4242)
        exports = finding.parent / "exports"
        self.assertEqual({p.name for p in exports.glob("*.json")},
                         {"image.vmem_info.json", "image.vmem_netscan.json"})

    def test_all_plugins_and_connector_opt_in(self):
        with patch.object(Orchestrator, "ingest_all", return_value={}) as ingest:
            self.assertEqual(self.analyze("--connector", "elk", "--no-setup-views"), 0)
            ingest.assert_called_once()
        files = current_files(self.root, self.ctx)
        self.assertEqual(len(files), 6)
        exports = files[0].parent / "exports"
        self.assertEqual({f.name for f in exports.glob("*.json")},
                         {f"image.vmem_{key}.json" for key in PLUGINS})
        self.assertEqual(self.metadata()["profile"], "full")
        self.assertEqual(len(PLUGINS), 56)
        self.assertEqual(PLUGINS["windows.windows"], "windows.windows.Windows")
        self.assertEqual(len(set(PLUGINS.values())), 56)

    def test_failure_blocks_previous_run(self):
        self.assertEqual(self.analyze("--detector", "network_suspicious"), 0)
        for script in ["print('broken')", "raise SystemExit(2)", "print('[1]')"]:
            self.vol.write_text(script)
            with patch.object(Orchestrator, "ingest_all") as ingest:
                self.assertEqual(self.analyze("--connector", "elk"), 1)
                ingest.assert_not_called()
            self.assertEqual(self.metadata()["status"], "failed")
            with self.assertRaises(ValueError):
                current_files(self.root, self.ctx)

    def test_timeout_and_missing_image(self):
        self.vol.write_text("import time; time.sleep(20)")
        self.assertEqual(self.analyze("--vol-timeout", "1"), 1)
        self.image.unlink()
        self.assertEqual(self.analyze(), 1)

    def test_incompatible_inputs(self):
        with self.assertRaises(SystemExit) as result:
            self.analyze("--input-dir", str(self.root))
        self.assertEqual(result.exception.code, 2)

    def test_exact_plugin_list_and_alias(self):
        self.assertEqual(self.analyze("--plugins", "windows.netscan.NetScan,netscan"), 0)
        finding, = current_files(self.root, self.ctx)
        self.assertEqual([p.name for p in (finding.parent / "exports").glob("*.json")],
                         ["image.vmem_netscan.json"])

    def test_exclusion_skips_incomplete_detector(self):
        self.assertEqual(self.analyze("--profile", "triage", "--exclude-plugins", "psscan,malfind"), 0)
        files = current_files(self.root, self.ctx)
        self.assertEqual(len(files), 4)
        self.assertNotIn("process_suspicious", {f.stem for f in files})
        self.assertEqual(len(list((files[0].parent / "exports").glob("*.json"))), 9)

    def test_plugin_config(self):
        config = self.root / "profile.json"
        config.write_text('{"plugins":["info","netscan","malfind"]}')
        self.assertEqual(self.analyze("--plugin-config", str(config)), 0)
        self.assertEqual(len(current_files(self.root, self.ctx)), 2)
        config.write_text('{"exclude_plugins":["info"]}')
        self.assertEqual(self.analyze("--plugin-config", str(config),
                                      "--detector", "network_suspicious"), 0)
        finding, = current_files(self.root, self.ctx)
        self.assertFalse((finding.parent / "exports" / "image.vmem_info.json").exists())

    def test_bad_plugin_options_do_not_start_extraction(self):
        config = self.root / "profile.json"
        config.write_text('{"plugins":[]}')
        for args in [("--plugins", "typo"), ("--plugins", "info", "--exclude-plugins", "info"),
                     ("--plugin-config", str(config)),
                     ("--plugins", "netscan", "--detector", "process_suspicious")]:
            with self.subTest(args=args), self.assertRaises(SystemExit) as result:
                self.analyze(*args)
            self.assertEqual(result.exception.code, 2)
        self.assertFalse((self.root / "findings").exists())

    def test_parallel_plugins(self):
        self.assertEqual(self.analyze("--jobs", "2", "--plugins", "info,netscan,malfind"), 0)
        self.assertEqual(len(current_files(self.root, self.ctx)), 2)
        with self.assertRaises(SystemExit):
            self.analyze("--jobs", "0")

    def test_profile_defaults(self):
        detectors = list(REGISTRY)
        self.assertEqual(set(plugin_plan(detectors)), set(PLUGINS))
        self.assertEqual(set(plugin_plan(detectors, profile="triage")), set(TRIAGE_PLUGINS))
        self.assertEqual(len(TRIAGE_PLUGINS), 11)
        self.assertEqual(len(plugin_plan(detectors, exclude=["handles"])), 55)
        self.assertEqual(len(plugin_plan([REGISTRY.get("network_suspicious")],
                                         profile="full", strict=True)), 56)

    def test_missing_export_blocks_replay_before_connection(self):
        from analyzer.connector.elk.connector import ELKConnector
        from unittest.mock import Mock
        self.assertEqual(self.analyze("--plugins", "info,netscan"), 0)
        finding, = current_files(self.root, self.ctx)
        (finding.parent / "exports/image.vmem_netscan.json").unlink()
        client = Mock()
        connector = ELKConnector(elastic=client, kibana_config={}, ctx=self.ctx)
        with self.assertRaisesRegex(ValueError, "export set changed"):
            connector.ingest(self.root, ["raw"], from_run=True)
        client.test_connection.assert_not_called()

    def test_partial_enrichment_failure_is_visible(self):
        self.vol.write_text(self.vol.read_text().replace("import sys", '''
import sys
if sys.argv[-1] == "windows.handles.Handles":
    raise SystemExit(2)
'''))
        self.assertEqual(self.analyze("--plugins", "info,handles,netscan"), 0)
        finding, = current_files(self.root, self.ctx)
        report = json.loads((finding.parent / "extraction.json").read_text())
        self.assertEqual(report["failed"], {"handles": "exit code 2"})
        self.assertFalse((finding.parent / "exports/image.vmem_handles.json").exists())
