import io
import json
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from analyzer.cli import main
from analyzer.core.runs import start_run


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.root = self.out / "findings" / "case-A"
        self.run = start_run(self.root)
        self.raw = self.run / "exports"
        self.raw.mkdir()
        self.put("manifest.json", {"case": "A", "host": "H", "counts": {"net": 1}})
        self.put("net.ndjson", {
            "_meta": {"detector": "net", "case_id": "A", "host_id": "H"},
            "risk": "High", "score": 10, "indicator": "bad socket",
            "evidence": {"pid": 7}})
        parent = {"PID": 7, "PPID": 0, "ImageFileName": "alpha",
                  "CreateTime": "2025-01-02T03:00:00+02:00"}
        child = {"PID": 8, "PPID": 7, "ImageFileName": "beta"}
        self.put("exports/image.vmem_pslist.json", [parent, child])
        self.put("exports/image.vmem_pstree.json", [{**parent, "__children": [child]}])
        self.put("exports/image.vmem_netscan.json", [
            {"PID": 7, "Owner": "alpha", "Created": "2025-01-02T02:00:00Z"}])

    def put(self, name, data):
        (self.run / name).write_text(json.dumps(data), encoding="utf-8")

    def cli(self, *args, status=0):
        stream = io.StringIO()
        with redirect_stdout(stream), redirect_stderr(stream):
            self.assertEqual(main(list(args)), status, stream.getvalue())
        return stream.getvalue()

    def view(self, *args, **kwargs):
        return self.cli("investigate", "--case", "A", "--output-dir", str(self.out),
                        *args, **kwargs)

    def test_listing_and_history(self):
        start_run(self.root)
        self.assertIn("unavailable", self.cli("cases", "list", "--output-dir", str(self.out)))
        self.assertIn(self.run.name, self.cli("cases", "list", "--all-runs",
                                              "--output-dir", str(self.out)))
        self.view("overview", status=1)
        self.assertIn("Host H", self.cli("cases", "show", "A", "--output-dir",
                                         str(self.out), "--run", self.run.name))
        self.view("--run", "../bad", "overview", status=1)

    def test_manifest(self):
        self.put("manifest.json", {"case": "A", "host": "other", "counts": {"net": 1}})
        self.view("overview", status=1)
        self.put("manifest.json", {"case": "A", "host": "H", "counts": {"net": 2}})
        self.view("overview", status=1)

    def test_filter_and_page(self):
        self.assertIn("bad socket", self.view("findings", "--severity", "HIGH"))
        self.assertNotIn("bad socket", self.view("findings", "--pid", "8"))
        self.assertNotIn("beta", self.view("processes", "--suspicious"))
        self.assertIn("beta", self.view("processes", "--offset", "1"))
        self.assertIn("--offset 1", self.view("tree", "--limit", "1"))
        self.assertIn("  beta", self.view("tree"))
        self.view("tree", "--limit", "0", status=1)

    def test_pid_and_time(self):
        result = self.view("process", "--pid", "7")
        for text in ("pslist", "netscan", "bad socket"):
            self.assertIn(text, result)
        times = self.view("timeline")
        self.assertLess(times.index("01:00:00"), times.index("02:00:00"))
        self.assertIn("alpha", self.view("network", "--pid", "7"))

    def test_search_and_export(self):
        dst = self.out / "result.ndjson"
        self.view("search", "BETA", "--limit", "1", "--export", str(dst))
        self.assertEqual([json.loads(s)["source"] for s in dst.read_text().splitlines()],
                         ["pslist", "pstree"])
        self.view("tree", "--export", str(dst), status=1)
        self.view("tree", "--export", str(self.run / "unsafe.ndjson"), status=1)
        self.put("exports/image.vmem_pstree.json", [None])
        target = self.out / "partial"
        self.view("tree", "--export", str(target), status=1)
        self.assertFalse(target.exists())

    def test_external_exports(self):
        src = self.out / "external"
        self.raw.rename(src)
        self.assertIn("Findings only", self.view("overview"))
        self.view("network", status=1)
        self.assertIn("alpha", self.view("--input-dir", str(src), "network"))

    def test_interactive_recovery(self):
        commands = ["unknown", "help", 'search "bad socket"', "findings", "quit"]
        with patch("builtins.input", side_effect=commands):
            self.assertIn("bad socket", self.view())

    def test_terminal_completion(self):
        import argparse
        from analyzer.investigation import Case, views
        from analyzer.terminal import suggestions
        p = argparse.ArgumentParser()
        views(p)
        case = Case(self.out, "A")
        self.assertIn("findings", suggestions(p, case, "fin"))
        self.assertIn("--severity", suggestions(p, case, "findings --s"))
        self.assertEqual(["high"], suggestions(p, case, "findings --severity h"))
        self.assertEqual(["7"], suggestions(p, case, "process --pid "))

    def test_color_and_pipes(self):
        import os
        from analyzer.terminal import highlight
        with patch.dict(os.environ, {"TERM": "xterm"}, clear=True):
            with patch("sys.stdout.isatty", return_value=True):
                self.assertIn("\033[", highlight("High", "High"))
                os.environ["NO_COLOR"] = "1"
                self.assertEqual("High", highlight("High", "High"))
        self.assertNotIn("\033[", self.view("findings"))

    def test_pid_sections_and_raw_export(self):
        self.put("exports/image.vmem_malfind.json", [
            {"PID": 7, "Process": "alpha", "Start VPN": 4096, "End VPN": 8192}])
        screen = self.view("process", "--pid", "7")
        self.assertIn("[malfind]", screen)
        self.assertIn("0x1000", screen)
        self.assertNotIn("__children", screen)
        dst = self.out / "raw.ndjson"
        self.view("process", "--pid", "7", "--export", str(dst))
        self.assertIn('"Start VPN": 4096', dst.read_text())

    def test_legacy_and_missing_metadata(self):
        from analyzer.core.extraction import TRIAGE_PLUGINS
        self.put("extraction.json", {"plugins": list(TRIAGE_PLUGINS), "failed": {}})
        self.assertIn("Profile triage", self.view("overview"))
        self.assertIn("Duration -", self.view("overview"))
        self.put("run.json", {"started": "2026-01-01T10:00:00+00:00", "profile": "custom",
                              "seconds": 1.25, "status": "partial"})
        listing = self.cli("cases", "list", "--output-dir", str(self.out))
        for value in ("2026-01-01", "custom", "1.250s", "partial"):
            self.assertIn(value, listing)

    def test_tab_in_prompt(self):
        import argparse
        from analyzer.investigation import Case, views
        from analyzer.terminal import reader
        try:
            from prompt_toolkit.application import create_app_session
            from prompt_toolkit.input import create_pipe_input
            from prompt_toolkit.output import DummyOutput
        except ImportError:
            self.skipTest("Install the CLI dependencies for the terminal test")
        parser = argparse.ArgumentParser()
        views(parser)
        with create_pipe_input() as pipe, create_app_session(input=pipe, output=DummyOutput()):
            with patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True):
                with patch.dict("os.environ", {"TERM": "xterm"}):
                    prompt = reader(parser, Case(self.out, "A"))
                    pipe.send_text("find\t\r")
                    self.assertEqual(prompt("> "), "findings")

    def test_detector_and_plugin_views(self):
        self.assertIn("net", self.view("detectors"))
        self.assertIn("bad socket", self.view("detector", "net", "--severity", "high"))
        self.assertNotIn("bad socket", self.view("detector", "net", "--pid", "8"))
        self.assertIn("pslist", self.view("plugins"))
        self.assertIn("beta", self.view("plugin", "pslist", "--pid", "8"))
        self.view("plugin", "../other", status=1)
        self.view("detector", "missing", status=1)

    def test_nested_plugin_export(self):
        dst = self.out / "raw.ndjson"
        self.view("plugin", "pstree", "--export", str(dst))
        rows = [json.loads(line) for line in dst.read_text().splitlines()]
        self.assertEqual([r["PID"] for r in rows], [7, 8])
        self.assertNotIn("__children", rows[0])

    def test_plugin_status(self):
        self.put("extraction.json", {"plugins": ["pslist", "extra", "missing"],
                                    "failed": {"extra": "exit code 1"}, "counts": {"pslist": 2}})
        listing = self.view("plugins")
        self.assertIn("failed", listing)
        self.assertIn("missing", listing)
        self.assertIn("available", listing)

    def session(self, commands):
        with patch("analyzer.investigation.reader", return_value=lambda _: next(lines)):
            lines = iter([*commands, "exit"])
            return self.view()

    def test_interactive_pages_and_back(self):
        output = self.session(["plugin pslist --limit 1", "prev", "next", "next",
                               "process --pid 7", "back", "prev", "back"])
        self.assertIn("Already on the first page", output)
        self.assertIn("Already on the last page", output)
        self.assertEqual(output.count("Rows 2-2"), 2)
        self.assertEqual(output.count("beta"), 2)
        self.assertEqual(output.count("Case A   Host H"), 2)
        self.assertNotIn("Continue with --offset", output)

    def test_navigation_keeps_filter_and_ignores_exports(self):
        dst = self.out / "saved.ndjson"
        output = self.session(["plugin pslist --pid 8 --limit 1",
                               f'findings --export "{dst}"', "plugin missing",
                               "overview", "back", "next"])
        self.assertEqual(output.count("beta"), 2)
        self.assertNotIn("alpha", output)
        self.assertEqual(output.count("Exported 1 records"), 1)
        self.assertIn("Already on the last page", output)
        self.assertTrue(dst.exists())

    def test_navigation_boundaries(self):
        output = self.session(["back", "next", "plugins", "prev", "back"])
        self.assertIn("No previous view", output)
        self.assertEqual(output.count("This view has no pages"), 2)

    def test_command_help(self):
        output = self.session(["plugin --help"])
        for text in ("--pid", "EXAMPLES", "plugin netscan --pid 4242", "RELATED COMMANDS"):
            self.assertIn(text, output)

    def test_help_preserves_navigation(self):
        output = self.session(["plugin pslist --limit 1", "next", "back --help", "prev"])
        self.assertEqual(output.count("Rows 1-1"), 2)
        self.assertIn("Rows 2-2", output)

    def test_typo_never_runs_export(self):
        dst = self.out / "unexpected.ndjson"
        output = self.session([f'plugn pslist --export "{dst}"', "zzzzz", "overview"])
        self.assertIn("Did you mean 'plugin'?", output)
        self.assertIn("Type help to list commands.", output)
        self.assertFalse(dst.exists())

    def test_help_coverage_and_completion(self):
        import argparse
        import shlex
        from analyzer.investigation import Case, views
        from analyzer.shell_help import configure, TOPICS
        from analyzer.terminal import suggestions
        parser = argparse.ArgumentParser()
        commands = views(parser)
        configure(commands)
        self.assertEqual(set(commands.choices), set(TOPICS))
        case = Case(self.out, "A")
        for topic, (examples, _) in TOPICS.items():
            self.assertIn("--help", suggestions(parser, case, topic + " --h"))
            for example in examples:
                parser.parse_args(shlex.split(example))
