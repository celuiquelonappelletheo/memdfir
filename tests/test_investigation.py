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

    def test_selected_process_navigation(self):
        self.put("exports/image.vmem_dlllist.json", [
            {"PID": 7, "Process": "alpha", "Name": "first.dll", "Base": 4096},
            {"PID": 8, "Process": "beta", "Name": "second.dll"}])
        screen = self.session(["process 7", "dlls", "process 8", "back", "findings",
                               "home", "findings"])
        self.assertIn("beta (8)", screen)
        self.assertIn("alpha (7)", screen)
        self.assertEqual(screen.count("first.dll"), 2)
        self.assertEqual(screen.count("0x1000"), 2)
        self.assertNotIn("second.dll", screen)
        self.assertEqual(screen.count("bad socket"), 3)

    def test_tree_focus_and_fallback(self):
        self.put("exports/image.vmem_pslist.json", [
            {"PID": 7, "ImageFileName": "root"},
            {"PID": 8, "PPID": 7, "ImageFileName": "child"},
            {"PID": 9, "PPID": 7, "ImageFileName": "sibling"},
            {"PID": 10, "PPID": 8, "ImageFileName": "descendant"}])
        (self.run / "exports/image.vmem_pstree.json").unlink()
        screen = self.view("tree", "--pid", "8")
        for text in ("root", "child", "< selected", "descendant", "Inferred"):
            self.assertIn(text, screen)
        self.assertNotIn("sibling", screen)

    def test_reverse_pivots_and_context(self):
        self.put("exports/image.vmem_ldrmodules.json", [
            {"Pid": 8, "MappedPath": r"C:\Lib\ONE.DLL", "Process": "beta"},
            {"Pid": 7, "MappedPath": r"C:\Lib\someone.dll", "Process": "alpha"}])
        self.assertIn("ONE.DLL", self.view("dlls", "--pid", "8"))
        self.assertIn("ONE.DLL", self.view("plugin", "ldrmodules", "--pid", "8"))
        self.assertNotIn("someone.dll", self.view("dll", "one.dll"))
        self.assertIn("beta", self.view("file", r"c:\lib\one.dll"))
        self.assertNotIn("beta", self.view("file", r"c:\other\one.dll"))
        self.put("exports/image.vmem_netstat.json", [
            {"PID": 8, "ForeignAddr": "2001:db8::1", "Owner": "beta"}])
        self.assertIn("beta", self.view("ip", "2001:db8:0::1"))
        self.view("ip", "bad", status=1)
        screen = self.session(["process 7", "dll one.dll", "back", "dlls"])
        self.assertIn("someone.dll", screen)

    def test_pid_scope_boundaries(self):
        screen = self.session(["process 8", "findings", "home", "findings"])
        self.assertEqual(screen.count("bad socket"), 1)
        self.view("process", "99999", status=1)
        self.view("handles", "--pid", "8", status=1)
        dst = self.out / "mods.ndjson"
        self.put("exports/image.vmem_ldrmodules.json", [{"Pid": 8, "MappedPath": "one.dll"}])
        self.view("dlls", "--pid", "8", "--export", str(dst))
        self.assertEqual(json.loads(dst.read_text())["source"], "ldrmodules")

    def test_kibana_pivot(self):
        from analyzer.connector.elk.kibana.dashboards import DEFAULT_BUNDLE, build_investigation_bundle
        screen = self.session(["process 7", "kibana"])
        for text in ('case.id: "A"', 'host.id: "H"', 'process.pid: 7', 'raw.Pid: "7"', 'raw.PID: "7"'):
            self.assertIn(text, screen)
        objects = [json.loads(line) for line in DEFAULT_BUNDLE.read_text("utf-8").splitlines()]
        by_id = {obj["id"]: obj for obj in objects}
        for obj in build_investigation_bundle()[-9:]:
            self.assertEqual(by_id[obj["id"]], obj)
        refs = by_id["md-dashboard-process-pivot"]["references"]
        self.assertEqual(len(refs), 7)
        self.assertEqual(refs[0]["id"], "md-viz-process-picker")
        for ref in refs[1:]:
            self.assertEqual(by_id[ref["id"]]["references"][0]["id"], "memory-dfir-all")

    def test_process_panels_at_all_widths(self):
        for width in (38, 80, 120):
            with self.subTest(width=width), patch.dict("os.environ", {"COLUMNS": str(width)}):
                screen = self.view("process", "7")
                for title in ("PROCESS", "PROCESS TREE", "FINDINGS", "ARTIFACTS",
                              "SELECTED", "bad socket", "network", "dlls"):
                    self.assertIn(title, screen)
                self.assertNotIn("\x1b", screen)
                self.assertTrue(all(len(line) <= width for line in screen.splitlines()))

    def test_process_prompt_and_untrusted_text(self):
        self.put("exports/image.vmem_pstree.json", [
            {"PID": 7, "ImageFileName": "alpha", "Path": "[bold]file\x1b[0m"}])
        prompts = []
        commands = iter(["process 7", "network", "back", "home", "exit"])

        def answer(prompt):
            prompts.append(prompt)
            return next(commands)

        with patch("analyzer.investigation.reader", return_value=answer):
            screen = self.view()
        self.assertIn("[bold]file", screen)
        self.assertNotIn("\x1b", screen)
        self.assertEqual(prompts[1:4], ["memdfir [7: alpha] > "] * 3)
        self.assertNotIn("alpha", prompts[-1])

    def test_summary_is_cached_per_export_and_refreshes(self):
        from analyzer.investigation import Case
        case = Case(self.out, "A")
        index = case.process_index
        self.assertEqual(index.db.execute("PRAGMA database_list").fetchone()[2], "")
        with patch.object(case, "records", wraps=case.records) as read:
            self.assertEqual(index.summary(case, "netscan", 7), (1, "alpha"))
            self.assertIsNone(index.summary(case, "netscan", 8))
            self.assertEqual(read.call_count, 1)
            self.put("exports/image.vmem_netscan.json", [
                {"PID": 8, "Owner": "beta"}, {"Pid": 8, "Owner": "beta"}])
            self.assertEqual(index.summary(case, "netscan", 8), (2, "beta"))
            self.assertIsNone(index.summary(case, "netscan", 7))
            self.assertEqual(read.call_count, 2)
            case.files["netscan"].unlink()
            with self.assertRaises(ValueError):
                index.summary(case, "netscan", 8)

    def test_process_picker_scope(self):
        from analyzer.connector.elk.kibana.process_tree import process_spec
        spec = process_spec()
        for data in spec["data"]:
            if "url" in data:
                url = data["url"]
                self.assertTrue(url["%context%"])
                self.assertEqual(url["%timefield%"], "@timestamp")
                self.assertNotIn("query", url["body"])
                self.assertIn("post_filter", url["body"])
        signals = {signal["name"]: signal for signal in spec["signals"]}
        self.assertEqual(signals["selected"]["on"][0]["events"], "@processRow:click")
        expression = signals["applySelection"]["on"][0]["update"]
        for field in ("case.id", "host.id", "raw.PID", "raw.Pid", "process.pid",
                      "minimum_should_match: 1", "kibanaAddFilter"):
            self.assertIn(field, expression)

    def test_inventory_preserves_orphans_and_reused_pids(self):
        from analyzer.investigation import Case
        from analyzer.pivots import tree
        self.put("exports/image.vmem_psscan.json", [
            {"PID": 11, "PPID": 88, "ImageFileName": "orphan.exe", "CreateTime": "2025-01-01T10:00:00Z"},
            {"PID": 11, "PPID": 0, "ImageFileName": "later.exe", "CreateTime": "2025-01-02T10:00:00Z"},
            {"PID": 12, "PPID": 11, "ImageFileName": "unknown-parent.exe"},
            {"PID": 13, "PPID": 14}, {"PID": 14, "PPID": 13},
            {"PID": 15, "PPID": 7, "CreateTime": "2024-01-01T00:00:00Z"}])
        self.put("exports/image.vmem_psxview.json", [{"PID": 16, "Name": "hidden.exe"}])
        case = Case(self.out, "A")
        rows = list(tree(case, None))
        self.assertEqual(len(rows), 9)
        self.assertEqual(len([r for r in rows if r["reused"]]), 2)
        states = {r["PID"]: r["parent_state"] for r in rows}
        self.assertEqual([states[n] for n in range(12, 17)],
                         ["ambiguous", "cycle", "cycle", "time conflict", "unknown"])
        timeline = self.view("timeline", "--pid", "11")
        self.assertIn("orphan.exe", timeline)
        self.assertIn("later.exe", timeline)
        self.assertIn("PID-level evidence only", self.view("process", "11"))
        screen = self.view("processes", "--orphans")
        self.assertIn("orphan.exe", screen)
        self.assertNotIn("later.exe", screen)
        self.assertIn("hidden.exe", self.view("process", "16"))

    def test_card_network_and_token(self):
        self.put("exports/image.vmem_getsids.json", [
            {"PID": 7, "Name": "Administrators", "SID": "S-1-5-32-544"},
            {"PID": 7, "Name": "Local System", "SID": "S-1-5-18"}])
        self.put("exports/image.vmem_privileges.json", [
            {"PID": 7, "Privilege": "TestOne", "Attributes": "Present,Enabled"},
            {"PID": 7, "Privilege": "TestTwo", "Attributes": "Present"}])
        self.put("exports/image.vmem_netstat.json", [
            {"PID": 7, "ForeignAddr": "192.0.2.1", "ForeignPort": 443, "State": "ESTABLISHED"},
            {"PID": 8, "ForeignAddr": "192.0.2.2"}])
        card = self.view("process", "7")
        for value in ("Local System", "1 enabled / 2 present", "TestOne", "192.0.2.1:443"):
            self.assertIn(value, card)
        for value in ("Administrators", "TestTwo", "192.0.2.2"):
            self.assertNotIn(value, card)

    def test_tree_bundle(self):
        from analyzer.connector.elk.kibana.dashboards import DEFAULT_BUNDLE, build_investigation_bundle
        objects = {o["id"]: o for o in build_investigation_bundle()}
        saved = {o["id"]: o for o in map(json.loads, DEFAULT_BUNDLE.read_text("utf8").splitlines())}
        for key in ["md-viz-pstree", "md-viz-process-picker"]:
            self.assertEqual(objects[key], saved[key])
            spec = json.loads(json.loads(saved[key]["attributes"]["visState"])["params"]["spec"])
            self.assertNotIn("width", spec)
            self.assertNotIn("height", spec)
            self.assertIn("orphanToggle", {m["name"] for m in spec["marks"] if "name" in m})
            self.assertEqual(["memory-dfir-entities"], [d["url"]["index"] for d in spec["data"] if "url" in d])
            self.assertNotIn('"stratify"', json.dumps(spec))
        for dashboard in ("md-dashboard-investigation", "md-dashboard-process-pivot"):
            refs = {r["id"] for r in saved[dashboard]["references"]}
            for name in ("sockets", "accounts", "privileges"):
                self.assertIn("md-search-pivot-" + name, refs)
