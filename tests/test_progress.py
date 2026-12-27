import io
import os
from contextlib import redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from analyzer.progress import ExtractionProgress, duration


class ProgressTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        image = Path(tmp.name) / "example.vmem"
        image.write_bytes(b"sample")
        self.panel = ExtractionProgress("CASE-001", image, "custom", 4, 5)

    def test_clock(self):
        self.assertEqual(duration(67.9), "01:07")
        self.assertEqual(duration(3661), "1:01:01")

    def test_line_mode(self):
        for tty, enabled, term in [(False, True, "xterm"), (True, False, "xterm"),
                                   (True, True, "dumb")]:
            with redirect_stdout(io.StringIO()) as out, patch.object(out, "isatty", return_value=tty):
                with patch.dict(os.environ, {"TERM": term}), self.panel.display(enabled):
                    self.panel.start(1, "info", "windows.info.Info")
                    self.panel.finish("info", 2)
                    self.panel.start(2, "extra", "extra.Plugin")
                    self.panel.finish("extra", error="missing")
                self.assertIn("[1/5] windows.info.Info", out.getvalue())
                self.assertIn("info: 2 rows", out.getvalue())
                self.assertEqual(out.getvalue().count("[WARN] missing"), 1)
                self.assertNotIn("\033", out.getvalue())

    @unittest.skipUnless(find_spec("rich"), "Install the image extra")
    def test_parallel_completion_and_failures(self):
        panel = self.panel
        with redirect_stdout(io.StringIO()):
            panel.start(1, "info", "info")
            panel.finish("info", 1)
            for i, key in enumerate(("a", "b", "c", "d"), 2):
                panel.start(i, key, key)
            screen = panel.frame().plain
            self.assertEqual(screen.count("RUNNING"), 4)
            self.assertIn("20%   1/5", screen)
            panel.finish("d", 1000)
            panel.finish("b", error="timeout")
            panel.finish("a", error="required", fatal=True)
            panel.finish("c", 2)
            result = panel.frame().plain
        self.assertIn("100%   5/5", result)
        self.assertIn("Rows 1,003", result)
        self.assertIn("Failed 1   Warnings 1", result)
        self.assertNotIn("RUNNING", result)

    @unittest.skipUnless(find_spec("rich"), "Install the image extra")
    def test_live_cleanup_on_error(self):
        from rich.console import Console
        with redirect_stdout(io.StringIO()) as out, patch.object(out, "isatty", return_value=True):
            console = Console(file=out, width=100, height=30, force_terminal=True, legacy_windows=False)
            with patch.dict(os.environ, {"TERM": "xterm"}), patch("rich.console.Console", return_value=console):
                with self.assertRaises(ValueError), self.panel.display():
                    self.assertTrue(self.panel.live)
                    self.panel.start(1, "extra", "extra")
                    self.panel.finish("extra", error="optional")
                    raise ValueError("aborted")
            self.assertFalse(self.panel.live)
            self.assertIn("MEMORY EXTRACTION", out.getvalue())
            self.assertEqual(out.getvalue().count("[WARN] optional"), 1)
