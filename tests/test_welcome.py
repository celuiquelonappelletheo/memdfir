import io
import os
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from analyzer import __version__
from analyzer.cli import main


class WelcomeTests(unittest.TestCase):
    def screen(self, tty, **env):
        stream = io.StringIO()
        with patch.dict(os.environ, env, clear=True), redirect_stdout(stream), \
                patch.object(stream, "isatty", return_value=tty):
            self.assertEqual(main([]), 0)
        return stream.getvalue()

    def test_pipe(self):
        output = self.screen(False)
        self.assertIn(__version__, output)
        self.assertNotIn("\033", output)
        self.assertNotIn(">_", output)
        self.assertEqual(output.count("$ memdfir "), 3)
        for group in ("INVESTIGATE", "CASE MANAGEMENT", "INTEGRATIONS", "UTILITIES"):
            self.assertIn(group, output)

    def test_terminal(self):
        output = self.screen(True, TERM="xterm")
        self.assertIn(">_", output)
        self.assertIn("\033[", output)
        self.assertNotIn("\033", self.screen(True, NO_COLOR="1"))
        self.assertNotIn("\033", self.screen(True, TERM="dumb"))

    def test_banner_alignment(self):
        for columns in (34, 72, 120):
            lines = self.screen(True, TERM="xterm", NO_COLOR="1", COLUMNS=str(columns)).splitlines()
            if columns >= 72:
                self.assertIn("\u2588\u2580\u2584", lines[0])
                self.assertIn("\u2588\u2584\u2580", lines[1])
                lines = lines[3:]
            self.assertTrue(lines[0].startswith("  >_ memdfir "))
            self.assertTrue(lines[0].endswith("v" + __version__))
            self.assertEqual(len(lines[0]), len(lines[1]))
            self.assertLess(len(lines[0]), columns)
            self.assertIn("Windows Memory Forensics & Investigation", " ".join(
                line.strip() for line in lines[2:4]))

    def test_ascii_only_console(self):
        class Console(io.StringIO):
            encoding = "ascii"

        with redirect_stdout(Console()) as stream:
            with patch.object(stream, "isatty", return_value=True), patch.dict(
                    os.environ, {"TERM": "xterm", "NO_COLOR": "1"}):
                main([])
                self.assertTrue(stream.getvalue().isascii())

    def test_explicit_options_keep_their_output(self):
        for option in ("--version", "--help"):
            with redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as result:
                main([option])
            self.assertEqual(result.exception.code, 0)
            self.assertNotIn("QUICK START", output.getvalue())
