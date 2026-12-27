"""Live extraction display with a line-oriented fallback for pipelines."""
from collections import deque
from contextlib import contextmanager
import os
import sys
from threading import Lock
from time import monotonic

from analyzer.terminal import clean


def duration(seconds):
    minutes, seconds = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return (f"{hours:d}:" if hours else "") + f"{minutes:02d}:{seconds:02d}"


class ExtractionProgress:
    def __init__(self, case, image, profile, jobs, total):
        self.header = f"Case  {clean(case)}    Profile  {profile.upper()}    Workers  {jobs}"
        self.image = f"Image  {clean(image.name)}  ({image.stat().st_size / 2**30:.2f} GiB)"
        self.total = total
        self.lock = Lock()
        self.started = monotonic()
        self.active = {}
        self.recent = deque(maxlen=3)
        self.done = self.rows = self.errors = 0
        self.warnings = []
        self.live = False

    def start(self, index, key, plugin):
        with self.lock:
            self.active[key] = monotonic()
            if not self.live:
                print(f"[{index}/{self.total}] {plugin}", flush=True)

    def finish(self, key, count=0, *, error=None, fatal=False):
        with self.lock:
            elapsed = monotonic() - self.active.pop(key)
            self.done += 1
            if error is None:
                self.rows += count
                self.recent.append(("OK", key, f"{count:,} rows", elapsed))
                if not self.live:
                    print(f"  {key}: {count} rows in {elapsed:.1f}s", flush=True)
            elif fatal:
                self.errors += 1
                self.recent.append(("FAILED", key, "", elapsed))
            else:
                self.warnings.append(error)
                self.recent.append(("WARN", key, "", elapsed))
                if not self.live:
                    print(f"[WARN] {error}", flush=True)

    def frame(self):
        from rich.text import Text
        with self.lock:
            now = monotonic()
            done = self.done
            percent = done * 100 // self.total
            filled = done * 30 // self.total
            text = Text(no_wrap=True, overflow="ellipsis")
            text.append(self.header + "\n", "bold")
            text.append(self.image + "\n\n")
            text.append("MEMORY EXTRACTION\n", "bold bright_cyan")
            text.append("=" * filled, "bright_cyan")
            text.append("-" * (30 - filled), "dim")
            text.append(f"  {percent:3}%   {done}/{self.total}\n")
            entries = list(self.recent)
            entries.extend(("RUNNING", k, "", now - t) for k, t in self.active.items())
            for state, key, detail, elapsed in entries:
                style = {"OK": "green", "RUNNING": "cyan", "WARN": "yellow", "FAILED": "red"}[state]
                text.append(f"\n{state:<9}", style)
                text.append(f"{key:<26} {detail:>13}  {duration(elapsed)}")
            text.append(f"\n\nElapsed {duration(now - self.started)}   Rows {self.rows:,}")
            text.append(f"   Failed {self.errors}   Warnings {len(self.warnings)}")
            return text

    @contextmanager
    def display(self, enabled=True, color=True):
        if enabled and sys.stdout.isatty() and os.getenv("TERM") != "dumb":
            try:
                from rich.console import Console
                from rich.live import Live
            except ImportError:
                pass
            else:
                console = Console(file=sys.stdout, no_color=not color or "NO_COLOR" in os.environ,
                                  color_system="auto" if color and "NO_COLOR" not in os.environ else None)
                self.live = console.is_terminal and console.width >= 60 and console.height >= 17
        if not self.live:
            yield
            return
        try:
            with Live(console=console, get_renderable=self.frame, refresh_per_second=4,
                      redirect_stdout=False, redirect_stderr=False):
                yield
        finally:
            self.live = False
            for message in self.warnings:
                print(f"[WARN] {message}", flush=True)

@contextmanager
def ingestion_panel(enabled):
    """Return a live per-source meter only when a terminal can display it."""
    if enabled and sys.stdout.isatty() and os.getenv("TERM") != "dumb":
        try:
            from rich.progress import Progress, BarColumn, TextColumn, TimeElapsedColumn
        except ImportError:
            pass
        else:
            meter = Progress(
                TextColumn("{task.description:<18}"), BarColumn(),
                TextColumn("{task.completed:,.0f}/{task.total:,.0f}"),
                TextColumn("{task.percentage:>3.0f}%"),
                TextColumn("Errors {task.fields[errors]}"), TimeElapsedColumn(),
                refresh_per_second=4, redirect_stdout=False, redirect_stderr=False)
            if meter.console.is_terminal and meter.console.width >= 72:
                print("ELASTICSEARCH INGESTION")
                with meter:
                    yield meter
                return
    yield None
