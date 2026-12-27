"""Read local cases without running detectors, Volatility or connectors."""
import argparse
from collections import Counter, deque
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shlex
from itertools import islice
import shutil
import sys
import textwrap

from analyzer import pivots
from analyzer.process_index import ProcessIndex
from analyzer.core.io import read_json
from analyzer.core.runs import case_dir, collection_profile
from analyzer.diagnostics import investigation_issue
from analyzer.terminal import clean, highlight, reader, render, table


def details(path, default="completed"):
    meta = read_json(path / "run.json") if (path / "run.json").is_file() else {}
    if not meta and (path / "extraction.json").is_file():
        report = read_json(path / "extraction.json")
        meta["profile"] = collection_profile(report["plugins"])
        if report.get("failed") and (path / "manifest.json").is_file():
            meta["status"] = "partial"
    seconds = meta.get("seconds")
    status = meta.get("status", default)
    elapsed = f"{seconds:.3f}s" if seconds is not None and status != "running" else "-"
    started = meta.get("started", "-")
    return (started.removesuffix("+00:00"), meta.get("profile", "-"), elapsed, status)


def flatten(rows):
    if not isinstance(rows, list):
        raise ValueError("Expected a JSON array of records")
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Expected a JSON array of records")
        yield row
        children = row.get("__children")
        if children is not None:
            yield from flatten(children)


class Case:
    def __init__(self, output, case, run=None, source=None):
        root = case_dir(output, case)
        if root.is_symlink() or (root / "current").is_symlink():
            raise ValueError("Invalid case path")
        if run is None:
            run = (root / "current").read_text(encoding="ascii")
        if not re.fullmatch("[0-9a-f]{32}", run):
            raise ValueError("Invalid run ID")
        self.path = root / run
        if self.path.is_symlink():
            raise ValueError("Invalid run path")
        meta = read_json(self.path / "manifest.json")
        if not isinstance(meta, dict) or meta.get("case") != case or not isinstance(meta.get("counts"), dict):
            raise ValueError("Invalid or mismatched case manifest")
        self.case, self.host = case, meta["host"]
        self.process_index = ProcessIndex()
        files = sorted(self.path.glob("*.ndjson"))
        if not files or {f.stem for f in files} != set(meta["counts"]):
            raise ValueError("Finding files differ from manifest")
        self.alerts = []
        for f in files:
            if f.is_symlink():
                raise ValueError("Invalid findings path")
            before = len(self.alerts)
            with f.open(encoding="utf-8") as stream:
                for line in stream:
                    row = json.loads(line)
                    m = row["_meta"]
                    if (m["case_id"], m["host_id"], m["detector"]) != (case, self.host, f.stem):
                        raise ValueError(f"Mismatched record in {f.name}")
                    self.alerts.append(row)
            if len(self.alerts) - before != meta["counts"][f.stem]:
                raise ValueError(f"Incorrect count for {f.name}")
        self.counts = meta["counts"]
        report = self.path / "extraction.json"
        self.extraction = read_json(report) if report.is_file() else {}
        self.source = self.path / "exports"
        if source is not None:
            if self.source.exists():
                raise ValueError("This run already has embedded exports")
            self.source = source
        if self.source.is_symlink():
            raise ValueError("Invalid exports path")
        self.files = {p.stem.removeprefix("image.vmem_"): p
                      for p in sorted(self.source.glob("image.vmem_*.json"))}
        if source is not None and not self.files:
            raise ValueError("No image.vmem_*.json exports in the supplied directory")

    def overview(self):
        print(clean(f"Case {self.case}   Host {self.host}   Run {self.path.name}"))
        started, profile, elapsed, status = details(self.path)
        print(clean(f"Started {started}   Profile {profile}   Duration {elapsed}   Status {status}"))
        print(f"{len(self.alerts)} findings   {len(self.files)} exports")
        print("   ".join(highlight(clean(f"{r}: {n}"), r) for r, n in Counter(
            a["risk"] for a in self.alerts).most_common()))
        for name, count in sorted(self.counts.items()):
            print(clean(f"  {name:<35} {count:>5}"))
        if not self.files:
            print("Findings only. Supply --input-dir with the original exports for artifact views.")
        else:
            print(clean(f"Artifacts: {self.source}"))

    def records(self, *plugins):
        for name in plugins:
            if name in self.files:
                yield from flatten(read_json(self.files[name]))

    def rows(self, args):
        cmd = args.view
        pid = getattr(args, "pid", None)

        def selected(value):
            return pid is None or str(value) == str(pid)

        if cmd == "tree":
            yield from pivots.tree(self, pid)
            return
        if cmd in pivots.PIVOTS or cmd in pivots.REVERSE:
            yield from pivots.evidence(self, args)
            return
        if cmd == "plugin":
            if args.name not in self.files:
                raise ValueError("No export for this plugin. Use plugins to list available names.")
            for record in self.records(args.name):
                if selected(pivots.pid_of(record)):
                    yield {k: v for k, v in record.items() if k != "__children"}
            return
        if cmd == "detector" and args.name not in self.counts:
            raise ValueError("Detector did not run. Use detectors to list available names.")
        if cmd in ("findings", "detector"):
            for a in sorted(self.alerts, key=lambda a: -a["score"]):
                if cmd == "detector" and a["_meta"]["detector"] != args.name:
                    continue
                if selected(a["evidence"].get("pid")) and (
                        not args.severity or args.severity == a["risk"].lower()):
                    yield a
            return
        if cmd == "search":
            term = args.term.casefold()
            for a in self.alerts:
                if term in json.dumps(a, ensure_ascii=False).casefold():
                    yield {"source": "findings", "record": a}
            for name in self.files:
                for row in self.records(name):
                    item = {k: v for k, v in row.items() if k != "__children"}
                    if term in json.dumps(item, ensure_ascii=False).casefold():
                        yield {"source": name, "record": item}
            return
        if cmd == "process":
            for name in ("pslist", "psscan", "psxview", "cmdline", "netscan", "netstat", "malfind",
                         "getsids", "privileges"):
                for r in self.records(name):
                    if selected(r.get("PID")):
                        yield {"source": name, "record": r}
            for a in self.alerts:
                if selected(a["evidence"].get("pid")):
                    yield {"source": "findings", "record": a}
            return
        required = {"processes": ("pslist", "pstree", "psscan", "psxview"),
                    "network": ("netscan", "netstat"), "timeline": ("pstree", "pslist", "psscan", "psxview", "netscan", "netstat")}
        if not any(n in self.files for n in required[cmd]):
            raise ValueError("Missing exports: " + " or ".join(required[cmd]))
        if cmd == "processes":
            flagged = {str(a["evidence"].get("pid")) for a in self.alerts}
            from analyzer.entities import summaries
            for row in summaries(self) if args.enriched else pivots.inventory(self):
                if args.orphans and row["parent_state"] != "orphan":
                    continue
                if not args.suspicious or str(row.get("PID")) in flagged:
                    yield row
        elif cmd == "network":
            for name in required[cmd]:
                for r in self.records(name):
                    if selected(r.get("PID")):
                        yield {**r, "source": name}
        elif cmd == "timeline":
            events = []
            processes = (list(pivots.inventory(self)) if any(n in self.files for n in required["processes"])
                         else [])
            for source in ("processes", *required["network"]):
                fields = ("CreateTime", "ExitTime") if source == "processes" else ("Created",)
                for r in processes if source == "processes" else self.records(source):
                    name = r["sources"][0] if source == "processes" else source
                    if not selected(r.get("PID")):
                        continue
                    for field in fields:
                        try:
                            dt = datetime.fromisoformat(str(r.get(field)).replace("Z", "+00:00"))
                        except ValueError:
                            continue
                        utc = dt.replace(tzinfo=dt.tzinfo or timezone.utc).astimezone(timezone.utc)
                        events.append({"time": utc.isoformat(timespec="microseconds"),
                                       "event": name + "." + field, "PID": r.get("PID"),
                                       "name": r.get("ImageFileName") or r.get("Owner")})
            yield from sorted(events, key=lambda e: e["time"])


ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)


def views(parser):
    commands = parser.add_subparsers(dest="view", metavar="VIEW")
    kql = commands.add_parser("kibana", help="Print a scoped Discover query without connecting.")
    kql.add_argument("--pid", type=int)
    for name, description in {
        "overview": "Summarize this run.",
        "detectors": "List completed detectors and their finding counts.",
        "plugins": "List available Volatility exports and collection failures.",
    }.items():
        commands.add_parser(name, help=description, description=description)
    for name, help_text in {
        "detector": "Read one detector's findings and reasons.",
        "plugin": "Read a Volatility export, including records without alerts.",
        "findings": "Review alerts in descending score order.",
        "processes": "List process sightings from pstree, pslist, psscan and psxview.",
        "process": "Open a PID overview, or use --pid for detailed records.",
        **{key: "Inspect PID records from " + ", ".join(names) + "."
           for key, names in pivots.PIVOTS.items()},
        **{key: "Find matching processes in " + ", ".join(names) + "."
           for key, names in pivots.REVERSE.items()},
        "tree": "Browse process lineage and unresolved parents.",
        "network": "Show sockets from netscan and netstat.",
        "timeline": "Order process and socket timestamps in UTC.",
        "search": "Find literal text in alerts and exported records.",
    }.items():
        p = commands.add_parser(name, help=help_text, description=help_text)
        if name in ("detector", "plugin"):
            p.add_argument("name", help=f"Name listed by {name}s")
        if name == "process":
            choice = p.add_mutually_exclusive_group(required=True)
            choice.add_argument("target", nargs="?", type=int, help="PID to explore")
            choice.add_argument("--pid", type=int, help="Detailed PID records")
        if name in pivots.REVERSE:
            p.add_argument("term", help="Exact name, Windows path or IP address")
        if name in pivots.SCOPED:
            p.add_argument("--pid", type=int, help="Match a process ID")
        if name in ("findings", "detector"):
            p.add_argument("--severity", type=str.lower, help="Exact risk level, e.g. high")
        if name == "processes":
            p.add_argument("--enriched", action="store_true", help="Include process identities and evidence counts")
            p.add_argument("--orphans", action="store_true", help="Only processes with a missing nonzero parent PID")
            p.add_argument("--suspicious", action="store_true", help="Only PIDs with alerts")
        if name == "search":
            p.add_argument("term", help="Literal text, quoted if it contains spaces")
        p.add_argument("--limit", type=int, default=25, help="Screen rows (default 25)")
        p.add_argument("--offset", type=int, default=0, help="Skip screen rows")
        p.add_argument("--export", type=Path, help="Write all matches as NDJSON to a new file")
    return commands


def register(sub):
    cases = sub.add_parser("cases", help="List or inspect local investigations.")
    actions = cases.add_subparsers(dest="action", required=True)
    for action in ("list", "show"):
        p = actions.add_parser(action)
        p.add_argument("--output-dir", type=Path, default=Path("output"))
        if action == "show":
            p.add_argument("case")
            p.add_argument("--run", help="Open a specific completed run ID")
        else:
            p.add_argument("--all-runs", action="store_true")
    p = sub.add_parser("investigate", help="Explore a saved run interactively or print one view.")
    p.add_argument("--case", required=True)
    p.add_argument("--output-dir", type=Path, default=Path("output"))
    p.add_argument("--input-dir", type=Path, help="Original exports for a detect-only run")
    p.add_argument("--run", help="Completed run ID (default: current)")
    views(p)


def display(case, args, *, interactive=False):
    if args.view in (None, "overview"):
        case.overview()
        return
    if args.view == "kibana":
        return pivots.kibana(case, args.pid)
    if args.view == "process" and args.target is not None:
        if args.export or args.offset or args.limit != 25:
            raise ValueError("Use process --pid for paging and exports")
        args.process_name = pivots.overview(case, args.target)
        if interactive:
            print("  back  |  home  |  help  |  exit")
        return
    if args.view == "detectors":
        table(["DETECTOR", "FINDINGS"], sorted(case.counts.items()))
        return
    if args.view == "plugins":
        failed = case.extraction.get("failed", {})
        counts = case.extraction.get("counts", {})
        names = sorted(set(case.files) | set(case.extraction.get("plugins", [])))
        if not names:
            print("No exports. Supply --input-dir with the original JSON files.")
            return
        table(["PLUGIN", "STATUS", "ROOT ROWS"], [
            (n, "failed" if n in failed else "available" if n in case.files else "missing",
             counts.get(n, "-")) for n in names])
        return
    if args.limit < 1 or args.offset < 0:
        raise ValueError("Use a positive limit and a non-negative offset")
    if args.offset > sys.maxsize:
        raise ValueError("Offset is too large")
    rows = case.rows(args)
    if args.export:
        target = args.export
        if any(root.resolve() in target.resolve().parents for root in
               (case.path.parent.parent, case.source)):
            raise ValueError("Choose a destination outside findings and source exports")
        n = 0
        with target.open("x", encoding="utf-8") as stream:
            try:
                for n, row in enumerate(rows, 1):
                    stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            except BaseException:
                stream.close()
                target.unlink(missing_ok=True)
                raise
        print(clean(f"Exported {n} records to {target}"))
        return
    if args.view == "process" or (args.view in pivots.SCOPED and getattr(args, "pid", None) is not None):
        print("PID matches may include reused PIDs. Check timestamps and names.")
    width = max(50, shutil.get_terminal_size((110, 24)).columns - 2)
    page = list(islice(rows, args.offset, min(sys.maxsize, args.offset + args.limit + 1)))
    if not page:
        print("No matching records on this page.")
        return
    if args.view != "search":
        if args.view == "tree":
            print("Inferred from PID/PPID and timestamps. Check unresolved parent links.")
        if args.view in pivots.PIVOTS or args.view in pivots.REVERSE:
            pivots.render(args.view, page[:args.limit])
        else:
            render(args.view, page[:args.limit])
    else:
        for row in page[:args.limit]:
            snippet(row, args.term, width)
    more = len(page) > args.limit
    if interactive:
        last = args.offset + min(args.limit, len(page))
        controls = (["prev"] if args.offset else []) + (["next"] if more else [])
        print("  |  ".join([f"Rows {args.offset + 1}-{last}", *controls, "back"]))
    elif more:
        print(f"More results available. Continue with --offset {args.offset + args.limit}")
    return more


def snippet(row, term, width):
    line = clean(row["source"] + "  " + json.dumps(row["record"], ensure_ascii=False))
    if len(line) > 280:
        pos = max(0, line.casefold().find(term.casefold()) - 60)
        line = row["source"] + " ... " + line[pos:pos + 250] + " ..."
    print(textwrap.fill(line, width=width, subsequent_indent="    "))


def listing(args):
    rows = []
    roots = sorted((args.output_dir / "findings").glob("case-*"))
    if not roots:
        print("No cases found. Check --output-dir or run analyze or detect first.")
    for root in roots:
        if root.is_symlink() or not root.is_dir():
            continue
        ids = sorted(p.name for p in root.iterdir() if re.fullmatch("[0-9a-f]{32}", p.name)
                     ) if args.all_runs else [None]
        for run in ids:
            try:
                c = Case(args.output_dir, root.name[5:], run)
                rows.append((c.case, c.host, len(c.alerts), *details(c.path), c.path.name))
            except ERRORS:
                state = ("-", "-", "-", "unavailable")
                host = "-"
                try:
                    if not run and not (root / "current").is_symlink():
                        run = (root / "current").read_text(encoding="ascii")
                    if run and re.fullmatch("[0-9a-f]{32}", run) and not (root / run).is_symlink():
                        path = root / run
                        state = details(path, "unavailable")
                        if state[-1] in ("completed", "partial"):
                            state = (*state[:-1], "unavailable")
                        host = read_json(path / "run.json").get("host", "-")
                except ERRORS:
                    pass
                rows.append((root.name[5:], host, "-", *state, run or "current"))
    if rows:
        rows.sort(key=lambda row: str(row[3]), reverse=True)
        table(["CASE", "HOST", "FINDINGS", "START (UTC)", "PROFILE", "DURATION", "STATUS", "RUN"], rows)


class Navigation:
    """Keep only read-only view arguments, never records or export actions."""

    def __init__(self, case):
        self.case = case
        self.current = argparse.Namespace(view="overview")
        self.history = deque(maxlen=50)
        self.more = False

    def prompt(self):
        view = self.current.view
        if getattr(self.current, "process_name", None):
            return clean(f"memdfir [{self.current.context}: {self.current.process_name}] > ")
        if hasattr(self.current, "name"):
            view += " " + self.current.name
        if getattr(self.current, "pid", None) is not None:
            view += f" pid={self.current.pid}"
        context = getattr(self.current, "context", None)
        if context is not None and getattr(self.current, "pid", None) is None:
            view += f" pid={context}"
        return clean(f"memdfir [{self.case.case} / {view}] > ")

    def open(self, args):
        context = getattr(self.current, "context", None)
        if args.view == "process":
            args.context = args.target
        elif args.view in pivots.SCOPED or args.view == "kibana":
            if args.pid is None:
                args.pid = context
            args.context = args.pid if context is not None else None
            if args.context == context and context is not None:
                args.process_name = getattr(self.current, "process_name", None)
        else:
            args.context = None
        if getattr(args, "export", None):
            display(self.case, args)
            return
        more = display(self.case, args, interactive=True)
        if args != self.current:
            self.history.append(self.current)
        self.current, self.more = args, more

    def move(self, command):
        if command == "back":
            if not self.history:
                print("No previous view.")
                return
            previous = self.history[-1]
            more = display(self.case, previous, interactive=True)
            self.current, self.more = self.history.pop(), more
            return
        if not hasattr(self.current, "offset") or getattr(self.current, "target", None) is not None:
            print("This view has no pages.")
            return
        forward = command == "next"
        if forward and not self.more:
            print("Already on the last page.")
            return
        if not forward and not self.current.offset:
            print("Already on the first page.")
            return
        args = argparse.Namespace(**vars(self.current))
        args.offset = max(0, args.offset + (args.limit if forward else -args.limit))
        more = display(self.case, args, interactive=True)
        self.current, self.more = args, more


def execute(args):
    try:
        if args.command == "cases" and args.action == "list":
            listing(args)
            return 0
        case = Case(args.output_dir, args.case, args.run, getattr(args, "input_dir", None))
        if args.command == "cases":
            case.overview()
        elif args.view:
            display(case, args)
        else:
            case.overview()
            parser = argparse.ArgumentParser(prog="investigate", description="Use exit or quit to leave.")
            from analyzer.shell_help import configure, valid_command
            commands = views(parser)
            configure(commands)
            nav = Navigation(case)
            parser.epilog = "Use <command> --help for options and examples."
            print("Use next / prev for pages, back for the previous view, help or exit.")
            prompt = reader(parser, case)
            while True:
                try:
                    line = prompt(nav.prompt()).strip()
                    if not line:
                        continue
                    lexer = shlex.shlex(line, posix=True)
                    lexer.whitespace_split = True
                    lexer.commenters = lexer.escape = ""
                    words = list(lexer)
                    if words[0] not in ("-h", "--help") and not valid_command(words[0], commands):
                        continue
                    command = parser.parse_args(words)
                    if command.view == "help":
                        parser.print_help()
                    elif command.view == "home":
                        nav.open(argparse.Namespace(view="overview"))
                    elif command.view in ("exit", "quit"):
                        break
                    elif command.view in ("next", "prev", "back"):
                        nav.move(command.view)
                    else:
                        nav.open(command)
                except (EOFError, KeyboardInterrupt):
                    print()
                    break
                except SystemExit:
                    continue
                except ERRORS as exc:
                    print(f"Error: {investigation_issue(exc)}", file=sys.stderr)
        return 0
    except ERRORS as exc:
        print(f"Cannot open investigation or view: {investigation_issue(exc)}", file=sys.stderr)
        return 1
