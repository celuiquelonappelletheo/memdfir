"""CLI presentation. Raw records never contain display markup."""
import os
import shutil
import sys
import textwrap
from itertools import zip_longest

COLORS = {"critical": "1;91", "high": "91", "medium": "93", "low": "96", "info": "90"}


def clean(value):
    return "".join(c if c.isprintable() else " " for c in str(value))


def highlight(value, risk):
    return styled(value, COLORS.get(str(risk).lower()))


def styled(value, color):
    if color and sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb":
        return f"\033[{color}m{value}\033[0m"
    return value


def table(headers, rows, risk_index=None):
    rows = [[clean(v) if v is not None else "-" for v in row] for row in rows]
    widths = [max(len(h), max((len(row[i]) for row in rows), default=0)) for i, h in enumerate(headers)]
    available = shutil.get_terminal_size((110, 24)).columns - 2 * (len(headers) - 1)
    if sum(widths) > available and len(headers) > 5:
        for row in rows:
            print("  ".join(f"{h}={v}" for h, v in zip(headers[:3], row[:3])))
            print("  " + "  ".join(f"{h}={v}" for h, v in zip(headers[3:], row[3:])))
        return
    while sum(widths) > available and max(widths) > 12:
        i = widths.index(max(widths))
        widths[i] = max(12, widths[i] - (sum(widths) - available))
    print("  ".join(h.ljust(w) for h, w in zip(headers, widths)).rstrip())
    print("  ".join("-" * w for w in widths))
    for row in rows:
        lines = [textwrap.wrap(v, w, break_on_hyphens=False) or ["-"] for v, w in zip(row, widths)]
        for parts in zip_longest(*lines, fillvalue=""):
            cells = [v.ljust(w) for v, w in zip(parts, widths)]
            if risk_index is not None:
                cells[risk_index] = highlight(cells[risk_index], row[risk_index])
            print("  ".join(cells).rstrip())


def suggestions(parser, case, line):
    words = line.split()
    prefix = words.pop() if words and not line.endswith(" ") else ""
    choices = parser._subparsers._group_actions[0].choices
    if not words:
        options = list(choices)
    elif words[0] not in choices:
        return []
    elif words == ["detector"] and not prefix.startswith("-"):
        options = sorted(case.counts)
    elif words == ["plugin"] and not prefix.startswith("-"):
        options = sorted(case.files)
    elif words[-1] == "--severity":
        options = sorted({a["risk"].lower() for a in case.alerts})
    elif words == ["process"] and not prefix.startswith("-"):
        options = sorted({str(r["PID"]) for r in case.records("pslist", "psscan", "pstree", "psxview")
                          if "PID" in r}
                         | {str(a["evidence"]["pid"]) for a in case.alerts
                            if a["evidence"].get("pid") is not None})
    elif words[-1] == "--pid":
        options = sorted({str(a["evidence"]["pid"]) for a in case.alerts
                          if a["evidence"].get("pid") is not None})
    else:
        options = [o for o in choices[words[0]]._option_string_actions if o.startswith("--") and o not in words]
    return [o for o in options if o.startswith(prefix)]


def reader(parser, case):
    if not sys.stdin.isatty() or not sys.stdout.isatty() or os.getenv("TERM") == "dumb":
        return input
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.key_binding import KeyBindings
        from prompt_toolkit.completion import Completer, Completion
    except ImportError:
        return input

    class Commands(Completer):
        def get_completions(self, document, complete_event):
            line = document.text_before_cursor
            for option in suggestions(parser, case, line):
                yield Completion(option, start_position=-len(line.split(" ")[-1]))

    keys = KeyBindings()

    @keys.add("tab")
    def complete(event):
        buffer = event.current_buffer
        if buffer.complete_state:
            buffer.complete_next()
            return
        matches = list(Commands().get_completions(buffer.document, None))
        if len(matches) == 1:
            buffer.apply_completion(matches[0])
        elif matches:
            buffer.start_completion(select_first=True)

    return PromptSession(completer=Commands(), key_bindings=keys, complete_while_typing=False).prompt


def socket_row(r):
    def endpoint(side):
        addr = str(r.get(side + "Addr") or "*")
        if ":" in addr:
            addr = "[" + addr + "]"
        return f"{addr}:{r.get(side + 'Port', '-')}"
    return (r.get("PID"), r.get("Owner"), r.get("Proto"), endpoint("Local"),
            endpoint("Foreign"), r.get("State"))


def address(value):
    return hex(value) if isinstance(value, int) else value


def evidence(rows):
    groups = {}
    for item in rows:
        groups.setdefault(item["source"], []).append(item["record"])
    for source, records in groups.items():
        print(f"\n[{source}]  {len(records)}")
        if source in ("pslist", "psscan"):
            table(["NAME", "PID", "PPID", "CREATED", "EXITED"],
                  [(r.get("ImageFileName"), r.get("PID"), r.get("PPID"),
                    r.get("CreateTime"), r.get("ExitTime")) for r in records])
        elif source in ("netscan", "netstat"):
            table(["PID", "OWNER", "PROTO", "LOCAL", "REMOTE", "STATE"],
                  [socket_row(r) for r in records])
        elif source == "getsids":
            table(["PID", "SID", "NAME"], [(r.get("PID"), r.get("SID"), r.get("Name")) for r in records])
        elif source == "privileges":
            table(["PID", "PRIVILEGE", "ATTRIBUTES"],
                  [(r.get("PID"), r.get("Privilege"), r.get("Attributes")) for r in records])
        elif source == "psxview":
            table(["PID", "NAME", "PSLIST", "PSSCAN"],
                  [(r.get("PID"), r.get("Name"), r.get("pslist"), r.get("psscan")) for r in records])
        elif source == "cmdline":
            table(["PROCESS", "COMMAND LINE"], [(r.get("Process"), r.get("Args")) for r in records])
        elif source == "malfind":
            table(["PROCESS", "START", "END", "PROTECTION"],
                  [(r.get("Process"), address(r.get("Start VPN")), address(r.get("End VPN")),
                    r.get("Protection")) for r in records])
        elif source == "findings":
            for a in records:
                print(highlight(clean(a["risk"]), a["risk"]), clean(a["score"]),
                      clean(a["_meta"]["detector"]), clean(a["indicator"]))
                for reason in a.get("rationale", []):
                    print("  -", clean(reason))


def render(view, rows):
    if view == "detector":
        evidence([{"source": "findings", "record": row} for row in rows])
    elif view == "plugin":
        fields = list(dict.fromkeys(k for row in rows for k in row))
        if fields and len(fields) <= 6 and all(len(str(v)) < 80 for row in rows for v in row.values()):
            table([clean(k) for k in fields], [[row.get(k) for k in fields] for row in rows])
        else:
            for row in rows:
                print()
                for key, value in row.items():
                    field = clean(key)
                    text = clean(value)
                    if len(text) > 240:
                        text = text[:240] + " ... (use --export for full value)"
                    print(f"  {field:<18} {text}")
    elif view == "process":
        evidence(rows)
    elif view == "findings":
        table(["RISK", "SCORE", "DETECTOR", "INDICATOR"],
              [(a["risk"], a["score"], a["_meta"]["detector"], a["indicator"]) for a in rows], 0)
    elif view == "processes" and rows and "entity_id" in rows[0]:
        table(["PROCESS", "PID", "USER?", "NET", "ENABLED", "DLLS", "HANDLES", "ENTITY"],
              [(r["ImageFileName"], r["PID"], r["possible_user"], r["network"], r["enabled"],
                r["dlls"], r["handles"], r["entity_id"][:12]) for r in rows])
    elif view in ("processes", "tree"):
        table(["PROCESS", "PID", "PPID", "CREATED", "PARENT / SOURCES"],
              [("  " * r.get("depth", 0) + str(r.get("ImageFileName")) + ("  < selected" if r.get("selected") else ""), r.get("PID"),
                r.get("PPID"), r.get("CreateTime"),
                r["parent_state"] + (" / PID reused" if r["reused"] else "") +
                " / " + ",".join(r["sources"])) for r in rows])
    elif view == "network":
        table(["SOURCE", "PID", "OWNER", "PROTO", "LOCAL", "REMOTE", "STATE"],
              [(r["source"], *socket_row(r)) for r in rows])
    elif view == "timeline":
        table(["TIME (UTC)", "EVENT", "PID", "NAME"],
              [(r["time"], r["event"], r["PID"], r["name"]) for r in rows])

def welcome(version):
    """Show the entry points without opening a case or loading connector settings."""
    sections = (
        ("INVESTIGATE", (
            ("analyze", "Run Volatility 3 on a Windows memory image"),
            ("detect", "Analyze existing Volatility JSON exports"),
            ("investigate", "Explore a saved case in the terminal"),
        )),
        ("CASE MANAGEMENT", (("cases", "List cases and inspect previous runs"),)),
        ("INTEGRATIONS", (("elk", "Manage Elasticsearch and Kibana"),)),
        ("UTILITIES", (
            ("doctor", "Check local requirements and configured services"),
            ("list", "Show detectors, plugins and connectors"),
            ("logs", "Clean up application logs"),
            ("outputs", "Clean up investigation results"),
        )),
    )
    width = max(32, min(72, shutil.get_terminal_size((80, 24)).columns - 1))
    accent = "1;96"
    name = styled("memdfir", "1")
    if sys.stdout.isatty() and os.getenv("TERM") != "dumb":
        span = width - 2
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        art = (
            ("█▀▄▀█ █▀▀ █▀▄▀█", "█▀▄ █▀▀ █ █▀█"),
            ("█ ▀ █ ██▄ █ ▀ █", "█▄▀ █▀  █ █▀▄"),
        )
        try:
            "─█▀▄".encode(encoding)
            drawable = True
        except UnicodeEncodeError:
            drawable = False
        if drawable and span >= 40:
            for mem, dfir in art:
                print("  " + styled(mem, "1;97") + " " + styled(dfir, accent))
            print()
        tag = f"v{version}"
        gap = " " * max(1, span - len(">_ memdfir") - len(tag))
        print("  " + styled(">_", accent) + " " + name + gap + styled(tag, "90"))
        rule = "─" if drawable else "-"
        print("  " + styled(rule * span, "36"))
        print(textwrap.indent(textwrap.fill("Windows Memory Forensics & Investigation", span), "  "))
    else:
        print(f"memdfir  v{version}")
        print("Windows Memory Forensics & Investigation")
    print()
    for title, commands in sections:
        print(styled(title, accent))
        for command, summary in commands:
            label = styled(command.ljust(13), "1")
            if width < 48:
                print("  " + label.rstrip())
                print(textwrap.indent(textwrap.fill(summary, width - 4), "    "))
            else:
                print("  " + label + textwrap.fill(summary, width - 15).replace("\n", "\n" + " " * 15))
        print()
    print(styled("QUICK START", accent))
    for example in ("analyze --image capture.raw", "investigate --case CASE-001",
                    "analyze --image capture.raw --connector elk"):
        print("  " + styled("$", "36") + " memdfir " + example)
    print()
    print("More options: memdfir <command> --help")
