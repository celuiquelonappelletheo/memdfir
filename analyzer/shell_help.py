"""Help topics for the investigation prompt. Examples never execute."""
import argparse
from difflib import get_close_matches
import sys

from analyzer.terminal import clean


from analyzer import pivots


CONTROLS = {
    "home": "Return to the case overview and clear the PID filter.",
    "next": "Show the next page with the same filters and page size.",
    "prev": "Show the previous page with the same filters and page size.",
    "back": "Restore the previous view, including its filters and page.",
    "help": "List commands.",
    "exit": "Leave this session without changing saved evidence.",
    "quit": "Leave this session without changing saved evidence.",
}

# Each pair contains example commands and related help topics.
TOPICS = {
    "overview": (["overview"], ["detectors", "plugins", "findings"]),
    "detectors": (["detectors"], ["detector", "findings"]),
    "plugins": (["plugins"], ["plugin", "detectors"]),
    "plugin": (["plugin pslist", "plugin netscan --pid 4242", "plugin handles --limit 20",
                "plugin malfind --export malfind.ndjson"], ["plugins", "detector", "search"]),
    "detector": (["detector network_suspicious", "detector process_suspicious --severity high"],
                 ["detectors", "findings", "plugin"]),
    "findings": (["findings --severity critical", "findings --pid 4242",
                  "findings --export alerts.ndjson"], ["detector", "process"]),
    "processes": (["processes", "processes --enriched", "processes --suspicious", "processes --orphans"], ["process", "tree"]),
    "process": (["process 4242", "process --pid 4242"], ["tree", "dlls", "network", "findings"]),
    "home": (["home"], ["back", "overview"]),
    "kibana": (["kibana --pid 4242"], ["process"]),
    **{key: ([f"{key} --pid 4242", "process 4242", key], ["process", "home"])
       for key in pivots.PIVOTS},
    "dll": (["dll kernel32.dll"], ["dlls", "process"]),
    "ip": (["ip 192.0.2.10"], ["network", "process"]),
    "file": (["file example.exe"], ["handles", "process"]),
    "tree": (["tree", "tree --limit 10"], ["processes", "process"]),
    "network": (["network", "network --pid 4242"], ["process", "plugin"]),
    "timeline": (["timeline --pid 4242", "timeline --export events.ndjson"], ["network", "process"]),
    "search": (['search "powershell"', 'search "Program Files" --limit 10'], ["plugin", "findings"]),
    "next": (["findings --limit 10", "next"], ["prev", "back"]),
    "prev": (["findings --offset 10 --limit 10", "prev"], ["next", "back"]),
    "back": (["findings", "overview", "back"], ["prev", "overview"]),
    "help": (["help"], ["overview", "exit"]),
    "exit": (["exit"], ["quit"]),
    "quit": (["quit"], ["exit"]),
}


def configure(commands):
    for name, description in CONTROLS.items():
        commands.add_parser(name, help=description, description=description)
    for name, cmd in commands.choices.items():
        examples, related = TOPICS[name]
        cmd.prog = name
        cmd.formatter_class = argparse.RawDescriptionHelpFormatter
        lines = ["EXAMPLES", *("  " + item for item in examples), "", "RELATED COMMANDS"]
        for other in related:
            lines.append(f"  {other:<12} {commands.choices[other].description}")
        cmd.epilog = "\n".join(lines)


def valid_command(name, commands):
    if name in commands.choices:
        return True
    match = get_close_matches(name.lower(), commands.choices, n=1, cutoff=0.65)
    hint = f"Did you mean '{match[0]}'?" if match else "Type help to list commands."
    print(f"Unknown command {clean(name)!r}. {hint}", file=sys.stderr)
    return False
