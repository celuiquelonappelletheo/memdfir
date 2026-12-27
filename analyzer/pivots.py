"""Read-only process pivots over one investigation's saved records."""
from collections import Counter, defaultdict
from datetime import datetime
from ipaddress import ip_address
from pathlib import PureWindowsPath
import re

from analyzer.terminal import clean, socket_row, table


PIVOTS = {
    "dlls": ("dlllist", "ldrmodules"),
    "imports": ("iat",),
    "cmdline": ("cmdline",),
    "handles": ("handles",),
    "threads": ("threads", "thrdscan"),
    "memory": ("vadinfo", "vadwalk"),
    "injections": ("malfind",),
    "privileges": ("privileges",),
    "environment": ("envars",),
    "sids": ("getsids",),
}
REVERSE = {"dll": PIVOTS["dlls"], "ip": ("netscan", "netstat"),
           "file": ("handles", "vadinfo", "dlllist", "ldrmodules")}
SCOPED = set(PIVOTS) | {"tree", "network", "timeline", "plugin", "detector", "findings"}


def pid_of(record):
    return record.get("PID", record.get("Pid"))


def inventory(case):
    """Combine process sightings while retaining distinct start times for a PID."""
    sources = ("pstree", "pslist", "psscan", "psxview")
    if not any(n in case.files for n in sources):
        raise ValueError("Missing exports: pstree, pslist, psscan or psxview")
    entries = {}
    by_pid = defaultdict(list)
    for source in sources:
        for record in case.records(source):
            pid = str(pid_of(record))
            if not pid.isascii() or not pid.isdecimal() or int(pid) == 0:
                continue
            start = record.get("CreateTime")
            key = (pid, start)
            if source == "psxview" and by_pid[pid]:
                for item in by_pid[pid]:
                    if source not in item["sources"]:
                        item["sources"].append(source)
                continue
            if key not in entries:
                row = {k: v for k, v in record.items() if k != "__children"}
                row["PID"] = int(pid)
                row["ImageFileName"] = row.get("ImageFileName") or row.get("Name") or "unknown"
                row["sources"] = []
                entries[key] = row
                by_pid[pid].append(row)
            if source not in entries[key]["sources"]:
                entries[key]["sources"].append(source)

    for (pid, _), row in entries.items():
        row["reused"] = len(by_pid[pid]) > 1
        parent = str(row.get("PPID"))
        candidates = by_pid.get(parent, [])
        if parent == "0":
            state = "root"
        elif not parent.isdecimal():
            state = "unknown"
        elif not candidates:
            state = "orphan"
        elif len(candidates) != 1 or parent == pid:
            state = "ambiguous"
        else:
            state = "linked"
            created = row.get("CreateTime")
            started = candidates[0].get("CreateTime")
            exited = candidates[0].get("ExitTime")
            if created and (started or exited):
                try:
                    child_time = datetime.fromisoformat(created.replace("Z", "+00:00"))
                    if ((started and datetime.fromisoformat(started.replace("Z", "+00:00")) > child_time)
                            or (exited and datetime.fromisoformat(exited.replace("Z", "+00:00")) < child_time)):
                        state = "time conflict"
                except (TypeError, ValueError, AttributeError):
                    state = "ambiguous"
        row["parent_state"] = state
    # Equal creation timestamps cannot rule out a cycle in recovered PPIDs.
    # Detach cycle members, retaining their descendants and original PPIDs.
    visited = set()
    for row in entries.values():
        chain = set()
        while row["parent_state"] == "linked" and id(row) not in visited:
            if id(row) in chain:
                member = row
                while member["parent_state"] == "linked":
                    member["parent_state"] = "cycle"
                    member = by_pid[str(member["PPID"])][0]
                break
            chain.add(id(row))
            row = by_pid[str(row["PPID"])][0]
        visited.update(chain)
    return list(entries.values())


def tree(case, pid):
    nodes = inventory(case)
    parents = {}
    children = defaultdict(list)
    index = {str(r["PID"]): i for i, r in enumerate(nodes)}
    for i, row in enumerate(nodes):
        if row["parent_state"] == "linked":
            parent = index[str(row["PPID"])]
            parents[i] = parent
            children[parent].append(i)

    matches = {i for i, row in enumerate(nodes) if pid is not None and str(row.get("PID")) == str(pid)}
    visible = set(range(len(nodes))) if pid is None else set()
    for i in matches:
        while i not in visible:
            visible.add(i)
            if i not in parents:
                break
            i = parents[i]
    todo = list(matches)
    seen = set()
    while todo:
        i = todo.pop()
        if i not in seen:
            visible.add(i)
            seen.add(i)
            todo.extend(children[i])
    seen.clear()
    roots = [i for i in range(len(nodes)) if i not in parents]
    for root in [*roots, *range(len(nodes))]:
        stack = [(root, 0)]
        while stack:
            i, depth = stack.pop()
            if i in seen or i not in visible:
                continue
            seen.add(i)
            yield {**nodes[i], "depth": depth, "selected": i in matches}
            stack.extend((j, depth + 1) for j in reversed(children[i]))


def overview(case, pid):
    """Render the same four panels in interactive and one-shot investigations."""
    from rich import box
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.tree import Tree

    if pid < 0:
        raise ValueError("Use a non-negative PID")
    inventory = ("pstree", "pslist", "psscan", "psxview")
    groups = {**PIVOTS, "network": REVERSE["ip"]}
    counts = Counter()
    identities = []
    hints = []
    for source in inventory:
        for row in case.records(source):
            if str(pid_of(row)) == str(pid):
                counts[source] += 1
                if source != "psxview" or not identities:
                    identities.append((source, row if source != "psxview" else {**row, "ImageFileName": row.get("Name")}))
    for source in dict.fromkeys(p for sources in groups.values() for p in sources):
        match = case.process_index.summary(case, source, pid)
        if match:
            count, hint = match
            counts[source] = count
            hints.append(hint)
    alerts = sorted((a for a in case.alerts if str(a["evidence"].get("pid")) == str(pid)),
                    key=lambda a: a["score"], reverse=True)
    if not counts and not alerts:
        raise ValueError(f"No process or finding for PID {pid}")

    console = Console(highlight=False, markup=False)
    encoding = console.encoding or "utf-8"
    ascii_only = not "\u2500".encode(encoding, "ignore")

    def safe(value):
        return clean(value).encode(encoding, "replace").decode(encoding)

    def panel(title, body):
        console.print(Panel(body, title=Text(title, style="bold cyan"), title_align="left",
                            box=box.ASCII if ascii_only else box.ROUNDED, border_style="cyan"))

    names = {safe(r["ImageFileName"]) for _, r in identities if r.get("ImageFileName")}
    if not names:
        names = {safe(n) for n in hints if n}
    name = next(iter(names)) if len(names) == 1 else "multiple names" if names else "unknown"
    header = Text(name, style="bold green")
    header.append(f"    PID {pid}", style="bold")
    info = [header]
    paths = {safe(r["Path"]) for _, r in identities if r.get("Path")}
    info.extend(Text(path) for path in sorted(paths))
    seen = set()
    for source, row in identities:
        fields = tuple(safe(row.get(k) if row.get(k) is not None else "-")
                       for k in ("ImageFileName", "PPID", "SessionId", "CreateTime", "ExitTime"))
        if fields in seen:
            continue
        seen.add(fields)
        image, parent, session, created, exited = fields
        if len(names) > 1:
            info.append(Text(f"{source}   {image}"))
        info.append(Text(f"PPID       {parent}     Session   {session}"))
        info.append(Text(f"Created    {created}" + (f"     Exited   {exited}" if exited != "-" else "")))
    if not identities:
        info.append(Text("No matching process inventory record.", style="yellow"))
    if len(seen) > 1 or len(names) > 1:
        info.append(Text("Conflicting records. Check for PID reuse before attributing evidence.", style="yellow"))
    else:
        info.append(Text("PID matches may include reused PIDs. Check timestamps and names.", style="dim"))
    # GetSIDs provides users and groups in the same list. Never promote
    # a group to the process owner when token order is unavailable.
    def for_pid(*plugins):
        return [r for r in case.records(*plugins) if str(pid_of(r)) == str(pid)]

    ambiguous = len(names) > 1 or len({r.get("CreateTime") for _, r in identities}) > 1
    if ambiguous:
        info.append(Text("PID-level evidence only. No token, socket, DLL or finding is assigned "
                         "to a specific instance.", style="yellow"))
    sid_rows = for_pid("getsids")
    users = {r["SID"]: r.get("Name") or r["SID"] for r in sid_rows
             if re.fullmatch(r"S-1-5-(18|19|20|(90|96)-0-[0-9]+|21-[0-9]+-[0-9]+-[0-9]+-(50[01]|[1-9][0-9]{3,}))",
                             str(r.get("SID")))}
    if len(users) == 1 and len(names) <= 1 and len({r.get("CreateTime") for _, r in identities}) <= 1:
        sid, label = next(iter(users.items()))
        account = safe(label) if label == sid else safe(f"{label} ({sid})")
    else:
        account = "ambiguous" if users else "unresolved"
    info.append(Text("Likely user   " + account + "   | sids"))
    rights = for_pid("privileges")
    if rights and ambiguous:
        info.append(Text("Privileges    ambiguous   | privileges", style="yellow"))
    elif rights:
        enabled = sorted({safe(r["Privilege"]) for r in rights
                          if "Enabled" in str(r.get("Attributes")).split(",") and r.get("Privilege")})
        present = {r.get("Privilege") for r in rights if "Present" in str(r.get("Attributes")).split(",")}
        info.append(Text(f"Privileges    {len(enabled)} enabled / {len(present)} present   | privileges"))
        if enabled:
            info.append(Text("Enabled       " + ", ".join(enabled[:4]) + (" ..." if len(enabled) > 4 else "")))
    else:
        info.append(Text("Privileges    No matching privilege records", style="dim"))
    panel("PROCESS", Group(*info))
    connections = [(plugin, socket_row(row)) for plugin in REVERSE["ip"] for row in for_pid(plugin)]
    network = []
    if connections:
        connections.sort(key=lambda item: str(item[1][-1]).upper() != "ESTABLISHED")
        for plugin, (_, owner, proto, local, remote, state) in connections[:4]:
            network.append(Text(safe(f"{plugin}  {owner or '-'}  {proto or '-'}  {local} -> {remote}  {state or '-'}")))
        network.append(Text(f"network  |  {len(connections)} rows, including possible duplicates  |  ip <address>", style="dim"))
    else:
        network.append(Text("No matching sockets." if any(k in case.files for k in REVERSE["ip"])
                            else "Network exports unavailable.", style="dim"))
    panel("NETWORK (shared PID)" if ambiguous else "NETWORK", Group(*network))

    branch = list(tree(case, pid)) if any(n in case.files for n in inventory) else []
    forest = Tree("", hide_root=True, guide_style="dim")
    stack = [forest]
    tree_lines = []
    if branch and "pstree" not in case.files:
        tree_lines.append(Text("Inferred from PID/PPID", style="yellow"))
    if branch:
        selected = next(i for i, row in enumerate(branch) if row["selected"])
        start = max(0, selected - 5)
        if start:
            tree_lines.append(Text(f"{start} earlier rows omitted", style="dim"))
        for row in branch[start:start + 12]:
            depth = min(row["depth"], len(stack) - 1)
            del stack[depth + 1:]
            label = Text(safe(f"{row.get('ImageFileName', '?')} ({row.get('PID')})"))
            if row["parent_state"] in ("orphan", "time conflict", "ambiguous", "cycle"):
                label.append(safe(f"  [{row['parent_state']} PPID {row.get('PPID')}]"), style="yellow")
            if row["reused"]:
                label.append("  [PID reused]", style="yellow")
            if row["selected"]:
                label.append("  < SELECTED")
                label.stylize("bold green")
            stack.append(stack[-1].add(label))
        tree_lines.append(forest)
        if start or len(branch) > 12:
            tree_lines.append(Text(f"Use tree for all {len(branch)} rows.", style="dim"))
    else:
        tree_lines.append(Text("No matching tree records.", style="dim"))
    panel("PROCESS TREE", Group(*tree_lines))

    colors = {"critical": "bold bright_red", "high": "color(208)", "medium": "yellow", "low": "cyan"}
    findings = []
    for alert in alerts[:3]:
        risk = safe(alert["risk"]).upper()
        line = Text(f"{risk:<9} {alert['score']:>3}   ", style=colors.get(risk.lower(), "white"))
        line.append(safe(alert["_meta"]["detector"]), style="bold")
        line.append("   " + safe(alert["indicator"])[:160], style="default")
        findings.append(line)
    if len(alerts) > 3:
        findings.append(Text(f"Use findings for all {len(alerts)} matches.", style="dim"))
    if not alerts:
        findings.append(Text("No findings linked to this PID.", style="dim"))
    panel("FINDINGS (shared PID)" if ambiguous else "FINDINGS", Group(*findings))

    columns = max(1, min(3, (console.width - 4) // 24))
    grid = Table.grid(expand=True, padding=(0, 2))
    for _ in range(columns):
        grid.add_column(ratio=1)
        grid.add_column(justify="right")
    cells = []
    for key, sources in groups.items():
        available = any(n in case.files for n in sources)
        value = sum(counts[n] for n in sources)
        cells.extend([Text(key, style="bold" if available else "dim"),
                      Text(str(value) if available else "-", style="cyan" if available else "dim")])
    for i in range(0, len(cells), columns * 2):
        grid.add_row(*cells[i:i + columns * 2])
    panel("ARTIFACTS (shared PID)" if ambiguous else "ARTIFACTS", Group(grid, Text("Rows across available exports. - = unavailable", style="dim")))
    return name



def matches(view, term, source, row):
    if view == "ip":
        for key in ("LocalAddr", "ForeignAddr"):
            try:
                if ip_address(str(row.get(key))) == term:
                    return True
            except ValueError:
                continue
        return False
    if source == "handles" and str(row.get("Type")).lower() != "file":
        return False
    fields = {"dlllist": ("Path", "Name"), "ldrmodules": ("MappedPath",),
              "handles": ("Name",), "vadinfo": ("File",)}
    for key in fields[source]:
        if row.get(key):
            path = PureWindowsPath(str(row[key]))
            if (path.name.casefold() == term.name.casefold() if len(term.parts) == 1 else path == term):
                return True
    return False


def evidence(case, args):
    reverse = args.view in REVERSE
    sources = (REVERSE if reverse else PIVOTS)[args.view]
    if not any(n in case.files for n in sources):
        raise ValueError("Missing exports: " + " or ".join(sources))
    if reverse:
        term = ip_address(args.term) if args.view == "ip" else PureWindowsPath(args.term)
        if not args.term.strip():
            raise ValueError("Specify an exact name or path")
    elif args.pid is None:
        raise ValueError("Open a process first or specify --pid")
    for source in sources:
        for row in case.records(source):
            if reverse:
                if not matches(args.view, term, source, row):
                    continue
            elif str(pid_of(row)) != str(args.pid):
                continue
            yield {**{k: v for k, v in row.items() if k != "__children"}, "source": source}


def kibana(case, pid):
    if pid is None or pid < 0:
        raise ValueError("Open a process first or specify --pid")
    if not all(re.fullmatch(r"[a-zA-Z0-9_.-]+", value) for value in (case.case, case.host)):
        raise ValueError("Set the case and host filters manually in Discover")
    print("Kibana Discover | memory-dfir-all | KQL")
    print(f'case.id: "{case.case}" and host.id: "{case.host}" and '
          f'(process.pid: {pid} or raw.PID: "{pid}" or raw.Pid: "{pid}")')
    print("Check the time range. Multiple runs may share the same case, host and PID.")


COLUMNS = {
    "dlls": ("Base", "Size", "Path|MappedPath|Name"),
    "dll": ("Base", "Path|MappedPath|Name"),
    "file": ("Type", "Name|MappedPath|File|Path"),
    "ip": ("LocalAddr", "ForeignAddr", "ForeignPort"),
    "imports": ("Library", "Function", "Address"),
    "cmdline": ("Args",),
    "handles": ("Type", "HandleValue", "Name"),
    "threads": ("TID", "StartAddress", "StartPath"),
    "memory": ("Start VPN", "End VPN", "Protection", "File"),
    "injections": ("Start VPN", "End VPN", "Protection", "Notes"),
    "privileges": ("Privilege", "Attributes"),
    "environment": ("Variable", "Value"),
    "sids": ("SID", "Name"),
}


def render(view, rows):
    fields = COLUMNS[view]
    headers = ["SOURCE", "PID", "PROCESS"] + [f.split("|")[0].upper() for f in fields]
    data = []
    for row in rows:
        name = row.get("Process") or row.get("Owner") or (row.get("Name") if view == "imports" else None)
        line = [row["source"], pid_of(row), name]
        for field in fields:
            value = next((row[k] for k in field.split("|") if row.get(k) is not None), None)
            if field in ("Base", "Start VPN", "End VPN", "StartAddress", "Address") and isinstance(value, int):
                value = hex(value)
            if isinstance(value, str) and len(value) > 240:
                value = value[:240] + " ... (use --export)"
            line.append(value)
        data.append(line)
    table(headers, data)
