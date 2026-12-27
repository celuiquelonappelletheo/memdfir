"""Build bounded process summaries from the same inventory as the local tree."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import re

from analyzer import pivots

INVENTORY = ("pstree", "pslist", "psscan", "psxview")
ARTIFACTS = ("getsids", "privileges", "netscan", "netstat", "dlllist", "handles")
BLOCK = 1000


def instant(value):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.replace(tzinfo=dt.tzinfo or timezone.utc).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def identity(*parts):
    return sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def collection(case):
    digest = sha256()
    for name in INVENTORY + ARTIFACTS:
        if name in case.files:
            path = case.files[name]
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Invalid export path for {name}")
            content = sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    content.update(chunk)
            digest.update(name.encode() + content.digest())
    return digest.hexdigest()


def summaries(case):
    capture = collection(case)
    nodes = list(pivots.tree(case, None))
    groups = defaultdict(list)
    counts = defaultdict(Counter)
    accounts = defaultdict(dict)
    for node in nodes:
        pid = node["PID"]
        groups[pid].append(node)
        node["entity_id"] = identity(case.case, case.host, capture, pid, node.get("CreateTime"))
    for source in ARTIFACTS:
        for record in case.records(source):
            raw = str(pivots.pid_of(record))
            if not raw.isascii() or not raw.isdecimal() or len(raw) > 10:
                continue
            pid = int(raw)
            candidates = groups.get(pid, [])
            if not candidates:
                continue
            if len(candidates) > 1:
                # A socket creation time can narrow candidates. Token and handle
                # observations do not carry a reliable process creation time.
                when = instant(record.get("Created")) if source in ("netscan", "netstat") else None
                if when is None:
                    continue
                candidates = [n for n in candidates if
                              (instant(n.get("CreateTime")) or when) <= when <= (instant(n.get("ExitTime")) or when)]
                if len(candidates) != 1 or not instant(candidates[0].get("CreateTime")):
                    continue
            key = candidates[0]["entity_id"]
            counts[key][source] += 1
            if source == "getsids":
                sid = str(record.get("SID"))
                if re.fullmatch(r"S-1-5-(18|19|20|(90|96)-0-[0-9]+|21-[0-9]+-[0-9]+-[0-9]+-(50[01]|[1-9][0-9]{3,}))", sid):
                    accounts[key][sid] = record.get("Name") or sid
            if source == "privileges" and "Enabled" in str(record.get("Attributes")).split(","):
                counts[key]["enabled"] += 1
    if capture != collection(case):
        raise ValueError("Exports changed while building process entities")
    for i, node in enumerate(nodes):
        key = node["entity_id"]
        users = accounts[key]
        parent = groups[int(node["PPID"])][0] if node["parent_state"] == "linked" else None
        stats = counts[key]
        sockets = stats["netscan"] + stats["netstat"]
        yield {**node, "collection": capture, "ordinal": i, "block": i // BLOCK + 1,
               "blocks": (len(nodes) + BLOCK - 1) // BLOCK,
               "parent_entity_id": parent["entity_id"] if parent else None,
               "possible_user": next(iter(users.values())) if len(users) == 1 else "ambiguous" if users else None,
               "network": sockets or None,
               "enabled": stats["enabled"] if stats["privileges"] else None,
               "dlls": stats.get("dlllist"), "handles": stats.get("handles")}


def documents(files, ctx):
    from analyzer.investigation import Case

    class Exports:
        case, host = ctx.case_id, ctx.host_id
        records = Case.records

    exports = Exports()
    exports.files = files
    for row in summaries(exports):
        start = instant(row.get("CreateTime"))
        timestamp = ctx.dump_time or start
        fields = {"event.dataset": "memdfir.entity", "event.kind": "state",
                  "case.id": ctx.case_id, "host.id": ctx.host_id,
                  "@timestamp": timestamp.isoformat() if timestamp else None,
                  "process.pid": row["PID"], "process.name": row["ImageFileName"],
                  "process.entity_id": row["entity_id"], "process.parent.entity_id": row["parent_entity_id"],
                  "process.parent.pid": row.get("PPID") if str(row.get("PPID")).isdecimal() else None,
                  "process.start": start.isoformat() if start else None}
        for name in ("collection", "ordinal", "block", "blocks", "depth", "parent_state", "reused",
                     "possible_user", "network", "enabled", "dlls", "handles"):
            fields["memdfir." + name] = row[name]
        yield {k: v for k, v in fields.items() if v is not None}
