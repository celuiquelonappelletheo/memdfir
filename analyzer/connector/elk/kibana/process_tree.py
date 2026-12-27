"""Scoped Vega data sources shared by the process tree and PID selector."""
from .process_picker import picker_layout


def formula(field, expression):
    return {"type": "formula", "as": field, "expr": expression}


def scope(case, host, pid):
    # Length prefixes keep host and case boundaries unambiguous.
    return f"length({case}) + ':' + {case} + length({host}) + ':' + {host} + ':' + {pid}"


def hits(name, datasets, fields):
    return {
        "name": name,
        "url": {
            "%context%": True, "%timefield%": "@timestamp", "index": "memory-dfir-*",
            "body": {"size": 10000, "track_total_hits": True,
                     "_source": ["case.id", "host.id", *fields],
                     "post_filter": {"terms": {"event.dataset": datasets}}},
        },
        "format": {"property": "hits.hits"},
        "transform": [{"type": "filter", "expr":
                       "isValid(datum._source['case.id']) && isValid(datum._source['host.id'])"}],
    }


def evidence_sources():
    sources = []
    for label, plugins, fields in [
        ("tokens", ["getsids"], ["raw.SID", "raw.Name"]),
        ("rights", ["privileges"], ["raw.Privilege", "raw.Attributes"]),
        ("sockets", ["netscan", "netstat"], ["raw.Proto"]),
    ]:
        data = hits(label, ["volatility." + p + "_raw" for p in plugins], ["raw.PID", *fields])
        data["transform"].append(formula("scope", scope(
            "datum._source['case.id']", "datum._source['host.id']", "datum._source['raw.PID']")))
        sources.append(data)

    # Raw GetSIDs rows have no token ordinal in Elasticsearch. Never treat
    # a group such as Administrators or Domain Users as the logged-on user.
    sources.extend([
        {"name": "accounts", "source": "tokens", "transform": [
            formula("sid", "datum._source['raw.SID']"),
            {"type": "filter", "expr":
             "isString(datum.sid) && test(/^S-1-5-(18|19|20|(90|96)-0-[0-9]+|"
             "21-[0-9]+-[0-9]+-[0-9]+-(50[01]|[1-9][0-9]{3,}))$/, datum.sid)"},
            formula("account", "datum._source['raw.Name'] || datum.sid"),
            {"type": "aggregate", "groupby": ["scope"], "fields": ["sid", "account"],
             "ops": ["distinct", "values"], "as": ["candidates", "entries"]},
            formula("label", "datum.candidates == 1 ? datum.entries[0].account : 'ambiguous'"),
        ]},
        {"name": "permissions", "source": "rights", "transform": [
            formula("enabled", "indexof(split(datum._source['raw.Attributes'] || '', ','), 'Enabled') >= 0 ? 1 : 0"),
            {"type": "aggregate", "groupby": ["scope"], "fields": ["enabled"],
             "ops": ["sum"], "as": ["active"]},
        ]},
        {"name": "connections", "source": "sockets", "transform": [
            {"type": "aggregate", "groupby": ["scope"], "ops": ["count"], "as": ["total"]},
        ]},
    ])
    return sources


def inventory_sources():
    datasets = ["volatility." + p for p in ("pstree", "pslist", "psscan", "psxview")]
    inputs = []
    for dataset in datasets:
        data = hits(dataset.split(".")[-1], [dataset], [
            "event.dataset", "process.pid", "process.parent.pid", "process.name", "process.start", "process.end"])
        data["url"]["index"] = "memory-dfir-process"
        inputs.append(data)
    sightings = {"name": "sightings", "source": [d["name"] for d in inputs], "transform": []}
    sightings["transform"].extend([
        formula("key", "{case_id:datum._source['case.id'], host:datum._source['host.id'], "
                "pid:datum._source['process.pid'], image:datum._source['process.name']}"),
        {"type": "filter", "expr": "datum.key.pid > 0"},
        formula("ppid", "datum._source['process.parent.pid']"),
        formula("start", "datum._source['process.start']"),
        formula("end", "datum._source['process.end']"),
        formula("scope", scope("datum.key.case_id", "datum.key.host", "datum.key.pid")),
        formula("parentScope", scope("datum.key.case_id", "datum.key.host", "datum.ppid")),
        formula("priority", "indexof(['volatility.pstree','volatility.pslist','volatility.psscan',"
                "'volatility.psxview'], datum._source['event.dataset'])"),
        {"type": "joinaggregate", "groupby": ["scope"], "ops": ["min"], "fields": ["priority"], "as": ["best"]},
        {"type": "filter", "expr": "datum.priority != 3 || datum.best == 3"},
        {"type": "window", "groupby": ["scope", "start"], "sort": {"field": "priority"},
         "ops": ["row_number"], "as": ["rank"]},
        {"type": "filter", "expr": "datum.rank == 1"},
        {"type": "joinaggregate", "groupby": ["scope"], "ops": ["count"], "as": ["instances"]},
    ])
    nodes = {"name": "nodes", "source": "sightings", "transform": [
        {"type": "lookup", "from": "sightings", "key": "scope", "fields": ["parentScope"],
         "values": ["instances", "start", "end"], "as": ["parentCount", "parentStart", "parentEnd"]},
        formula("status", "!isValid(datum.ppid) ? 'unknown' : datum.ppid == 0 ? 'root' : "
                "!isValid(datum.parentCount) ? 'orphan' : "
                "datum.parentCount > 1 || datum.ppid == datum.key.pid ? 'ambiguous' : "
                "datum.start && ((datum.parentStart && toDate(datum.parentStart) > toDate(datum.start)) || "
                "(datum.parentEnd && toDate(datum.parentEnd) < toDate(datum.start))) ? 'time conflict' : 'linked'"),
        formula("nextParent", "datum.status == 'linked' ? datum.parentScope : null"),
    ]}
    # A cycle can hide an entire branch from Volatility's root traversal.
    # Mark its members before building the display order. Never link by PID alone.
    checked = {"name": "checked", "source": "nodes", "transform": []}
    for i in range(16):
        checked["transform"].append({
            "type": "lookup", "from": "nodes", "key": "scope",
            "fields": ["nextParent" if not i else f"check{i}"],
            "values": ["nextParent"], "as": [f"check{i+1}"]})
    cycle = " || ".join(f"datum.check{i} == datum.scope" for i in range(1, 17))
    checked["transform"].extend([
        formula("state", f"({cycle}) ? 'cycle' : datum.status"),
        formula("link", "datum.state == 'linked' ? datum.nextParent : null"),
    ])
    return [*inputs, sightings, nodes, checked]


def process_spec(tree=False):
    spec = picker_layout()
    transforms = [formula("lineage", "datum.key.pid + '/'"), formula("depth", "0")]
    if tree:
        # Bounded traversal preserves disconnected components and terminates on cycles.
        for i in range(16):
            transforms.extend([
                {"type": "lookup", "from": "checked", "key": "scope",
                 "fields": ["link" if not i else f"up{i}"],
                 "values": ["key", "link"], "as": [f"ancestor{i}", f"up{i+1}"]},
                formula("lineage", f"datum.ancestor{i} ? datum.ancestor{i}.pid + '/' + datum.lineage : datum.lineage"),
                formula("depth", f"datum.ancestor{i} ? datum.depth + 1 : datum.depth"),
            ])
    transforms.append({"type": "collect", "sort": {"field": [
        "key.case_id", "key.host", "lineage" if tree else "key.pid", "start"]}})
    rows = {"name": "rows", "source": "checked", "transform": transforms}
    spec["data"] = [*evidence_sources(), *inventory_sources(), rows, *spec["data"]]
    spec["signals"].append({"name": "orphans", "value": False, "on": [
        {"events": "@orphanToggle:click", "update": "!orphans"}]})
    spec["signals"][0]["on"].append({"events": "@orphanToggle:click", "update": "0"})
    transforms.append({"type": "filter", "expr": "!orphans || datum.state == 'orphan'"})

    for source, field, target, raw in [
        ("accounts", "label", "user", "tokens"),
        ("permissions", "active", "enabled", "rights"),
        ("connections", "total", "network", "sockets"),
    ]:
        transforms.append({"type": "lookup", "from": source, "key": "scope", "fields": ["scope"],
                           "values": [field], "as": [target], "default": "-"})
        transforms.append(formula(target + "Label", f"length(data('{raw}')) >= 10000 ? 'limit' : datum.instances > 1 ? 'ambiguous' : datum.{target}"))
    transforms.append({"type": "window", "ops": ["row_number"], "as": ["position"]})
    # Do not infer missing parents or PID uniqueness from a potentially partial inventory.
    limit = " || ".join(f"length(data('{n}')) >= 10000" for n in ("pstree", "pslist", "psscan", "psxview"))
    spec["signals"].append({"name": "inventoryLimit", "update": limit})
    transforms.insert(0, {"type": "filter", "expr": "!inventoryLimit"})
    marks = spec["marks"]
    status = marks[-2]["encode"]["update"]["text"]
    status["signal"] = ("inventoryLimit ? 'Process limit reached. Narrow filters or use CLI.' : "
                        + status["signal"])
    style = marks[-1]["encode"]["update"]
    style["fontSize"] = {"value": 13}
    style["text"]["signal"] = ("datum.key.pid + '  ' + datum.key.image + "
                               "'  | Network ' + datum.networkLabel + '  | User? ' + datum.userLabel + "
                               "'  | Enabled ' + datum.enabledLabel + '  | ' + datum.key.host + ' / ' + datum.key.case_id")
    style["text"]["signal"] = ("(datum.state == 'linked' || datum.state == 'root' ? '' : '[' + datum.state + '] ') + "
                               "(datum.instances > 1 ? '[PID reused] ' + datum.start + ' ' : '') + " + style["text"]["signal"])
    if tree:
        style["x"] = {"signal": "min(12,datum.depth)*18"}
        style["text"]["signal"] = "(datum.depth ? '\\u2514\\u2500 ' : '') + " + style["text"]["signal"]
        style["limit"] = {"signal": "max(1,width - min(12,datum.depth)*18)"}
    style["tooltip"]["signal"] = ("{Process:datum.key.image, PID:datum.key.pid, Case:datum.key.case_id, "
                                   "Host:datum.key.host, PossibleUser:datum.userLabel, "
                                   "EnabledPrivileges:datum.enabledLabel, NetworkRows:datum.networkLabel"
                                   + (", Start:datum.start, ParentStatus:datum.state, "
                                      "PPID:datum._source['process.parent.pid']" if tree else "") + "}")
    marks.append({"name": "orphanToggle", "type": "text", "encode": {"update": {
        "x": {"signal": "width - 5"}, "y": {"value": 20}, "align": {"value": "right"},
        "text": {"signal": "orphans ? 'Show all' : 'Orphans only'"},
        "cursor": {"value": "pointer"}, "fill": {"value": "#0086bb"}, "fontSize": {"value": 14}}}})
    return spec
