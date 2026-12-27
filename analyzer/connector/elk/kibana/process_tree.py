"""Scoped Vega data sources shared by the process tree and PID selector."""
from .process_picker import picker_layout


def formula(field, expression):
    return {"type": "formula", "as": field, "expr": expression}


def process_spec(tree=False):
    from analyzer.entities import BLOCK

    spec = picker_layout()
    order = "memdfir.ordinal" if tree else "process.pid"
    hits = {"name": "sightings", "url": {
        "%context%": True, "%timefield%": "@timestamp", "index": "memory-dfir-entities",
        "body": {"size": BLOCK + 1, "track_total_hits": False,
                 "sort": ["memdfir.ordinal", "process.entity_id"],
                 "post_filter": {"term": {"event.dataset": "memdfir.entity"}}}},
        "format": {"property": "hits.hits"}}
    transforms = [
        {"type": "window", "ops": ["row_number"], "as": ["rank"]},
        {"type": "filter", "expr": f"datum.rank <= {BLOCK}"},
        formula("key", "{case_id:datum._source['case.id'], host:datum._source['host.id'], "
                "pid:datum._source['process.pid'], image:datum._source['process.name']}"),
        formula("start", "datum._source['process.start']"),
        formula("state", "datum._source['memdfir.parent_state']"),
        formula("depth", "datum._source['memdfir.depth']" if tree else "0"),
        formula("instances", "datum._source['memdfir.reused'] ? 2 : 1"),
        formula("order", f"datum._source['{order}']"),
        {"type": "collect", "sort": {"field": ["key.case_id", "key.host", "order", "start"]}},
    ]
    rows = {"name": "rows", "source": "sightings", "transform": transforms}
    spec["data"] = [hits, rows, *spec["data"]]
    spec["signals"].append({"name": "orphans", "value": False, "on": [
        {"events": "@orphanToggle:click", "update": "!orphans"}]})
    spec["signals"][0]["on"].append({"events": "@orphanToggle:click", "update": "0"})
    transforms.append({"type": "filter", "expr": "!orphans || datum.state == 'orphan'"})

    for target, field in (("user", "possible_user"), ("enabled", "enabled"), ("network", "network")):
        value = f"datum._source['memdfir.{field}']"
        transforms.append(formula(target + "Label", f"isValid({value}) ? {value} : "
                                  "datum.instances > 1 ? 'ambiguous' : '-'"))
    transforms.append({"type": "window", "ops": ["row_number"], "as": ["position"]})
    marks = spec["marks"]
    status = marks[-2]["encode"]["update"]["text"]
    # Seek after the last displayed tuple, including ties across collections.
    # The first branch keeps the original evidence panels in scope.
    spec["signals"].extend([
        {"name": "hasMore", "update": f"length(data('sightings')) > {BLOCK}"},
        {"name": "boundary", "update": f"hasMore ? data('sightings')[{BLOCK - 1}]._source : null"},
        {"name": "advance", "on": [{"events": "@nextBlock:click", "update": (
            "boundary ? kibanaAddFilter({bool:{minimum_should_match:1,should:["
            "{bool:{must_not:[{exists:{field:'memdfir.ordinal'}}]}},"
            "{range:{'memdfir.ordinal':{gt:boundary['memdfir.ordinal']}}},"
            "{bool:{filter:[{term:{'memdfir.ordinal':boundary['memdfir.ordinal']}},"
            "{range:{'process.entity_id':{gt:boundary['process.entity_id']}}}]}}"
            "]}},'memory-dfir-all','After process ' + (boundary['memdfir.ordinal']+1)) : null")}]},
    ])
    status["signal"] = "(hasMore ? 'Partial | ' : '') + (" + status["signal"] + ")"
    style = marks[-1]["encode"]["update"]
    style["fontSize"] = {"value": 13}
    style["text"]["signal"] = ("datum.key.pid + '  ' + datum.key.image + "
                               "'  | Network '  + (datum.instances > 1 && isNumber(datum.networkLabel) ? '~' : '') + "
                               "datum.networkLabel + '  | User? ' + datum.userLabel + "
                               "'  | Enabled ' + datum.enabledLabel + '  | ' + datum.key.host + ' / ' + datum.key.case_id")
    style["text"]["signal"] = ("(datum.state == 'linked' || datum.state == 'root' ? '' : '[' + datum.state + '] ') + "
                               "(datum.instances > 1 ? '[PID reused] ' + datum.start + ' ' : '') + " + style["text"]["signal"])
    if tree:
        style["x"] = {"signal": "min(12,datum.depth)*18"}
        style["text"]["signal"] = "(datum.depth ? '\\u2514\\u2500 ' : '') + " + style["text"]["signal"]
        style["limit"] = {"signal": "max(1,width - min(12,datum.depth)*18)"}
    style["tooltip"]["signal"] = ("{Process:datum.key.image, PID:datum.key.pid, Case:datum.key.case_id, "
                                   "DLLs:datum._source['memdfir.dlls'], Handles:datum._source['memdfir.handles'], "
                                   "Block:datum._source['memdfir.block'], Blocks:datum._source['memdfir.blocks'], Collection:datum._source['memdfir.collection'], "
                                   "Host:datum.key.host, PossibleUser:datum.userLabel, "
                                   "EnabledPrivileges:datum.enabledLabel, NetworkRows:datum.networkLabel"
                                   + (", Start:datum.start, ParentStatus:datum.state, "
                                      "PPID:datum._source['process.parent.pid']" if tree else "") + "}")
    marks.append({"name": "orphanToggle", "type": "text", "encode": {"update": {
        "x": {"signal": "width - 5"}, "y": {"value": 20}, "align": {"value": "right"},
        "text": {"signal": "orphans ? 'Show all' : 'Orphans only'"},
        "cursor": {"value": "pointer"}, "fill": {"value": "#0086bb"}, "fontSize": {"value": 14}}}})
    marks.append({"name": "nextBlock", "type": "text", "encode": {"update": {
        "x": {"signal": "width - 125"}, "y": {"value": 20}, "align": {"value": "right"},
        "text": {"signal": "hasMore ? 'Next block >' : ''"},
        "cursor": {"value": "pointer"}, "fill": {"value": "#0086bb"}, "fontSize": {"value": 14}}}})
    return spec
