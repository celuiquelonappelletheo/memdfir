"""Kibana Vega process selector. No external requests or generated URLs."""


def picker_spec():
    # Keep case and host in the same bucket as PID. Separately chosen filters
    # could silently match processes belonging to other investigations.
    fields = {"case_id": "case.id", "host": "host.id", "pid": "process.pid",
              "image": "process.name"}
    buckets = [{key: {"terms": {"field": field}}} for key, field in fields.items()]
    query = {
        "size": 0,
        "aggs": {"processes": {"composite": {"size": 1000, "sources": buckets}}},
    }
    selection = (
        "kibanaAddFilter({bool: {filter: ["
        "{term: {'case.id': selected.case_id}}, {term: {'host.id': selected.host}}], "
        "should: [{term: {'process.pid': selected.pid}}, "
        "{term: {'raw.PID': toString(selected.pid)}}, "
        "{term: {'raw.Pid': toString(selected.pid)}}], minimum_should_match: 1}}, "
        "'memory-dfir-all', 'Process ' + selected.pid + ' on ' + selected.host + ' / ' + selected.case_id)"
    )
    controls = []
    for name, label, x in [("previous", "< Prev", 0), ("nextPage", "Next >", 80)]:
        controls.append({
            "name": name, "type": "text",
            "encode": {"enter": {"x": {"value": x}, "y": {"value": 20},
                                 "text": {"value": label}, "cursor": {"value": "pointer"},
                                 "fill": {"value": "#0086bb"}, "fontSize": {"value": 14}}}
        })
    return {
        "$schema": "https://vega.github.io/schema/vega/v5.json",
        "width": 780, "height": 290, "autosize": {"type": "fit-x", "contains": "padding"},
        "signals": [
            {"name": "page", "value": 0, "on": [
                {"events": "@previous:click", "update": "max(0, page - 1)"},
                {"events": "@nextPage:click",
                 "update": "(page + 1) * 10 < length(data('rows')) ? page + 1 : page"}]},
            {"name": "selected", "value": None,
             "on": [{"events": "@processRow:click", "update": "datum.key"}]},
            {"name": "applySelection", "on": [{"events": {"signal": "selected"},
                                               "update": "selected ? " + selection + " : null"}]},
        ],
        "data": [
            {"name": "rows",
             "url": {"%context%": True, "%timefield%": "@timestamp",
                     "index": "memory-dfir-process", "body": query},
             "format": {"property": "aggregations.processes.buckets"},
             "transform": [{"type": "window", "ops": ["row_number"], "as": ["position"]}]},
            {"name": "visible", "source": "rows", "transform": [
                {"type": "filter", "expr": "datum.position > page*10 && datum.position <= (page+1)*10"}]},
        ],
        "marks": [
            *controls,
            {"type": "text", "encode": {"update": {
                "x": {"value": 165}, "y": {"value": 20}, "fill": {"value": "#758399"},
                "text": {"signal": "length(data('rows')) ? 'Page ' + (page+1) + "
                                   "'  /  ' + ceil(length(data('rows'))/10) + "
                                   "(length(data('rows')) == 1000 ? '   Limit reached: narrow filters' : '') "
                                   ": 'No processes. Check case and time range.'"}}}},
            {"name": "processRow", "type": "text", "from": {"data": "visible"},
             "encode": {"update": {
                 "x": {"value": 0}, "y": {"signal": "48 + (datum.position - 1 - page*10)*24"},
                 "cursor": {"value": "pointer"}, "fontSize": {"value": 14},
                 "fill": {"value": "#0086bb"}, "limit": {"signal": "width"},
                 "text": {"signal": "'PID ' + datum.key.pid + '     ' + datum.key.image + "
                                    "'     |     ' + datum.key.host + '     |     ' + datum.key.case_id"},
                 "tooltip": {"signal": "datum.key"}}}},
        ],
    }
