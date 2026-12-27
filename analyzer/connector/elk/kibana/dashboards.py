"""Auto-deploy Kibana dashboards via the Saved Objects API.

Investigation and process pivot dashboards.

  KPI row (h=8) :
    - Critical alerts count (red big number)
    - High alerts count (yellow)
    - Total alerts (blue)
    - Distinct indicators (gray)

  Distribution row (h=15) :
    - Risk donut
    - Detector breakdown (horizontal bar)
    - MITRE techniques (horizontal bar)

  Detail row :
    - Top alerts saved search (h=18)
    - Process tree (h=30, autosized Vega)
"""
from __future__ import annotations

import json
import copy
from pathlib import Path
from typing import Any

from analyzer.connector.elk.kibana.client import KibanaClient
from analyzer.connector.elk.kibana.process_picker import picker_spec


ASSETS_DIR     = Path(__file__).parent / "assets"
DASHBOARDS_DIR = ASSETS_DIR / "dashboards"
DEFAULT_BUNDLE = DASHBOARDS_DIR / "investigation.ndjson"
PROJECT_ID_PREFIX = "md-"  # cleanup-by-prefix

ALERTS_INDEX  = "memory-dfir-alerts-*"
PROCESS_INDEX = "memory-dfir-process"

# Stable data-view ID (forced via dataviews.ensure_data_views)
ALERTS_DV_ID = "memory-dfir-alerts"


# === Vega-Lite specs (small, declarative) ===================================

def _agg_data(index: str, aggs: dict, prop: str = "aggregations") -> dict:
    return {
        "url": {
            "%context%": True, "%timefield%": "@timestamp",
            "index": index,
            "body": {"size": 0, "aggs": aggs},
        },
        "format": {"property": prop},
    }


def _kpi_spec(color: str, risk: str | None = None,
              total: bool = False, distinct: bool = False) -> dict:
    """Big-number metric tile (Vega-Lite text mark)."""
    if total:
        aggs = {"v": {"value_count": {"field": "memory_dfir.detector"}}}
        prop = "aggregations.v"
        text_field = "value"
    elif distinct:
        aggs = {"v": {"cardinality": {"field": "memory_dfir.indicator"}}}
        prop = "aggregations.v"
        text_field = "value"
    else:
        aggs = {"by_risk": {"terms": {"field": "memory_dfir.risk", "size": 10}}}
        prop = "aggregations.by_risk.buckets"
        text_field = "doc_count"

    spec = {
        "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
        "autosize": {"type": "fit", "contains": "padding"},
        "background": None,
        "padding": 0,
        "data": _agg_data(ALERTS_INDEX, aggs, prop=prop),
        "transform": ([{"filter": f"datum.key === '{risk}'"}] if risk else []),
        "mark": {"type": "text", "fontSize": 56, "fontWeight": "bold",
                 "align": "center", "baseline": "middle"},
        "encoding": {
            "text": {"field": text_field, "type": "quantitative"},
            "color": {"value": color},
        },
        "config": {"view": {"stroke": None}},
    }
    return spec


RISK_DONUT_SPEC = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "autosize": {"type": "fit", "contains": "padding"},
    "data": _agg_data(
        ALERTS_INDEX,
        {"by_risk": {"terms": {"field": "memory_dfir.risk", "size": 10}}},
        prop="aggregations.by_risk.buckets",
    ),
    "mark": {"type": "arc", "innerRadius": 60, "stroke": "#fff"},
    "encoding": {
        "theta": {"field": "doc_count", "type": "quantitative", "stack": True},
        "color": {
            "field": "key", "type": "nominal", "title": "Risk",
            "scale": {
                "domain": ["Critical", "High", "Medium", "Low"],
                "range":  ["#bd271e", "#fec514", "#01a982", "#7c8590"],
            },
            "legend": {"orient": "right"},
        },
        "tooltip": [
            {"field": "key",       "title": "Risk",  "type": "nominal"},
            {"field": "doc_count", "title": "Count", "type": "quantitative"},
        ],
    },
}

DETECTOR_BAR_SPEC = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "autosize": {"type": "fit", "contains": "padding"},
    "data": _agg_data(
        ALERTS_INDEX,
        {"by_det": {"terms": {"field": "memory_dfir.detector", "size": 20}}},
        prop="aggregations.by_det.buckets",
    ),
    "mark": {"type": "bar", "color": "#0077cc"},
    "encoding": {
        "y": {"field": "key", "type": "nominal", "sort": "-x", "title": "Detector"},
        "x": {"field": "doc_count", "type": "quantitative", "title": "Alerts"},
        "tooltip": [
            {"field": "key",       "title": "Detector"},
            {"field": "doc_count", "title": "Count"},
        ],
    },
}

MITRE_BAR_SPEC = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "autosize": {"type": "fit", "contains": "padding"},
    "data": _agg_data(
        ALERTS_INDEX,
        {"by_t": {"terms": {"field": "threat.technique.id", "size": 25}}},
        prop="aggregations.by_t.buckets",
    ),
    "mark": {"type": "bar", "color": "#d36086"},
    "encoding": {
        "y": {"field": "key", "type": "nominal", "sort": "-x", "title": "MITRE technique"},
        "x": {"field": "doc_count", "type": "quantitative", "title": "Alerts"},
        "tooltip": [
            {"field": "key",       "title": "Technique"},
            {"field": "doc_count", "title": "Count"},
        ],
    },
}


CATEGORY_STACKED_SPEC = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "autosize": {"type": "fit", "contains": "padding"},
    "data": {
        "url": {
            "%context%": True, "%timefield%": "@timestamp",
            "index": ALERTS_INDEX,
            "body": {
                "size": 0,
                "aggs": {
                    "by_cat": {
                        "terms": {"field": "memory_dfir.category", "size": 20},
                        "aggs": {
                            "by_risk": {
                                "terms": {"field": "memory_dfir.risk", "size": 10},
                            },
                        },
                    },
                },
            },
        },
        "format": {"property": "aggregations.by_cat.buckets"},
    },
    "transform": [
        {"flatten": ["by_risk.buckets"], "as": ["risk_bucket"]},
        {"calculate": "datum.risk_bucket.key",       "as": "risk"},
        {"calculate": "datum.risk_bucket.doc_count", "as": "count"},
    ],
    "mark": {"type": "bar", "stroke": "#fff", "strokeWidth": 1},
    "encoding": {
        "y": {"field": "key", "type": "nominal", "sort": "-x", "title": "Category"},
        "x": {"field": "count", "type": "quantitative", "title": "Alerts",
              "stack": "zero"},
        "color": {
            "field": "risk", "type": "nominal", "title": "Risk",
            "scale": {
                "domain": ["Critical", "High", "Medium", "Low"],
                "range":  ["#bd271e", "#fec514", "#01a982", "#7c8590"],
            },
            "legend": {"orient": "right"},
        },
        "tooltip": [
            {"field": "key",   "title": "Category"},
            {"field": "risk",  "title": "Risk"},
            {"field": "count", "title": "Count"},
        ],
    },
}


# === Process tree: dashboard-friendly Vega spec (built inline) =============
#
# The original assets/pstree_vega.json uses fixed width/height + UI signal
# bindings (checkbox/radio/select). Those bindings render fine in standalone
# Vega visualizations but break when embedded as a dashboard panel because
# Kibana doesn't expose the binding controls and the `size: [signal:height,
# signal:width-250]` reference yields undefined values at first render.
#
# This builder produces a fixed-size spec (1500x900) with no UI controls,
# which Kibana scales down via autosize:fit-x to the panel container.

def _pstree_dashboard_spec() -> dict:
    return {
        "$schema": "https://vega.github.io/schema/vega/v5.json",
        "description": "Memory DFIR - process tree reconstruction (dashboard-friendly)",
        "width": 1500,
        "height": 900,
        "padding": 5,
        "autosize": {"type": "fit-x", "contains": "padding"},

        "data": [
            {
                "name": "raw",
                "url": {
                    "%context%": True,
                    "%timefield%": "@timestamp",
                    "index": PROCESS_INDEX,
                    "body": {
                        "size": 10000,
                        "_source": [
                            "process.pid", "process.name",
                            "process.entity_id", "process.parent.entity_id",
                            "process.executable", "process.command_line",
                            "volatility.pstree.depth",
                            "volatility.pstree.tree_path",
                            "host.id", "case.id",
                        ],
                        "query": {
                            "bool": {
                                "filter": [
                                    {"term": {"event.dataset": "volatility.pstree"}}
                                ]
                            }
                        },
                    },
                },
                "format": {"property": "hits.hits"},
                "transform": [
                    {"type": "formula", "as": "id",
                     "expr": "datum._source['process.entity_id']"},
                    {"type": "formula", "as": "parent",
                     "expr": "datum._source['process.parent.entity_id']"},
                    {"type": "formula", "as": "name",
                     "expr": "datum._source['process.name']"},
                    {"type": "formula", "as": "pid",
                     "expr": "datum._source['process.pid']"},
                    {"type": "formula", "as": "path",
                     "expr": "datum._source['process.executable']"},
                    {"type": "formula", "as": "cmd",
                     "expr": "datum._source['process.command_line']"},
                    {"type": "formula", "as": "treepath",
                     "expr": "datum._source['volatility.pstree.tree_path']"},
                    # Drop orphans whose parent is not present in the dataset.
                    {"type": "filter", "expr": "datum.id != null"},
                ],
            },
            {
                "name": "tree",
                "source": "raw",
                "transform": [
                    {"type": "stratify", "key": "id", "parentKey": "parent"},
                    {"type": "tree",
                     "method": "tidy",
                     "size": [900, 1250],
                     "as": ["y", "x", "depth", "children"]},
                ],
            },
            {
                "name": "links",
                "source": "tree",
                "transform": [
                    {"type": "treelinks"},
                    {"type": "linkpath",
                     "orient": "horizontal",
                     "shape": "diagonal"},
                ],
            },
        ],

        "scales": [
            {
                "name": "color",
                "type": "ordinal",
                "domain": {"data": "tree", "field": "depth"},
                "range": {"scheme": "category10"},
            }
        ],

        "marks": [
            {"type": "path", "from": {"data": "links"},
             "encode": {"update": {
                 "path": {"field": "path"},
                 "stroke": {"value": "#cccccc"},
                 "strokeWidth": {"value": 1.2},
             }}},
            {"type": "symbol", "from": {"data": "tree"},
             "encode": {
                 "enter": {"size": {"value": 110}, "stroke": {"value": "#222"}},
                 "update": {
                     "x": {"field": "x"}, "y": {"field": "y"},
                     "fill": {"scale": "color", "field": "depth"},
                     "tooltip": {
                         "signal": "{title: datum.name, PID: datum.pid, "
                                    "Path: datum.path, Cmd: datum.cmd, "
                                    "TreePath: datum.treepath}"
                     },
                 },
             }},
            {"type": "text", "from": {"data": "tree"},
             "encode": {
                 "enter": {
                     "text": {"signal": "datum.name + ' (' + datum.pid + ')'"},
                     "fontSize": {"value": 10},
                     "baseline": {"value": "middle"},
                 },
                 "update": {
                     "x": {"field": "x"}, "y": {"field": "y"},
                     "dx": {"signal": "datum.children ? -10 : 10"},
                     "align": {"signal": "datum.children ? 'right' : 'left'"},
                     "fill": {"value": "#111"},
                 },
             }},
        ],
    }


def _read_pstree_spec_dashboard_friendly() -> dict:
    """Backwards-compat alias kept for tests."""
    return _pstree_dashboard_spec()


# === Saved-object builders ==================================================

def _vega_viz(obj_id: str, title: str, spec: dict, description: str = "") -> dict:
    vis_state = {
        "title": title,
        "type": "vega",
        "aggs": [],
        "params": {"spec": json.dumps(spec, ensure_ascii=False)},
    }
    return {
        "type": "visualization",
        "id": obj_id,
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state, ensure_ascii=False),
            "uiStateJSON": "{}",
            "description": description,
            "version": 1,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query": {"query": "", "language": "kuery"},
                    "filter": [],
                }),
            },
        },
        "references": [],
    }


def _saved_search(obj_id: str, title: str, dv_id: str,
                   columns: list[str], sort: list[list[str]],
                   description: str = "",
                   kql_query: str = "") -> dict:
    return {
        "type": "search",
        "id": obj_id,
        "attributes": {
            "title": title,
            "description": description,
            "hits": 0,
            "columns": columns,
            "sort": sort,
            "version": 1,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query": {"query": kql_query, "language": "kuery"},
                    "filter": [],
                    "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                }),
            },
        },
        "references": [{
            "type": "index-pattern", "id": dv_id,
            "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
        }],
    }


def _dashboard(obj_id: str, title: str, description: str,
                panels: list[dict]) -> dict:
    panels_json: list[dict] = []
    references: list[dict] = []
    for i, p in enumerate(panels, start=1):
        idx = str(i)
        panel_type = p.get("type", "visualization")
        panels_json.append({
            "type": panel_type,
            "gridData": {"x": p["x"], "y": p["y"], "w": p["w"], "h": p["h"], "i": idx},
            "panelIndex": idx,
            "embeddableConfig": {"enhancements": {}},
            "panelRefName": f"panel_{idx}",
            **({"title": p["title"]} if "title" in p else {}),
        })
        references.append({
            "type": panel_type,
            "id": p["ref_id"],
            "name": f"panel_{idx}",
        })

    return {
        "type": "dashboard",
        "id": obj_id,
        "attributes": {
            "title": title,
            "hits": 0,
            "description": description,
            "panelsJSON": json.dumps(panels_json, ensure_ascii=False),
            "optionsJSON": json.dumps({
                "useMargins": True, "syncColors": False,
                "syncCursor": True, "syncTooltips": False,
                "hidePanelTitles": False,
            }),
            "version": 1,
            "timeRestore": False,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query": {"query": "", "language": "kuery"},
                    "filter": [],
                }),
            },
        },
        "references": references,
    }


# === Bundle ================================================================

CATEGORIES = ["process", "injection", "network", "persistence"]


def build_investigation_bundle() -> list[dict]:
    """Build the saved objects for the Investigation dashboard."""
    pstree_spec = _read_pstree_spec_dashboard_friendly()

    objs: list[dict] = [
        # === KPI tiles ===
        _vega_viz("md-viz-kpi-critical", "Critical alerts",
                  _kpi_spec("#bd271e", risk="Critical"),
                  "Number of Critical-risk alerts."),
        _vega_viz("md-viz-kpi-high", "High alerts",
                  _kpi_spec("#fec514", risk="High"),
                  "Number of High-risk alerts."),
        _vega_viz("md-viz-kpi-total", "Total alerts",
                  _kpi_spec("#0077cc", total=True),
                  "Total number of alerts."),
        _vega_viz("md-viz-kpi-distinct", "Distinct indicators",
                  _kpi_spec("#7c8590", distinct=True),
                  "Cardinality of distinct indicators."),

        # === Distribution row ===
        _vega_viz("md-viz-risk-donut", "Alerts by risk",
                  RISK_DONUT_SPEC,
                  "Donut chart of alerts grouped by risk level."),
        _vega_viz("md-viz-category-stacked", "Alerts by category (stacked by risk)",
                  CATEGORY_STACKED_SPEC,
                  "Alerts per category, stacked by risk level."),
        _vega_viz("md-viz-mitre-bar", "MITRE techniques",
                  MITRE_BAR_SPEC,
                  "Distribution of MITRE ATT&CK techniques observed in alerts."),

        # === Cross-category detail table ===
        _saved_search("md-search-top-alerts", "Top alerts (sorted by score)",
                      dv_id=ALERTS_DV_ID,
                      columns=[
                          "memory_dfir.risk",
                          "memory_dfir.score",
                          "memory_dfir.category",
                          "memory_dfir.detector",
                          "memory_dfir.indicator",
                          "memory_dfir.rationale",
                      ],
                      sort=[["memory_dfir.score", "desc"]],
                      description="Top alerts sorted by score (highest first)."),

        # === Process tree (full width) ===
        _vega_viz("md-viz-pstree", "Process tree",
                  pstree_spec,
                  "Process tree reconstruction from windows.pstree."),
    ]

    # === Per-category drilldown saved searches (2x2 grid) ===
    for cat in CATEGORIES:
        objs.append(_saved_search(
            f"md-search-{cat}", f"Alerts â€” {cat}",
            dv_id=ALERTS_DV_ID,
            columns=[
                "memory_dfir.risk",
                "memory_dfir.score",
                "memory_dfir.detector",
                "memory_dfir.indicator",
            ],
            sort=[["memory_dfir.score", "desc"]],
            description=f"All alerts in the '{cat}' category.",
            kql_query=f'memory_dfir.category : "{cat}"',
        ))

    # === Dashboard layout (48-col grid) ===
    panels = [
        # Row 0 (h=8): 4 KPI tiles
        {"type": "visualization", "ref_id": "md-viz-kpi-critical",
         "x": 0,  "y": 0, "w": 12, "h": 8, "title": "Critical"},
        {"type": "visualization", "ref_id": "md-viz-kpi-high",
         "x": 12, "y": 0, "w": 12, "h": 8, "title": "High"},
        {"type": "visualization", "ref_id": "md-viz-kpi-total",
         "x": 24, "y": 0, "w": 12, "h": 8, "title": "Total"},
        {"type": "visualization", "ref_id": "md-viz-kpi-distinct",
         "x": 36, "y": 0, "w": 12, "h": 8, "title": "Distinct indicators"},

        # Row 1 (h=15): risk donut + category stacked + MITRE bar
        {"type": "visualization", "ref_id": "md-viz-risk-donut",
         "x": 0,  "y": 8, "w": 16, "h": 15, "title": "Alerts by risk"},
        {"type": "visualization", "ref_id": "md-viz-category-stacked",
         "x": 16, "y": 8, "w": 16, "h": 15, "title": "Alerts by category (stacked by risk)"},
        {"type": "visualization", "ref_id": "md-viz-mitre-bar",
         "x": 32, "y": 8, "w": 16, "h": 15, "title": "MITRE techniques"},

        # Row 2 (h=18): full-width top-alerts saved search
        {"type": "search", "ref_id": "md-search-top-alerts",
         "x": 0,  "y": 23, "w": 48, "h": 18, "title": "Top alerts (sorted by score)"},

        # Row 3 (h=16): 2x2 grid of per-category saved searches
        {"type": "search", "ref_id": "md-search-process",
         "x": 0,  "y": 41, "w": 24, "h": 16, "title": "Process alerts"},
        {"type": "search", "ref_id": "md-search-injection",
         "x": 24, "y": 41, "w": 24, "h": 16, "title": "Injection alerts"},
        {"type": "search", "ref_id": "md-search-network",
         "x": 0,  "y": 57, "w": 24, "h": 16, "title": "Network alerts"},
        {"type": "search", "ref_id": "md-search-persistence",
         "x": 24, "y": 57, "w": 24, "h": 16, "title": "Persistence alerts"},

        # Row 4 (h=30): full-width process tree
        {"type": "visualization", "ref_id": "md-viz-pstree",
         "x": 0,  "y": 73, "w": 48, "h": 30, "title": "Process tree"},
    ]

    objs.append(_dashboard(
        "md-dashboard-investigation",
        "Memory DFIR â€” Investigation",
        "Triage dashboard: KPIs, risk/category/MITRE distributions, "
        "top alerts cross-category + per-category drilldowns, process tree.",
        panels=panels,
    ))
    # All panels share one data view so a single KQL filter scopes the evidence.
    picker_id = "md-viz-process-picker"
    objs.append(_vega_viz(picker_id, "Select a process", picker_spec(),
                          "Filter all panels by case, host and PID. Remove the filter to switch."))
    panels = [{"type": "visualization", "ref_id": picker_id, "x": 0, "y": 0, "w": 48, "h": 16,
               "title": "Select a PID | Remove the process filter to switch"}]
    for key, title, query, fields in [
        ("findings", "Detector findings", "memory_dfir.detector: *",
         ["memory_dfir.detector", "memory_dfir.score", "memory_dfir.indicator"]),
        ("process", "Process and parent", "process.pid: * and not memory_dfir.detector: *",
         ["process.name", "process.parent.pid", "process.executable"]),
        ("plugins", "Volatility evidence", "raw.PID: * or raw.Pid: *",
         ["raw.PID", "raw.Pid", "raw.Process", "raw.Name", "raw.Path", "raw.MappedPath",
          "raw.ForeignAddr", "raw.ForeignPort"]),
    ]:
        search_id = "md-search-pivot-" + key
        objs.append(_saved_search(search_id, "PID pivot - " + title, "memory-dfir-all",
                                  ["case.id", "host.id", "event.dataset", "process.pid", *fields],
                                  [["@timestamp", "desc"]], kql_query=query))
        panels.append({"type": "search", "ref_id": search_id, "x": 0, "y": len(panels) * 16,
                       "w": 48, "h": 16, "title": title})
    objs.append(_dashboard("md-dashboard-process-pivot", "Memory DFIR - Process pivot",
                           "Select a process or paste KQL from memdfir. Verify the time range.",
                           panels=panels))
    return objs


def write_bundle(path: Path = DEFAULT_BUNDLE) -> Path:
    """Generate the NDJSON file from the in-memory bundle."""
    objs = build_investigation_bundle()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for obj in objs:
            f.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
            f.write("\n")
    return path


# === Import / cleanup =======================================================

def import_bundle(client: KibanaClient, bundle_path: Path = DEFAULT_BUNDLE,
                  overwrite: bool = True) -> dict[str, Any]:
    """Push the NDJSON bundle to Kibana (regenerate if missing)."""
    if not bundle_path.exists():
        write_bundle(bundle_path)
    return client.import_saved_objects(bundle_path.read_bytes(), overwrite=overwrite)


def project_objects(client: KibanaClient) -> list[tuple[str, str]]:
    """Only bundled object IDs and types are eligible for removal."""
    bundle = [json.loads(line) for line in DEFAULT_BUNDLE.read_text("utf-8").splitlines() if line]
    expected = {(obj["type"], obj["id"]) for obj in bundle}
    objects = client.find_saved_objects(types=sorted({kind for kind, _ in expected}))
    return sorted(expected.intersection((obj.get("type"), obj.get("id")) for obj in objects))
