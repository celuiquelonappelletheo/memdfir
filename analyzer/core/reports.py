"""Per-connector operation reports persisted as JSON.

Every connector operation (ingest, cleanup, setup_views, status) produces a
structured report written to:
  output/connectors/<connector_name>/reports/<action>_<YYYYMMDD-HHMMSS>.json

Use cases: audit, debugging, partial retry, monitoring.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def write_connector_report(
    output_dir: Path | str,
    connector_name: str,
    action: str,
    result: dict[str, Any],
    case_id: str = "",
    host_id: str = "",
) -> Path:
    """Write a timestamped JSON report under output/connectors/<name>/reports/.

    Args:
        output_dir : root output directory of the project.
        connector_name : connector identifier (e.g. "elk").
        action : operation name (e.g. "ingest", "cleanup").
        result : action-specific result dict.
        case_id / host_id : investigation context.

    Returns:
        Path of the written file.
    """
    output_dir = Path(output_dir)
    reports_dir = output_dir / "connectors" / connector_name / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    ts_now = datetime.now(timezone.utc)
    ts_iso = ts_now.isoformat()
    ts_file = ts_now.strftime("%Y%m%d-%H%M%S")

    report = {
        "_meta": {
            "connector":  connector_name,
            "action":     action,
            "timestamp":  ts_iso,
            "case_id":    case_id,
            "host_id":    host_id,
            "schema_version": 1,
        },
        "result": result,
    }
    path = reports_dir / f"{action}_{ts_file}.json"
    path.write_text(json.dumps(report, indent=2, default=str, ensure_ascii=False),
                    encoding="utf-8")
    return path
