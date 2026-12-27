"""Build ECS documents while preserving plugin-specific fields."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel

from analyzer.core.context import NormalizationContext


def build_ecs_doc(
    plugin_name: str,
    entry: BaseModel,
    ctx: NormalizationContext,
    timestamp: Optional[datetime] = None,
    event_kind: str = "event",
    event_module: str = "volatility",
    ecs_mapping: Optional[dict[str, str]] = None,
    ecs_extras: Optional[dict[str, Any]] = None,
    children: Optional[list] = None,
) -> dict[str, Any]:
    """Promote mapped fields and retain source data under the Volatility namespace."""
    doc: dict[str, Any] = {
        "event.module":  event_module,
        "event.dataset": f"{event_module}.{plugin_name}",
        "event.kind":    event_kind,
        "case.id":       ctx.case_id,
        "host.id":       ctx.host_id,
    }

    ts = timestamp or ctx.dump_time
    if ts is not None:
        doc["@timestamp"] = ts.isoformat()

    entry_dict = entry.model_dump(mode="json")

    # Promote mapped ECS fields.
    if ecs_mapping:
        for field_name, ecs_path in ecs_mapping.items():
            if field_name in entry_dict and entry_dict[field_name] is not None:
                doc[ecs_path] = entry_dict[field_name]

    # Add derived fields.
    if ecs_extras:
        for k, v in ecs_extras.items():
            if v is not None:
                doc[k] = v

    # Keep original fields under the plugin namespace.
    namespace = f"{event_module}.{plugin_name}"
    for k, v in entry_dict.items():
        doc[f"{namespace}.{k}"] = v

    # Serialize children as JSON to avoid mapping conflicts.
    if children is not None:
        doc[f"{namespace}.children_count"] = len(children)
        doc[f"{namespace}.children"] = json.dumps(
            children, default=str, ensure_ascii=False
        )

    return doc
