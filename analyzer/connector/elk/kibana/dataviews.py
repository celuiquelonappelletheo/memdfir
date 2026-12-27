"""Define project-wide and category-specific Kibana data views."""
from __future__ import annotations

from typing import Optional

from analyzer.connector.elk.kibana.base import KibanaError
from analyzer.connector.elk.kibana.client import KibanaClient


# (name, index_pattern, time_field)
# Separate index patterns with commas.
DEFAULT_DATA_VIEWS = [
    # Global views
    ("memory-dfir-all",         "memory-dfir-*",                                              "@timestamp"),
    ("memory-dfir-alerts",      "memory-dfir-alerts-*",                                       "@timestamp"),

    # Category views combine normalized events and alerts.
    ("memory-dfir-system",      "memory-dfir-system,memory-dfir-alerts-system",               "@timestamp"),
    ("memory-dfir-process",     "memory-dfir-process,memory-dfir-alerts-process",             "@timestamp"),
    ("memory-dfir-injection",   "memory-dfir-injection,memory-dfir-alerts-injection",         "@timestamp"),
    ("memory-dfir-network",     "memory-dfir-network,memory-dfir-alerts-network",             "@timestamp"),
    ("memory-dfir-persistence", "memory-dfir-persistence,memory-dfir-alerts-persistence",     "@timestamp"),
    ("memory-dfir-kernel",      "memory-dfir-kernel,memory-dfir-alerts-kernel",               "@timestamp"),
    ("memory-dfir-credentials", "memory-dfir-credentials,memory-dfir-alerts-credentials",     "@timestamp"),
    ("memory-dfir-filesystem",  "memory-dfir-filesystem,memory-dfir-alerts-filesystem",       "@timestamp"),
]


def ensure_data_views(
    client: KibanaClient,
    items: Optional[list[tuple[str, str, str]]] = None,
    recreate: bool = False,
) -> dict[str, list]:
    """Create data views or recreate existing ones when requested."""
    items = items or DEFAULT_DATA_VIEWS
    result: dict[str, list] = {"created": [], "existed": [], "errors": []}

    existing = {dv.get("name"): dv for dv in client.list_data_views()}

    for name, title, time_field in items:
        try:
            if name in existing and not recreate:
                result["existed"].append(name)
                continue
            if name in existing and recreate:
                if existing[name].get("id") != name:
                    result["errors"].append((name, "Refusing to replace a different data view"))
                    continue
                client.delete_data_view(name)
            client.create_data_view(title=title, name=name, time_field=time_field, id=name)
            result["created"].append(name)
        except KibanaError as e:
            result["errors"].append((name, str(e)))
    return result
