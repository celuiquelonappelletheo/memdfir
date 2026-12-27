"""Convert neutral findings to ECS at ingestion time."""
from __future__ import annotations

from typing import Any


def neutral_finding_to_ecs(neutral: dict[str, Any]) -> dict[str, Any]:
    """Build an ECS alert with evidence and ATT&CK metadata."""
    meta = neutral.get("_meta", {})
    detector = meta.get("detector", "unknown")
    category = meta.get("category", "misc")
    evidence = neutral.get("evidence", {}) or {}
    mitre = neutral.get("mitre", {}) or {}

    ecs: dict[str, Any] = {
        "event.module":   "memory_dfir",
        "event.dataset":  f"memory_dfir.{detector}",
        "event.kind":     "alert",
        "event.category": [_ecs_category(category)],
        "event.type":     ["indicator"],
        "case.id":        meta.get("case_id"),
        "host.id":        meta.get("host_id"),

        "memory_dfir.detector":       detector,
        "memory_dfir.category":       category,
        "memory_dfir.indicator":      neutral.get("indicator"),
        "memory_dfir.indicator_type": neutral.get("indicator_type"),
        "memory_dfir.score":          neutral.get("score"),
        "memory_dfir.risk":           neutral.get("risk"),
        "memory_dfir.rationale":      neutral.get("rationale"),
        "memory_dfir.matched_rules":  neutral.get("matched_rules"),
        "memory_dfir.flags":          neutral.get("flags"),
        "memory_dfir.source":         evidence.get("source"),

        "threat.technique.id":   mitre.get("techniques", []),
        "threat.technique.name": mitre.get("technique_names", []),
    }

    # @timestamp
    ts = meta.get("timestamp")
    if ts:
        ecs["@timestamp"] = ts

    # Promote evidence when ECS fields apply.
    if "pid" in evidence:           ecs["process.pid"]      = evidence["pid"]
    if "name" in evidence:          ecs["process.name"]     = evidence["name"]
    if "process_name" in evidence:  ecs["process.name"]     = evidence["process_name"]
    if "ppid" in evidence:          ecs["process.parent.pid"] = evidence["ppid"]
    if "path" in evidence:          ecs["process.executable"] = evidence["path"]
    if "local_ip" in evidence:      ecs["source.ip"]        = evidence["local_ip"]
    if "local_port" in evidence:    ecs["source.port"]      = evidence["local_port"]
    if "foreign_ip" in evidence:    ecs["destination.ip"]   = evidence["foreign_ip"]
    if "foreign_port" in evidence:  ecs["destination.port"] = evidence["foreign_port"]
    if "transport" in evidence:     ecs["network.transport"] = evidence["transport"]
    if "ip_type" in evidence:       ecs["network.type"]     = evidence["ip_type"]
    if "user_name" in evidence:     ecs["user.name"]        = evidence["user_name"]

    # Keep all evidence in the project namespace.
    for k, v in evidence.items():
        ecs[f"memory_dfir.evidence.{k}"] = v

    return ecs


_CATEGORY_TO_ECS = {
    "process":      "process",
    "injection":    "process",
    "persistence":  "configuration",
    "network":      "network",
    "credentials":  "authentication",
    "kernel":       "host",
    "filesystem":   "file",
}


def _ecs_category(category: str) -> str:
    """Translate a detector category into an ECS event category."""
    return _CATEGORY_TO_ECS.get(category, "host")
