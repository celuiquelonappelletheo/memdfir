"""Vendor-neutral output format for detector findings.

A finding is a structural dict with no reference to a specific backend
schema. Backend connectors are responsible for transforming it into their
target representation at ingest time.

Layout:
  {
    "_meta": {
      "detector":  "<name>",
      "category":  "<category>",
      "case_id":   "<id>",
      "host_id":   "<id>",
      "timestamp": "<ISO 8601>",
      "kind":      "alert"
    },
    "score":          <int>,
    "risk":           "Low | Medium | High | Critical",
    "indicator":      "<short label>",
    "indicator_type": "<indicator category>",
    "rationale":      ["<reason 1>", "..."],
    "matched_rules":  ["<rule_id 1>", "..."],
    "flags":          "<inline flag string>",
    "evidence":       { ... free-form forensic fields ... },
    "mitre": {
      "techniques":      ["T1055"],
      "technique_names": ["Process Injection"]
    }
  }
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from analyzer.core.context import NormalizationContext


@dataclass
class Finding:
    """Dataclass representing a detector finding in the neutral output format."""

    detector:        str
    category:        str
    score:           int
    risk:            str
    indicator:       str
    indicator_type:  str
    rationale:       list[str]            = field(default_factory=list)
    matched_rules:   list[str]            = field(default_factory=list)
    flags:           str                  = ""
    evidence:        dict[str, Any]       = field(default_factory=dict)
    mitre_ids:       list[str]            = field(default_factory=list)
    mitre_names:     list[str]            = field(default_factory=list)
    timestamp:       Optional[str]        = None

    def to_dict(self, ctx: NormalizationContext) -> dict[str, Any]:
        """Serialise the finding into the neutral dict format."""
        ts = self.timestamp
        if ts is None and ctx.dump_time is not None:
            ts = ctx.dump_time.isoformat()
        return {
            "_meta": {
                "detector":  self.detector,
                "category":  self.category,
                "case_id":   ctx.case_id,
                "host_id":   ctx.host_id,
                "timestamp": ts,
                "kind":      "alert",
            },
            "score":           self.score,
            "risk":            self.risk,
            "indicator":       self.indicator,
            "indicator_type":  self.indicator_type,
            "rationale":       self.rationale,
            "matched_rules":   self.matched_rules,
            "flags":           self.flags,
            "evidence":        self.evidence,
            "mitre": {
                "techniques":      self.mitre_ids,
                "technique_names": self.mitre_names,
            },
        }


def risk_from_score(score: int,
                    critical: int = 12, high: int = 8, medium: int = 4) -> str:
    """Map a numeric score to a risk label."""
    if score >= critical: return "Critical"
    if score >= high:     return "High"
    if score >= medium:   return "Medium"
    return "Low"
