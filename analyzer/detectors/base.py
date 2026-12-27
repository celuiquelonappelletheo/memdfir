"""ABC for detectors. Detectors consume raw Volatility 3 JSON and emit findings."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from analyzer.core.context import NormalizationContext


class Detector(ABC):
    """Base class for all detectors.

    Class attributes:
        name        unique identifier (e.g. "hive_orphan")
        description short description
        category    "process" | "injection" | "persistence" | "network" |
                    "credentials" | "kernel" | "filesystem" | "misc"
                    Determines the routing category used by backend connectors.
        inputs      Names of intermediate NDJSON sources (legacy, prefer raw_inputs).
        raw_inputs  Names of Volatility 3 raw plugins consumed from input/.

    Output: list of findings in the vendor-neutral format produced by
    analyzer.core.findings.Finding. Detector code must not reference any
    backend schema (ECS, KQL, CIM, ...). Backend-specific transformation
    happens inside each connector.
    """

    name:        ClassVar[str]
    description: ClassVar[str]      = ""
    category:    ClassVar[str]      = "misc"
    inputs:      ClassVar[list[str]] = []
    raw_inputs:  ClassVar[list[str]] = []

    @abstractmethod
    def run(
        self,
        docs:       dict[str, list[dict[str, Any]]],
        raw_inputs: dict[str, list[dict[str, Any]]],
        ctx:        NormalizationContext,
    ) -> list[dict[str, Any]]:
        """Run the detector. Returns a list of findings (neutral format)."""
