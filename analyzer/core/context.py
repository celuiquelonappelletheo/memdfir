"""Carry investigation metadata through the analysis pipeline."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass
class NormalizationContext:
    """Identify the case and host and provide a fallback capture timestamp."""
    case_id: str = "CASE-001"
    host_id: str = "unknown-host"
    dump_time: Optional[datetime] = None
