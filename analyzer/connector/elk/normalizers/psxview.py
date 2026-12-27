"""Normalize process visibility across enumeration methods."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel

from analyzer.core.time import parse_vol3_time
from analyzer.connector.elk.normalizers.base import Normalizer
from analyzer.connector.elk.normalizers.registry import REGISTRY


class PsxViewEntry(BaseModel):
    exit_time: Optional[datetime] = None
    name: str
    offset_virtual: int
    pid: int
    csrss: bool
    pslist: bool
    psscan: bool
    thrdscan: bool


class PsxViewNormalizer(Normalizer):
    plugin_name = "psxview"
    ecs_mapping = {
        "pid":       "process.pid",
        "name":      "process.name",
        "exit_time": "process.end",
    }
    # Preserve Volatility visibility flags.

    def parse_entry(self, raw):
        return PsxViewEntry(
            exit_time=parse_vol3_time(raw.get("Exit Time")),
            name=raw["Name"],
            offset_virtual=raw["Offset(Virtual)"],
            pid=raw["PID"],
            csrss=raw["csrss"],
            pslist=raw["pslist"],
            psscan=raw["psscan"],
            thrdscan=raw["thrdscan"],
        )


REGISTRY.register(PsxViewNormalizer())
