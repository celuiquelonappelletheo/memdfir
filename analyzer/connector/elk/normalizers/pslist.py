"""Map Windows process list records to ECS."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel

from analyzer.core.context import NormalizationContext
from analyzer.core.time import parse_vol3_time
from analyzer.connector.elk.normalizers.base import Normalizer
from analyzer.connector.elk.normalizers.registry import REGISTRY


class PsListEntry(BaseModel):
    create_time: datetime
    exit_time: Optional[datetime] = None
    file_output: str
    handles: Optional[int] = None
    image_file_name: str
    offset_virtual: int
    pid: int
    ppid: int
    session_id: Optional[int] = None
    threads: int
    wow64: bool


class PsListNormalizer(Normalizer):
    plugin_name = "pslist"
    ecs_mapping = {
        "pid":             "process.pid",
        "ppid":            "process.parent.pid",
        "image_file_name": "process.name",
        "create_time":     "process.start",
        "exit_time":       "process.end",
        "threads":         "process.thread.count",
    }

    def parse_entry(self, raw):
        return PsListEntry(
            create_time=parse_vol3_time(raw["CreateTime"]),
            exit_time=parse_vol3_time(raw.get("ExitTime")),
            file_output=raw.get("File output", "Disabled"),
            handles=raw.get("Handles"),
            image_file_name=raw["ImageFileName"],
            offset_virtual=raw["Offset(V)"],
            pid=raw["PID"],
            ppid=raw["PPID"],
            session_id=raw.get("SessionId"),
            threads=raw["Threads"],
            wow64=raw["Wow64"],
        )

    def get_timestamp(self, entry, ctx):
        return entry.create_time


REGISTRY.register(PsListNormalizer())
