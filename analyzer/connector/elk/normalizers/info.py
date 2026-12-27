"""Derive host and operating system metadata from windows.info."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel

from analyzer.core.context import NormalizationContext
from analyzer.connector.elk.ecs import build_ecs_doc
from analyzer.core.time import parse_vol3_time
from analyzer.connector.elk.normalizers.base import Normalizer
from analyzer.connector.elk.normalizers.registry import REGISTRY


# Map NtProductType to the ECS host type.
NT_PRODUCT_TYPE_TO_ECS = {
    "NtProductServer":   "server",
    "NtProductWinNt":    "workstation",
    "NtProductLanmanNt": "domain_controller",
}


class InfoEntry(BaseModel):
    system_time: datetime
    kernel_base: str
    is_64bit: bool
    layer_name: str
    memory_layer: str
    base_layer: str
    meta_layer: str
    kd_version_block: str
    major_minor: str
    processors: int
    nt_system_root: str
    nt_product_type: str


class InfoNormalizer(Normalizer):
    plugin_name = "info"

    def parse_entry(self, raw):
        d = {r["Variable"]: r["Value"] for r in raw}
        return InfoEntry(
            system_time=parse_vol3_time(d["SystemTime"]),
            kernel_base=d["Kernel Base"],
            is_64bit=str(d["Is64Bit"]).strip().lower() == "true",
            layer_name=d["layer_name"],
            memory_layer=d["memory_layer"],
            base_layer=d["base_layer"],
            meta_layer=d["meta_layer"],
            kd_version_block=d["KdVersionBlock"],
            major_minor=d["Major/Minor"],
            processors=int(d["KeNumberProcessors"]),
            nt_system_root=d["NtSystemRoot"],
            nt_product_type=d["NtProductType"],
        )

    def parse_records(self, records, ctx):
        """Combine the information rows into one document per capture."""
        entry = self.parse_entry(records)
        ts = self.get_timestamp(entry, ctx)
        extras = self.to_ecs_extras(entry, ctx)
        return [build_ecs_doc(
            self.plugin_name, entry, ctx,
            timestamp=ts,
            ecs_mapping=self.ecs_mapping,
            ecs_extras=extras,
            children=[],
        )]

    def get_timestamp(self, entry, ctx):
        return entry.system_time

    def to_ecs_extras(self, entry, ctx):
        build = entry.major_minor.split(".", 1)[-1]
        os_version = f"10.0.{build}"
        return {
            "host.os.platform":  "windows",
            "host.os.family":    "windows",
            "host.os.type":      NT_PRODUCT_TYPE_TO_ECS.get(entry.nt_product_type, "unknown"),
            "host.os.version":   os_version,
            "host.os.kernel":    os_version,
            "host.architecture": "x86_64" if entry.is_64bit else "x86",
            "host.cpu.cores":    entry.processors,
        }


REGISTRY.register(InfoNormalizer())
