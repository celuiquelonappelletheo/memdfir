"""Normalize suspicious memory regions reported by windows.malfind."""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel

from analyzer.connector.elk.normalizers.base import Normalizer
from analyzer.connector.elk.normalizers.registry import REGISTRY


def _strip_quotes(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        return s[1:-1]
    return s


class MalfindEntry(BaseModel):
    commit_charge: int
    disasm: str
    end_vpn: int
    file_output: str
    hexdump: str
    notes: Optional[str] = None
    pid: int
    private_memory: int
    process: str
    protection: str
    start_vpn: int
    tag: str


class MalfindNormalizer(Normalizer):
    plugin_name = "malfind"
    ecs_mapping = {
        "pid":     "process.pid",
        "process": "process.name",
    }

    def parse_entry(self, raw):
        return MalfindEntry(
            commit_charge=raw["CommitCharge"],
            disasm=_strip_quotes(raw.get("Disasm", "")),
            end_vpn=raw["End VPN"],
            file_output=raw.get("File output", "Disabled"),
            hexdump=raw.get("Hexdump", ""),
            notes=raw.get("Notes"),
            pid=raw["PID"],
            private_memory=raw["PrivateMemory"],
            process=raw["Process"],
            protection=raw["Protection"],
            start_vpn=raw["Start VPN"],
            tag=raw["Tag"],
        )


REGISTRY.register(MalfindNormalizer())
