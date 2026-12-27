"""Flatten process trees and retain ancestry for Kibana visualizations."""
from __future__ import annotations

import os.path
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel

from analyzer.core.context import NormalizationContext
from analyzer.connector.elk.ecs import build_ecs_doc
from analyzer.core.time import parse_vol3_time
from analyzer.connector.elk.normalizers.base import Normalizer
from analyzer.connector.elk.normalizers.registry import REGISTRY


class PsTreeEntry(BaseModel):
    # Raw Volatility fields
    create_time: datetime
    exit_time: Optional[datetime] = None
    image_file_name: str           # The kernel truncates this field to 15 characters.
    offset_virtual: int
    pid: int
    ppid: int
    session_id: Optional[int] = None
    threads: int
    wow64: bool
    path: Optional[str] = None
    cmd: Optional[str] = None
    audit: Optional[str] = None

    # Derived process tree fields
    name: str                       # Prefer the path basename when available.
    depth: int = 0                  # 0 = root
    is_root: bool = False           # Parent missing from the capture.
    children_count: int = 0         # Direct child count.
    ancestor_pids: list[int] = []   # [root_pid, ..., immediate_parent_pid]
    ancestor_names: list[str] = []  # Same order as ancestor_pids.
    tree_path: str = ""             # "System > smss.exe > wininit.exe"


class PsTreeNormalizer(Normalizer):
    plugin_name = "pstree"
    ecs_mapping = {
        "pid":             "process.pid",
        "ppid":            "process.parent.pid",
        "name":            "process.name",
        "create_time":     "process.start",
        "exit_time":       "process.end",
        "threads":         "process.thread.count",
        "path":            "process.executable",
        "cmd":             "process.command_line",
    }

    # Recursive traversal

    def _flatten(self, nodes, depth=0, chain=None):
        """Yield each raw node with its depth and ancestry."""
        if chain is None:
            chain = []
        result = []
        for node in nodes or []:
            children = node.get("__children", []) or []
            result.append((node, depth, list(chain), len(children)))
            pid = node.get("PID")
            full_name = self._resolve_name(node)
            new_chain = chain + [(pid, full_name)]
            result.extend(self._flatten(children, depth + 1, new_chain))
        return result

    def _resolve_name(self, raw: dict[str, Any]) -> str:
        """Prefer the executable basename over the truncated image name."""
        path = raw.get("Path")
        if path:
            base = os.path.basename(path.replace("\\", "/"))
            if base:
                return base
        return raw.get("ImageFileName") or "unknown"

    def parse_entry(self, raw, depth: int = 0, chain=None, children_count: int = 0):
        chain = chain or []
        full_name = self._resolve_name(raw)
        ancestor_pids = [p for p, _ in chain]
        ancestor_names = [n for _, n in chain]
        tree_path = " > ".join(ancestor_names + [full_name])
        return PsTreeEntry(
            create_time=parse_vol3_time(raw["CreateTime"]),
            exit_time=parse_vol3_time(raw.get("ExitTime")),
            image_file_name=raw["ImageFileName"],
            offset_virtual=raw["Offset(V)"],
            pid=raw["PID"],
            ppid=raw["PPID"],
            session_id=raw.get("SessionId"),
            threads=raw["Threads"],
            wow64=raw["Wow64"],
            path=raw.get("Path"),
            cmd=raw.get("Cmd"),
            audit=raw.get("Audit"),
            name=full_name,
            depth=depth,
            is_root=(depth == 0),
            children_count=children_count,
            ancestor_pids=ancestor_pids,
            ancestor_names=ancestor_names,
            tree_path=tree_path,
        )

    def parse_records(self, records, ctx):
        flat = self._flatten(records, depth=0)
        docs = []
        for raw, depth, chain, child_n in flat:
            entry = self.parse_entry(raw, depth=depth, chain=chain, children_count=child_n)
            ts = self.get_timestamp(entry, ctx)
            extras = self.to_ecs_extras(entry, ctx)
            children = raw.get("__children", []) if isinstance(raw, dict) else []
            docs.append(build_ecs_doc(
                self.plugin_name, entry, ctx,
                timestamp=ts,
                ecs_mapping=self.ecs_mapping,
                ecs_extras=extras,
                children=children,
            ))
        return docs

    def get_timestamp(self, entry, ctx):
        return entry.create_time

    def to_ecs_extras(self, entry, ctx):
        """Build host-scoped process and parent entity IDs and identify the immediate parent."""
        host = ctx.host_id or "unknown-host"
        extras = {
            "process.entity_id": f"{host}:{entry.pid}",
        }
        if not entry.is_root and entry.ancestor_names:
            extras["process.parent.name"]      = entry.ancestor_names[-1]
            extras["process.parent.entity_id"] = f"{host}:{entry.ppid}"
        return extras


REGISTRY.register(PsTreeNormalizer())
