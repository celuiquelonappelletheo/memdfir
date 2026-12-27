"""Normalize Windows connections from NetStat and NetScan."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel

from analyzer.core.time import parse_vol3_time
from analyzer.connector.elk.normalizers.base import Normalizer
from analyzer.connector.elk.normalizers.registry import REGISTRY


class NetworkConnectionEntry(BaseModel):
    created:      Optional[datetime] = None
    local_addr:   Optional[str]      = None
    local_port:   Optional[int]      = None
    foreign_addr: Optional[str]      = None
    foreign_port: Optional[int]      = None
    pid:          Optional[int]      = None
    owner:        Optional[str]      = None
    proto:        str
    state:        Optional[str]      = None
    offset:       int


def _derive_network(proto: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    """Split a protocol such as TCPv4 into transport and address family."""
    if not proto:
        return None, None
    p = proto.upper()
    if p.startswith("TCP"):
        transport = "tcp"
    elif p.startswith("UDP"):
        transport = "udp"
    else:
        transport = None
    if "V6" in p:
        ntype = "ipv6"
    elif "V4" in p:
        ntype = "ipv4"
    else:
        ntype = None
    return transport, ntype


class NetworkConnectionNormalizer(Normalizer):
    """Share the output schema between NetStat and NetScan."""

    ecs_mapping = {
        "pid":          "process.pid",
        "owner":        "process.name",
        "local_addr":   "source.ip",
        "local_port":   "source.port",
        "foreign_addr": "destination.ip",
        "foreign_port": "destination.port",
    }

    def parse_entry(self, raw):
        return NetworkConnectionEntry(
            created      = parse_vol3_time(raw.get("Created")),
            local_addr   = raw.get("LocalAddr"),
            local_port   = raw.get("LocalPort"),
            foreign_addr = raw.get("ForeignAddr"),
            foreign_port = raw.get("ForeignPort"),
            pid          = raw.get("PID"),
            owner        = raw.get("Owner"),
            proto        = raw["Proto"],
            state        = raw.get("State"),
            offset       = raw["Offset"],
        )

    def get_timestamp(self, entry, ctx):
        # Prefer the native connection creation time.
        # Fall back to the capture time for missing timestamps.
        return entry.created or ctx.dump_time

    def to_ecs_extras(self, entry, ctx):
        transport, ntype = _derive_network(entry.proto)
        extras: dict[str, Any] = {
            "event.category": ["network"],
            "event.type":     ["connection"],
        }
        if transport is not None:
            extras["network.transport"] = transport
        if ntype is not None:
            extras["network.type"] = ntype
        return extras


class NetstatNormalizer(NetworkConnectionNormalizer):
    """Read active connections from network structures."""
    plugin_name = "netstat"


class NetscanNormalizer(NetworkConnectionNormalizer):
    """Scan memory pools for current and residual connections."""
    plugin_name = "netscan"


REGISTRY.register(NetstatNormalizer())
REGISTRY.register(NetscanNormalizer())
