"""Parse timestamps from Volatility 3."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional


def parse_vol3_time(s: Optional[str]) -> Optional[datetime]:
    """Parse ISO timestamps and treat naive values as UTC."""
    if s is None or s == "":
        return None
    iso = s.replace(" ", "T", 1) if " " in s else s
    dt = datetime.fromisoformat(iso)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_pe_time(s: str) -> datetime:
    """Parse a PE timestamp in ctime format."""
    return datetime.strptime(s.strip(), "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)


def iso(dt: Optional[datetime]) -> Optional[str]:
    """Return an ISO timestamp or None."""
    return dt.isoformat() if dt is not None else None
