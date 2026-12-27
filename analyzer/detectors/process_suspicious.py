"""Compare process enumeration methods, parentage, executable paths and names using VolMemLyzer heuristics."""
from __future__ import annotations

import math
from typing import Any, Optional

from analyzer.core.findings import Finding
from analyzer.detectors.base import Detector
from analyzer.detectors.registry import REGISTRY


# Constants

SYSTEM_PATH_PREFIXES = (
    "c:\\windows\\",
    "\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "\\systemroot\\",
    "%systemroot%",
    "%windir%",
    "\\??\\c:\\windows\\",
)

CRITICAL_PARENTS = frozenset({
    "lsass.exe", "winlogon.exe", "smss.exe", "wininit.exe",
    "services.exe", "csrss.exe",
})

DEV_PATHS = (
    "\\workspace\\", "\\venv\\", "\\python\\",
    "\\dev\\", "\\git\\", "\\build\\",
)

PSXVIEW_BOOL_FIELDS = ("pslist", "psscan", "csrss", "thrdscan", "thrdproc", "session", "deskthrd")

ENTROPY_THRESHOLD = 3.5
THRESHOLD_EMIT    = 4


# === Helpers =================================================================

def _is_suspicious_path(path: Optional[str]) -> bool:
    """Check whether a path falls outside known Windows directories."""
    if not path:
        return False
    p = path.lower().replace("/", "\\")
    return not any(p.startswith(prefix) for prefix in SYSTEM_PATH_PREFIXES)


def _char_entropy(s: Optional[str]) -> float:
    """Calculate Shannon entropy over characters."""
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _is_non_ascii(s: Optional[str]) -> bool:
    return bool(s) and any(ord(c) > 127 for c in s)


def _risk_from_score(score: int) -> str:
    if score >= 12: return "Critical"
    if score >= 8:  return "High"
    if score >= 4:  return "Medium"
    return "Low"


# === Build census =============================================================

def _build_census(pslist, pstree) -> dict[int, dict[str, Any]]:
    """Merge process list and tree records by PID."""
    census: dict[int, dict[str, Any]] = {}

    for d in pslist:
        pid = d.get("PID")
        if pid is None:
            continue
        census[pid] = {
            "pid":   pid,
            "name":  d.get("ImageFileName"),
            "ppid":  d.get("PPID"),
            "wow64": d.get("Wow64"),
            "start": d.get("CreateTime"),
            "path":  None,
        }

    for d in pstree:
        pid = d.get("PID")
        if pid is None:
            continue
        c = census.setdefault(pid, {
            "pid": pid, "name": None, "ppid": None,
            "wow64": None, "start": None, "path": None,
        })
        if c.get("ppid") is None:
            c["ppid"] = d.get("PPID")
        if not c.get("path"):
            c["path"] = d.get("Path") or d.get("Cmd")
        if not c.get("name"):
            c["name"] = d.get("ImageFileName")
        if c.get("wow64") is None:
            c["wow64"] = d.get("Wow64")
        if not c.get("start"):
            c["start"] = d.get("CreateTime")

    return census


def _compute_psx_falses(psxview) -> dict[int, list[str]]:
    """Collect visibility checks that explicitly returned False."""
    out: dict[int, list[str]] = {}
    for d in psxview:
        pid = d.get("PID")
        if pid is None:
            continue
        falses = []
        for field in PSXVIEW_BOOL_FIELDS:
            v = d.get(field)
            if v is False:
                falses.append(field)
        if falses:
            out[pid] = falses
    return out


def _flatten_pstree(rows):
    """Walk nested Volatility process tree children."""
    flat = []
    stack = list(rows or [])
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        flat.append(node)
        ch = node.get("__children") or []
        if isinstance(ch, list):
            stack.extend(ch)
    return flat


# === MITRE technique mapping ==================================================

def _mitre_for_flags(flag_str: str) -> tuple[list[str], list[str]]:
    """Map VolMemLyzer flags to ATT&CK techniques."""
    ids: list[str] = []
    names: list[str] = []
    if any(f in flag_str for f in ("HK", "XV")):
        ids.append("T1014"); names.append("Rootkit")
    if any(f in flag_str for f in ("OP", "ENT", "UNI")):
        if "T1036" not in ids:
            ids.append("T1036"); names.append("Masquerading")
    if "ZB" in flag_str:
        if "T1055" not in ids:
            ids.append("T1055"); names.append("Process Injection")
    if "WP" in flag_str:
        if "T1574" not in ids:
            ids.append("T1574"); names.append("Hijack Execution Flow")
    if not ids:
        ids.append("T1057"); names.append("Process Discovery")
    return ids, names


# === Detector =================================================================

class ProcessSuspiciousDetector(Detector):
    name        = "process_suspicious"
    category    = "process"
    description = "Compare process lists, scans, visibility and ancestry using VolMemLyzer scoring"
    raw_inputs  = ["pslist", "psscan", "psxview", "pstree"]

    def run(self, docs, raw_inputs, ctx):
        pslist  = raw_inputs.get("pslist", [])
        psscan  = raw_inputs.get("psscan", [])
        psxview = raw_inputs.get("psxview", [])
        # Flatten the nested process tree.
        pstree_raw = raw_inputs.get("pstree", [])
        pstree  = _flatten_pstree(pstree_raw)

        census       = _build_census(pslist, pstree)
        psx_false    = _compute_psx_falses(psxview)
        pslist_pids  = {d.get("PID") for d in pslist if d.get("PID") is not None}
        psscan_pids  = {d.get("PID") for d in psscan if d.get("PID") is not None}

        findings: list[dict[str, Any]] = []

        for pid in sorted(set(census.keys()) | psscan_pids):
            b = census.get(pid) or {
                "pid": pid, "name": "(not in pslist)", "ppid": None,
                "wow64": None, "path": "", "start": None,
            }
            name = b.get("name") or ""
            ppid = b.get("ppid")
            path = b.get("path") or ""
            wow64 = b.get("wow64")
            susp_path = _is_suspicious_path(path)

            score = 0
            flags: list[str] = []
            rules: list[str] = []
            rationale: list[str] = []

            # R1 Scan-only process
            if pid in psscan_pids and pid not in pslist_pids:
                score += 8; flags.append("HK"); rules.append("hidden_in_pslist")
                rationale.append("Present in psscan but absent from pslist (process hidden from EPROCESS list)")

            # R2 Inconsistent process visibility
            if pid in psx_false:
                score += 8; flags.append("XV"); rules.append("psxview_inconsistent")
                rationale.append(f"Psxview inconsistency : invisible in [{', '.join(psx_false[pid])}]")

            # R3 Missing parent in the process census
            is_orphan = ppid is not None and ppid not in (0, 4) and ppid not in census
            if is_orphan:
                score += 6; flags.append("ZB"); rules.append("orphan_process")
                rationale.append(f"Orphan process (PPID={ppid} not in census)")

            # R5 : OP = suspicious path
            if susp_path:
                score += 2; flags.append("OP"); rules.append("suspicious_path")
                rationale.append(f"Executable in non-system path ({path})")

            # R6 : ww = wow64 + suspicious path
            if wow64 is True and susp_path:
                score += 4; flags.append("ww"); rules.append("wow64_nonsystem")
                rationale.append("32-bit (Wow64) running from non-system path")

            # R7 : ENT = high entropy name
            ent = _char_entropy(name) if name else 0.0
            if ent > ENTROPY_THRESHOLD:
                bonus = 4 if susp_path else 2
                score += bonus
                flags.append("ENT" if not susp_path else "OP+ENT")
                rules.append("high_entropy_name" if not susp_path else "high_entropy_with_suspicious_path")
                rationale.append(f"High entropy name (H={ent:.2f}, randomized?)")

            # R8 : UNI = non-ASCII char in name
            if _is_non_ascii(name):
                bonus = 4 if susp_path else 2
                score += bonus
                flags.append("UNI" if not susp_path else "OP+UNI")
                rules.append("non_ascii_name" if not susp_path else "non_ascii_with_suspicious_path")
                rationale.append("Non-ASCII characters in process name (evasion?)")

            # R9 : WP = critical parent + suspicious path
            parent_name = (census.get(ppid, {}).get("name") or "").lower() if ppid else ""
            if parent_name in CRITICAL_PARENTS and susp_path:
                score += 8; flags.append("OP+WP"); rules.append("critical_parent_wrong_path")
                rationale.append(f"Child of critical system process ({parent_name}) running from non-system path")

            # R10 : DEV = dev environment path
            if path and any(d in path.lower() for d in DEV_PATHS):
                score += 4; flags.append("DEV"); rules.append("dev_environment_path")
                rationale.append("Process from development environment path")

            # Threshold
            if score < THRESHOLD_EMIT:
                continue

            flag_str = ",".join(flags)
            mitre_ids, mitre_names = _mitre_for_flags(flag_str)

            f = Finding(
                detector=self.name, category=self.category,
                score=score, risk=_risk_from_score(score),
                indicator=f"{name} (PID {pid})",
                indicator_type="process",
                rationale=rationale, matched_rules=rules,
                flags=flag_str,
                evidence={
                    "pid":            pid,
                    "name":           name,
                    "ppid":           ppid,
                    "path":           path or None,
                    "wow64":          wow64,
                    "psxview_falses": psx_false.get(pid, []),
                    "parent_name":    parent_name or None,
                    "entropy":        round(ent, 2),
                    "source":         "pslist+psscan+psxview+pstree",
                },
                mitre_ids=mitre_ids, mitre_names=mitre_names,
                timestamp=b.get("start"),
            )
            findings.append(f.to_dict(ctx))

        # Sort by descending score and ascending PID.
        findings.sort(key=lambda x: (-x["score"], x["evidence"].get("pid") or 0))
        return findings


REGISTRY.register(ProcessSuspiciousDetector())
