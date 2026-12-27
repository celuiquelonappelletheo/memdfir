"""Score UserAssist execution history using VolMemLyzer heuristics. Keep the highest ranked record per normalized path."""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any, Optional

from analyzer.core.findings import Finding
from analyzer.detectors.base import Detector
from analyzer.detectors.registry import REGISTRY


# Rule constants

KNOWN_REDTEAM_TOOLS = (
    "mimikatz", "psexec", "procdump", "bloodhound", "sharphound", "rubeus",
    "seatbelt", "powersploit", "empire", "crackmapexec", "cme", "koadic",
    "evil-winrm", "lazagne", "winpeas", "nc.exe", "ncat", "netcat", "plink",
    "pscp", "beacon", "cobaltstrike", "metasploit", "msfvenom", "pafish",
    "sharpdpapi", "sharpup", "sharproast", "hashdump", "pwdump", "adfind",
    "wce.exe", "mimidrv", "lsassy", "kerberoast",
)

TEMP_TOKENS = (
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\tmp\\",
    "\\cache\\",
    "\\microsoft\\windows\\temporary internet files\\",
)
DOWNLOAD_TOKENS = ("\\downloads\\",)
DESKTOP_TOKENS  = ("\\desktop\\",)
PUBLIC_TOKENS   = ("\\users\\public\\",)
RECYCLE_TOKENS  = ("\\$recycle.bin\\",)
STARTUP_TOKENS  = ("\\start menu\\programs\\startup\\",)

SCRIPT_EXTS = (".ps1", ".psm1", ".vbs", ".js", ".hta")
DANGEROUS_EXTS = (".exe", ".dll", ".com", ".bat", ".cmd", ".scr", ".msi", ".sys", ".cpl")
PATHLIKE_EXTS = SCRIPT_EXTS + DANGEROUS_EXTS

# Pattern helpers
UA_GUID_RE  = re.compile(r"UserAssist\\\{([0-9A-Fa-f-]+)\}\\Count", re.IGNORECASE)
HIVE_USER_RE = re.compile(r"\\Users\\([^\\]+)\\ntuser\.dat", re.IGNORECASE)
DRIVE_LETTER_RE = re.compile(r"^[a-z]:\\", re.IGNORECASE)
EXT_RE = re.compile(r"\.(exe|dll|sys|cpl|bat|cmd|ps1|psm1|vbs|js|hta|msi|scr|com)$", re.IGNORECASE)

# Scoring
THRESHOLD_EMIT = 6   # VolMemLyzer UserAssist baseline
SCORE_CAP      = 15

# Ignore implausible timestamps such as the 1601 epoch.
TIMESTAMP_MIN_YEAR = 2000


# === Helpers ==================================================================

def _looks_pathlike(s: Optional[str]) -> bool:
    """Check for a path-like value using VolMemLyzer conventions."""
    if not s:
        return False
    s = s.lower().replace("/", "\\")
    if DRIVE_LETTER_RE.match(s):
        return True
    if s.startswith("\\\\") or s.startswith("\\??\\"):
        return True
    if "\\" in s and EXT_RE.search(s):
        return True
    return False


def _canonical_path_key(name: str) -> str:
    """Normalize case and path separators for deduplication."""
    if not name:
        return ""
    s = name.strip().lower().replace("/", "\\")
    # Collapse multiple backslashes
    while "\\\\" in s:
        s = s.replace("\\\\", "\\")
    return s


def _flatten_UA_with_context(rows):
    """Walk UserAssist entries depth first and carry registry context to children."""
    stack = [(r, r.get("Path"), r.get("Hive Offset"), None, r.get("Hive Name")) for r in rows]
    while stack:
        r, key_path, hive_off, ua_guid, hive_name = stack.pop()

        row_key = r.get("Path")
        if row_key:
            key_path = row_key
        if r.get("Hive Offset") is not None:
            hive_off = r.get("Hive Offset")
        if r.get("Hive Name"):
            hive_name = r.get("Hive Name")

        if key_path:
            m = UA_GUID_RE.search(key_path)
            if m:
                ua_guid = m.group(1)

        # Yield the enriched record.
        out = dict(r)  # Shallow copy
        if key_path:   out["__key_path"]    = key_path
        if ua_guid:    out["__ua_guid"]     = ua_guid
        if hive_name:  out["__hive_name"]   = hive_name
        if hive_off is not None:
            try:
                out["__hive_offset"] = int(hive_off)
            except (TypeError, ValueError):
                out["__hive_offset"] = hive_off
        yield out

        for c in (r.get("__children") or []):
            stack.append((c, key_path, hive_off, ua_guid, hive_name))


def _user_from_hive(hive_name: Optional[str]) -> Optional[str]:
    if not hive_name:
        return None
    m = HIVE_USER_RE.search(hive_name)
    return m.group(1) if m else None


def _resolve_timestamp(entry: dict, dump_time: Optional[datetime]) -> Optional[str]:
    """Use a plausible last update time or fall back to capture time."""
    lu = entry.get("Last Updated")
    if lu:
        try:
            s = lu.replace("Z", "+00:00") if isinstance(lu, str) else str(lu)
            dt = datetime.fromisoformat(s)
            if dt.year >= TIMESTAMP_MIN_YEAR:
                return dt.isoformat()
        except (ValueError, TypeError):
            pass
    if dump_time:
        dt = dump_time if dump_time.tzinfo else dump_time.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    return None


def _risk_from_score(score: int) -> str:
    if score >= 10: return "Critical"
    if score >= 6:  return "High"
    return "Low"


def _any_in(haystack: str, tokens: tuple) -> bool:
    return any(t in haystack for t in tokens)


def _ext(name: str) -> str:
    return os.path.splitext(name)[1].lower() if name else ""


# VolMemLyzer UserAssist scoring

def _score_userassist_name(name: str) -> tuple[int, list[str], list[str]]:
    """Return the score, rationale and matching rules."""
    score = 0
    why: list[str] = []
    rules: list[str] = []
    n_lower = (name or "").lower().replace("/", "\\")

    # R1 : red-team tools
    matched_tools = [t for t in KNOWN_REDTEAM_TOOLS if t in n_lower]
    if matched_tools:
        score += 12
        why.append(f"Matches known red-team/tool name ({', '.join(matched_tools[:3])})")
        rules.append("known_redteam_tool")

    # R2-R7 Location checks can overlap.
    if _any_in(n_lower, TEMP_TOKENS):
        score += 10; why.append("Temp-like directory"); rules.append("temp_dir")
    if _any_in(n_lower, DOWNLOAD_TOKENS):
        score += 10; why.append("Downloads directory"); rules.append("downloads_dir")
    if _any_in(n_lower, DESKTOP_TOKENS):
        score += 8;  why.append("Desktop directory"); rules.append("desktop_dir")
    if _any_in(n_lower, PUBLIC_TOKENS):
        score += 8;  why.append("Users\\Public directory"); rules.append("public_dir")
    if _any_in(n_lower, RECYCLE_TOKENS):
        score += 8;  why.append("Recycle bin directory"); rules.append("recycle_bin")
    if _any_in(n_lower, STARTUP_TOKENS):
        score += 10; why.append("Startup directory"); rules.append("startup_dir")

    # R8 : script payloads
    ext = _ext(n_lower)
    if ext in SCRIPT_EXTS:
        score += 6;  why.append(f"Script payload extension ({ext})"); rules.append("script_payload")
    elif ext in DANGEROUS_EXTS:
        score += 1;  why.append(f"Executable extension ({ext})"); rules.append("dangerous_extension")

    return score, why, rules


# === Detector =================================================================

class UserAssistSuspiciousDetector(Detector):
    name        = "userassist_suspicious"
    category    = "persistence"
    description = "Score unusual UserAssist execution history using VolMemLyzer heuristics"
    raw_inputs  = ["registry.userassist"]

    def run(self, docs, raw_inputs, ctx):
        rows = raw_inputs.get("registry.userassist", [])
        if not rows:
            return []

        # Flatten + filter Type==Value
        flat = list(_flatten_UA_with_context(rows))
        values = [e for e in flat if e.get("Type") == "Value"]

        # Best-by-key (dedupe + tiebreak)
        # key = canonical_path_key(Name)
        # value = (score, count, focus, finding)
        best: dict[str, tuple[int, int, int, dict[str, Any]]] = {}

        for e in values:
            name = e.get("Name") or ""
            if not name:
                continue

            # Skip non-path UEME entries.
            if name.startswith("UEME_") and not _looks_pathlike(name):
                continue

            # Only score path-like values.
            if not _looks_pathlike(name):
                continue

            score, why, rules = _score_userassist_name(name)

            # R10 Increase the score based on execution count.
            cnt = e.get("Count") or 0
            fcnt = e.get("Focus Count") or 0
            try:
                cnt = int(cnt); fcnt = int(fcnt)
            except (TypeError, ValueError):
                cnt = 0; fcnt = 0
            if cnt:
                boost = min(3, cnt // 5)
                if boost > 0:
                    score += boost
                    why.append(f"Usage boost +{boost} (count={cnt})")
                    rules.append("count_usage_boost")
            # Annotations do not affect scoring.
            if cnt:  why.append(f"Count={cnt}")
            if fcnt: why.append(f"Focus={fcnt}")

            # Cap
            score = min(score, SCORE_CAP)

            # Require a path and the minimum score.
            if score < THRESHOLD_EMIT:
                continue

            user_name = _user_from_hive(e.get("__hive_name"))
            ts = _resolve_timestamp(e, ctx.dump_time)

            fobj = Finding(
                detector=self.name, category=self.category,
                score=score, risk=_risk_from_score(score),
                indicator=name, indicator_type="userassist.exec",
                rationale=why, matched_rules=rules,
                evidence={
                    "name":         name,
                    "count":        cnt,
                    "focus_count":  fcnt,
                    "time_focused": e.get("Time Focused"),
                    "last_updated": e.get("Last Updated"),
                    "ua_guid":      e.get("__ua_guid"),
                    "hive_name":    e.get("__hive_name"),
                    "user_name":    user_name,
                    "source":       "registry.userassist",
                },
                mitre_ids=["T1204"], mitre_names=["User Execution"],
                timestamp=ts,
            )
            f = fobj.to_dict(ctx)

            # Dedupe : keep best (score, count, focus)
            key = _canonical_path_key(name)
            prev = best.get(key)
            if prev is None or (score, cnt, fcnt) > (prev[0], prev[1], prev[2]):
                best[key] = (score, cnt, fcnt, f)

        # Sort by descending score for deterministic output.
        findings = [v[3] for v in sorted(best.values(), key=lambda x: (-x[0], -x[1], -x[2]))]
        return findings


REGISTRY.register(UserAssistSuspiciousDetector())
