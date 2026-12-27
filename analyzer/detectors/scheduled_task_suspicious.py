"""Score task commands, principals and triggers using VolMemLyzer heuristics."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

from analyzer.core.findings import Finding
from analyzer.detectors.base import Detector
from analyzer.detectors.registry import REGISTRY


# === Patterns =================================================================

# High-risk command patterns
RISKY_PATTERNS = (
    "-encodedcommand", "-enc ", " -e ",
    "iex ", "iex(", "invoke-expression",
    "downloadstring", "downloadfile", "frombase64string",
    "-executionpolicy bypass", "-ep bypass",
    "-windowstyle hidden", "-w hidden", "-nop ", "-noprofile",
)

# Remote URLs
REMOTE_URL_PATTERNS = ("http://", "https://", "ftp://", "\\\\")

# Script payloads
SCRIPT_EXTS = (".ps1", ".vbs", ".js", ".hta", ".psm1", ".jse", ".vbe", ".wsf")

# Windows system paths
SYSTEM_PATH_PREFIXES = (
    "c:\\windows\\", "\\windows\\",
    "%windir%", "%systemroot%",
    "c:\\program files\\", "c:\\program files (x86)\\",
)

# User paths
USER_PROFILE_TOKENS = (
    "\\appdata\\", "\\temp\\", "\\users\\public\\",
    "\\downloads\\", "\\desktop\\", "\\programdata\\",
)

# Common dual-use binaries
LOLBINS = (
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "bitsadmin.exe", "certutil.exe", "wmic.exe",
)

# Privileged principals
PRIVILEGED_PRINCIPALS = (
    "system", "administrator", "adm",
    "local service", "network service",
)

# Automatic triggers
AUTOSTART_TRIGGERS = ("logon", "startup", "boot")

# Path-likeness regex
DRIVE_LETTER_RE = re.compile(r"^[a-zA-Z]:\\")
EXT_RE = re.compile(r"\.(exe|dll|sys|cpl|bat|cmd|ps1|psm1|vbs|js|hta|msi|scr|com)\b", re.IGNORECASE)

# Scoring
THRESHOLD_EMIT          = 1
SCORE_CAP               = 20
MICROSOFT_BASELINE_CAP  = 4
DISABLED_RECENT_WINDOW_DAYS = 30


# === Helpers ==================================================================

# Map logical keys to raw Volatility fields.
_KEY_MAP = {
    "task_name":                "Task Name",
    "display_name":             "Display Name",
    "key_name":                 "Key Name",
    "enabled":                  "Enabled",
    "action":                   "Action",
    "action_arguments":         "Action Arguments",
    "action_type":              "Action Type",
    "action_context":           "Action Context",
    "principal_id":             "Principal ID",
    "working_directory":        "Working Directory",
    "creation_time":            "Creation Time",
    "last_run_time":            "Last Run Time",
    "last_successful_run_time": "Last Successful Run Time",
    "trigger_type":             "Trigger Type",
    "trigger_description":      "Trigger Description",
}

def _g(doc: dict, key: str, default=None):
    """Resolve a logical task field to its Volatility key."""
    return doc.get(_KEY_MAP.get(key, key), default)


def _looks_pathlike(s: Optional[str]) -> bool:
    if not s:
        return False
    s = s.lower().replace("/", "\\")
    if DRIVE_LETTER_RE.match(s):
        return True
    if s.startswith("\\\\"):
        return True
    if "\\" in s and EXT_RE.search(s):
        return True
    return False


def _not_system_path(s: Optional[str]) -> bool:
    if not s:
        return False
    sl = s.lower().replace("/", "\\")
    return not any(sl.startswith(p) for p in SYSTEM_PATH_PREFIXES)


def _any_in(haystack: str, tokens: tuple) -> bool:
    return any(t in haystack for t in tokens)


def _risk_from_score(score: int) -> str:
    if score >= 12: return "Critical"
    if score >= 8:  return "High"
    if score >= 4:  return "Medium"
    return "Low"


def _compose_command_line(action: Optional[str], args: Optional[str]) -> Optional[str]:
    if not action:
        return None
    if args:
        return f"{action} {args}"
    return action


# VolMemLyzer task scoring

def _score_task(doc: dict, dump_time) -> tuple[int, list[str], list[str]]:
    """Return the score, rationale and matching rules."""
    score = 0
    why: list[str] = []
    rules: list[str] = []

    act     = _g(doc, "action") or ""
    args    = _g(doc, "action_arguments") or ""
    princ   = _g(doc, "principal_id") or ""
    trig    = _g(doc, "trigger_type") or ""
    name    = _g(doc, "task_name") or ""
    display = _g(doc, "display_name")
    enabled = _g(doc, "enabled")
    last_run = _g(doc, "last_run_time")

    al = act.lower()
    aa = args.lower()
    na = name.lower()
    combined = (al + " " + aa).strip()

    # === MAJOR signals ===
    has_risky      = _any_in(combined, RISKY_PATTERNS)
    has_remote_url = _any_in(combined, REMOTE_URL_PATTERNS)
    has_script     = any(combined.rstrip().endswith(ext) for ext in SCRIPT_EXTS) or \
                     any((" " + ext) in combined for ext in SCRIPT_EXTS) or \
                     any((ext + " ") in combined for ext in SCRIPT_EXTS)

    payload = combined
    non_system_payload = bool(payload) and _looks_pathlike(payload) and _not_system_path(payload)

    if has_risky or has_remote_url:
        score += 12
        flags = []
        if has_risky:      flags.append("risky")
        if has_remote_url: flags.append("remote URL")
        why.append(f"Risky script/obfuscation/remote content ({', '.join(flags)})")
        rules.append("risky_content")

    if has_script:
        score += 10
        why.append("Script payload (.ps1/.vbs/.js/.hta/etc)")
        rules.append("script_payload")

    if non_system_payload:
        score += 10
        why.append(f"Non-system/user-writable path ({act[:60]})")
        rules.append("non_system_path")

    # Combine dual-use binaries with major signals.
    is_lolbin = any(lb in al for lb in LOLBINS)
    has_major = has_risky or has_remote_url or has_script or non_system_payload

    if is_lolbin and has_major:
        score += 8
        why.append(f"LOLBin used with risky content ({act[:30]})")
        rules.append("lolbin_with_risky")
    elif is_lolbin:
        score += 1
        why.append(f"LOLBin action ({act[:30]})")
        rules.append("lolbin_alone")

    # === MINOR signals (+1 each) ===
    in_profile = _any_in(al + " " + aa, USER_PROFILE_TOKENS)
    if in_profile:
        score += 1
        why.append("User profile path hint")
        rules.append("user_profile_path")

    if any(t in trig.lower() for t in AUTOSTART_TRIGGERS):
        score += 1
        why.append(f"Auto-start trigger ({trig})")
        rules.append("autostart_trigger")

    if any(p in princ.lower() for p in PRIVILEGED_PRINCIPALS):
        score += 1
        why.append(f"Privileged principal ({princ})")
        rules.append("privileged_principal")

    if "hidden" in aa or "-w hidden" in aa or "-windowstyle hidden" in aa:
        score += 1
        why.append("Hidden window")
        rules.append("hidden_window")

    if "rundll32.exe" in al and ".dll" in (aa + " " + al):
        score += 1
        why.append("DLL loaded via rundll32")
        rules.append("rundll32_dll")

    if "regsvr32.exe" in al and ".dll" in aa:
        score += 1
        why.append("COM registration via regsvr32")
        rules.append("regsvr32_dll")

    # Recently executed disabled task
    if enabled is False and last_run and dump_time:
        try:
            s = last_run.replace("Z", "+00:00") if isinstance(last_run, str) else str(last_run)
            last_run_dt = datetime.fromisoformat(s)
            dt_ref = dump_time if dump_time.tzinfo else dump_time.replace(tzinfo=timezone.utc)
            delta = dt_ref - last_run_dt
            if 0 <= delta.days < DISABLED_RECENT_WINDOW_DAYS:
                score += 4
                why.append(f"Disabled task with recent execution ({delta.days}d ago)")
                rules.append("disabled_but_ran")
        except (ValueError, TypeError):
            pass

    # === GUID-only task name (no display name) ===
    if re.match(r"^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$",
                name, re.IGNORECASE) and not display:
        score += 2
        why.append(f"Task name is GUID with no display name")
        rules.append("guid_only_name")

    # === CAP : Microsoft/System32 baseline ===
    is_microsoft_default = na.startswith("\\microsoft\\windows\\")
    looks_system32 = ("\\windows\\system32" in al) or ("system32\\" in al) or al.startswith("%windir%")
    no_major = not has_major

    if is_microsoft_default and looks_system32 and no_major:
        if score > MICROSOFT_BASELINE_CAP:
            score = MICROSOFT_BASELINE_CAP
        why.append("Microsoft default/system32 baseline (capped to Low/Medium)")
        rules.append("ms_baseline_cap")

    return min(score, SCORE_CAP), why, rules


# === Detector =================================================================

class ScheduledTaskSuspiciousDetector(Detector):
    name        = "scheduled_task_suspicious"
    category    = "persistence"
    description = "VolMemLyzer scheduled task scoring (T1053.005)"
    raw_inputs  = ["scheduled_tasks"]

    def run(self, docs, raw_inputs, ctx):
        tasks = raw_inputs.get("scheduled_tasks", [])
        findings: list[dict[str, Any]] = []

        for d in tasks:
            score, why, rules = _score_task(d, ctx.dump_time)

            # Emit tasks with at least one signal.
            if score < THRESHOLD_EMIT:
                continue

            task_name = _g(d, "task_name") or "<unknown>"

            # Choose the most relevant timestamp.
            ts = None
            for key in ("last_successful_run_time", "last_run_time", "creation_time"):
                v = _g(d, key)
                if v:
                    ts = v; break

            f = Finding(
                detector=self.name, category=self.category,
                score=score, risk=_risk_from_score(score),
                indicator=task_name, indicator_type="scheduled_task",
                rationale=why, matched_rules=rules,
                evidence={
                    "task_name":        task_name,
                    "key_name":         _g(d, "key_name"),
                    "action":           _g(d, "action"),
                    "action_arguments": _g(d, "action_arguments"),
                    "action_type":      _g(d, "action_type"),
                    "principal_id":     _g(d, "principal_id"),
                    "enabled":          _g(d, "enabled"),
                    "last_run_time":    _g(d, "last_run_time"),
                    "trigger_type":     _g(d, "trigger_type"),
                    "source":           "volatility.scheduled_tasks",
                },
                mitre_ids=["T1053.005"], mitre_names=["Scheduled Task"],
                timestamp=ts,
            )
            findings.append(f.to_dict(ctx))

        findings.sort(key=lambda x: -x["score"])
        return findings


REGISTRY.register(ScheduledTaskSuspiciousDetector())
