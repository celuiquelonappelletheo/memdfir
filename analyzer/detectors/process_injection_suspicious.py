"""Score private memory regions, code patterns and PE signatures in Malfind records using VolMemLyzer heuristics."""
from __future__ import annotations

from typing import Any, Optional

from analyzer.core.findings import Finding
from analyzer.detectors.base import Detector
from analyzer.detectors.registry import REGISTRY


# Hex patterns in Volatility output

# Common x86 and x64 markers
SHELLCODE_PATTERNS = (
    "90 90 90 90",   # NOP sled
    "55 8b ec",      # x86 function prologue
    "48 89 5c 24",   # x64 function prologue
    "31 c0",         # XOR EAX, EAX
    "33 c0",         # XOR EAX, EAX (variant)
    "0f 05",         # SYSCALL (x64)
    "ff e0",         # JMP RAX
    "ff d0",         # CALL RAX
    "ff e4",         # JMP RSP
    "eb fe",         # JMP $-2 (infinite loop, debugger artifact)
    "cd 2e",         # INT 2Eh (legacy syscall)
)

# PE magic + structure markers
PE_MAGIC          = "4d 5a"                                    # "MZ"
PE_DOS_STUB       = "54 68 69 73 20 70 72 6f 67 72 61 6d"      # "This program"
PE_NT_HEADER      = "50 45 00 00"                              # "PE\0\0"
PE_FULL_MARKERS   = (PE_DOS_STUB, PE_NT_HEADER)

# Scoring
THRESHOLD_EMIT = 6
SCORE_CAP      = 20


def _risk_from_score(score: int) -> str:
    if score >= 16: return "Critical"
    if score >= 10: return "High"
    if score >= 6:  return "Medium"
    return "Low"


def _match_patterns(hex_str: Optional[str], patterns: tuple[str, ...]) -> list[str]:
    """List patterns present in the hexadecimal dump."""
    if not hex_str:
        return []
    h = hex_str.lower()
    return [p for p in patterns if p in h]


def _snippet(hex_str: Optional[str], n: int = 200) -> str:
    if not hex_str:
        return ""
    return hex_str[:n] + ("..." if len(hex_str) > n else "")


# === Detector =================================================================

class ProcessInjectionSuspiciousDetector(Detector):
    name        = "process_injection_suspicious"
    category    = "injection"
    description = "Score suspicious memory regions and possible PE injection"
    raw_inputs  = ["malfind"]

    def run(self, docs, raw_inputs, ctx):
        malfind = raw_inputs.get("malfind", [])

        # Keep one finding per process and memory region.
        # value = (score, finding_dict)
        agg: dict[tuple, tuple[int, dict[str, Any]]] = {}

        for d in malfind:
            pid          = d.get("PID") or d.get("PID")
            process_name = d.get("Process") or d.get("Process") or "<unknown>"
            start_vpn    = d.get("Start VPN")
            end_vpn      = d.get("End VPN")
            protection   = d.get("Protection")
            vad_tag      = d.get("Tag")
            commit       = d.get("CommitCharge") or 0
            private_mem  = d.get("PrivateMemory")
            file_output  = d.get("File output")
            disasm       = d.get("Disasm")
            hexdump      = d.get("Hexdump")
            notes        = d.get("Notes")

            score = 0
            flags: list[str] = []
            rules: list[str] = []
            rationale: list[str] = []

            # R1 : DISASM_SUSP
            disasm_matches = _match_patterns(disasm, SHELLCODE_PATTERNS)
            if disasm_matches:
                score += 8
                flags.append("DISASM_SUSP"); rules.append("shellcode_in_disasm")
                rationale.append(f"Shellcode marker(s) in disasm: {', '.join(disasm_matches[:3])}")

            # R2 : HEXDUMP_SUSP
            hexdump_matches = _match_patterns(hexdump, SHELLCODE_PATTERNS)
            if hexdump_matches:
                score += 8
                flags.append("HEXDUMP_SUSP"); rules.append("shellcode_in_hexdump")
                rationale.append(f"Shellcode marker(s) in hexdump: {', '.join(hexdump_matches[:3])}")

            # R3 : PRV
            if file_output == "Disabled" and private_mem == 1:
                score += 4
                flags.append("PRV"); rules.append("private_unbacked_memory")
                rationale.append("Private memory region with no file backing")

            # R4 : LARGE_COMMIT
            try:
                commit_i = int(commit)
            except (TypeError, ValueError):
                commit_i = 0
            if commit_i > 5:
                score += 4
                flags.append("LARGE_COMMIT"); rules.append("large_commit_charge")
                rationale.append(f"High commit charge ({commit_i} pages)")

            # R5 PE signature in the hex dump or disassembly
            pe_in_hex    = PE_MAGIC in (hexdump or "").lower()
            pe_in_disasm = PE_MAGIC in (disasm or "").lower()
            if pe_in_hex or pe_in_disasm:
                score += 10
                flags.append("PE_MAGIC"); rules.append("pe_magic_bytes")
                where = "hexdump" if pe_in_hex else "disasm"
                rationale.append(f"PE magic bytes (4d 5a) detected in {where}")

                # R6 Additional PE structure markers
                combined = ((hexdump or "") + " " + (disasm or "")).lower()
                pe_full_matches = [m for m in PE_FULL_MARKERS if m in combined]
                if pe_full_matches:
                    score += 4
                    flags.append("PE_FULL"); rules.append("pe_structure_confirmed")
                    marker_label = "DOS stub" if PE_DOS_STUB in pe_full_matches else "PE header"
                    rationale.append(f"Full PE structure confirmed ({marker_label})")

            # Threshold
            if score < THRESHOLD_EMIT:
                continue

            score = min(score, SCORE_CAP)
            flag_str = ",".join(flags)

            f = Finding(
                detector=self.name, category=self.category,
                score=score, risk=_risk_from_score(score),
                indicator=f"Suspicious VAD in {process_name} (PID {pid}, VPN {hex(start_vpn) if start_vpn else '?'})",
                indicator_type="process_injection",
                rationale=rationale, matched_rules=rules, flags=flag_str,
                evidence={
                    "pid":            pid,
                    "process_name":   process_name,
                    "start_vpn":      start_vpn,
                    "end_vpn":        end_vpn,
                    "protection":     protection,
                    "vad_tag":        vad_tag,
                    "commit_charge":  commit_i,
                    "private_memory": private_mem,
                    "notes":          notes,
                    "hexdump_snippet": _snippet(hexdump, 200),
                    "source":         "volatility.malfind",
                },
                mitre_ids=["T1055"], mitre_names=["Process Injection"],
                timestamp=(ctx.dump_time.isoformat() if ctx.dump_time else None),
            )
            finding_dict = f.to_dict(ctx)

            # Group by PID and start address.
            key = (pid, start_vpn)
            prev = agg.get(key)
            if prev is None or score > prev[0]:
                agg[key] = (score, finding_dict)

        # Sort by descending score and then PID.
        findings = [v[1] for v in sorted(agg.values(), key=lambda x: (-x[0], x[1]["evidence"].get("pid") or 0))]
        return findings


REGISTRY.register(ProcessInjectionSuspiciousDetector())
