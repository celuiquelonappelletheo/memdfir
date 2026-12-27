"""Score network listeners, outbound connections and socket counts using VolMemLyzer heuristics. Ignore closed sockets and deduplicate endpoint pairs."""
from __future__ import annotations

import ipaddress
from typing import Any, Optional

from analyzer.core.findings import Finding
from analyzer.detectors.base import Detector
from analyzer.detectors.registry import REGISTRY


# Constants

SYSTEM_OWNERS = frozenset({
    "system", "services.exe", "lsass.exe", "wininit.exe",
    "svchost.exe", "spoolsv.exe",
})

LOLBIN_CLIENTS = frozenset({
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe",
})

ADMIN_PORTS_OUTBOUND = frozenset({445, 3389, 23})
ADMIN_PORTS_LISTEN   = frozenset({3389, 445, 139})

COMMON_PORTS = frozenset({
    80, 443, 53, 123, 25, 110, 995, 143, 993, 3389, 445, 139,
    22, 21, 23, 587, 465, 389, 636, 135, 137, 138,
    3306, 1433, 1521, 5432, 27017, 8080, 8443,
})

SUSPICIOUS_PORTS = frozenset({4444, 1337, 6969, 2222, 9001, 6667, 6666})

BENIGN_UDP_PORTS = frozenset({5353, 5355, 1900, 123})  # mDNS, LLMNR, SSDP, NTP

SKIP_STATES = frozenset({
    "CLOSED", "CLOSE_WAIT", "TIME_WAIT",
    "FIN_WAIT1", "FIN_WAIT2", "LAST_ACK",
})

EPHEMERAL_PORT_MIN = 49152

# Scoring
THRESHOLD_EMIT = 6
SCORE_CAP      = 20


# === Helpers ==================================================================

def _is_private_ip(ip: str) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _is_loopback(ip: str) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _risk_from_score(score: int) -> str:
    if score >= 16: return "Critical"
    if score >= 10: return "High"
    if score >= 6:  return "Medium"
    return "Low"


_NETSCAN_KEY_MAP = {
    "state": "State", "proto": "Proto", "created": "Created",
    "owner": "Owner",  # process owner
}

def _ng(doc: dict, key: str, default=None):
    """Read a NetScan field by logical name."""
    return doc.get(_NETSCAN_KEY_MAP.get(key, key), default)


# VolMemLyzer network scoring

def _score_connection(doc: dict, per_pid: dict, per_remote_pub: dict) -> tuple[int, list[str], list[str]]:
    """Return the score, rationale and matched rules."""
    score = 0
    why: list[str] = []
    rules: list[str] = []

    state = (_ng(doc, "state") or "").upper()
    proto = (_ng(doc, "proto") or "").upper()
    la    = doc.get("LocalAddr") or ""
    fa    = doc.get("ForeignAddr") or ""
    lp_i  = doc.get("LocalPort") or 0
    fp_i  = doc.get("ForeignPort") or 0
    owner = (doc.get("Owner") or "").lower()
    pid   = doc.get("PID")

    public_remote     = fa and not _is_private_ip(fa) and not _is_loopback(fa)
    conn_count        = per_pid.get(pid or 0, 0)
    same_remote_count = per_remote_pub.get(fa, 0)

    # ---- TCP rules ----
    if proto.startswith("TCP"):

        # R1 UnexpectedListener (+12)
        if state in ("LISTENING", "LISTEN"):
            if lp_i in ADMIN_PORTS_LISTEN and owner and owner not in SYSTEM_OWNERS:
                score += 12; rules.append("unexpected_listener")
                why.append(f"{owner or 'Unknown'} listening on sensitive port {lp_i}")

            # R2 HighPortListener (+10)
            if lp_i >= EPHEMERAL_PORT_MIN and owner and owner not in SYSTEM_OWNERS and not _is_loopback(la):
                score += 10; rules.append("high_port_listener")
                why.append(f"High-port listener {lp_i} by non-system owner ({owner})")

        # R3 Established public connection without a PID (+12)
        if state == "ESTABLISHED" and public_remote and (pid in (None, 0)):
            score += 12; rules.append("public_no_pid")
            why.append(f"Public ESTABLISHED with no PID to {fa}")

        # R4 AdminPortOutbound (+12)
        if state in ("ESTABLISHED", "SYN_SENT") and public_remote and fp_i in ADMIN_PORTS_OUTBOUND:
            score += 12; rules.append("admin_port_outbound")
            why.append(f"Outbound to admin port {fp_i} on public IP {fa}")

        # R5 LOLBINOutbound (+10)
        if state in ("ESTABLISHED", "SYN_SENT") and public_remote and owner in LOLBIN_CLIENTS:
            score += 10; rules.append("lolbin_outbound")
            why.append(f"LOLBin ({owner}) connecting to public {fa}")

        # R6 BadPort (+10) / R7 UncommonPort (+8)
        if state in ("ESTABLISHED", "SYN_SENT") and public_remote and fp_i:
            if fp_i in SUSPICIOUS_PORTS:
                score += 10; rules.append("suspicious_dest_port")
                why.append(f"Known suspicious dest port {fp_i}")
            elif fp_i not in COMMON_PORTS:
                score += 8; rules.append("uncommon_dest_port")
                why.append(f"Uncommon dest port {fp_i} to public {fa}")

        # R8 Boost public connections with another signal (+6)
        cosignal_rules = {
            "unexpected_listener", "high_port_listener", "admin_port_outbound",
            "lolbin_outbound", "suspicious_dest_port", "uncommon_dest_port",
        }
        if state == "ESTABLISHED" and public_remote and any(r in rules for r in cosignal_rules):
            score += 6; rules.append("established_public_with_cosignal")
            why.append(f"Established to public IP {fa} (with co-signals)")

    # ---- UDP rules ----
    if proto.startswith("UDP"):
        # Skip benign UDP services (mDNS, LLMNR, SSDP, NTP)
        is_benign_udp = lp_i in BENIGN_UDP_PORTS and owner in ("svchost.exe", "system")
        if not is_benign_udp:
            # R9 UDPAnyHighPort (+4)
            if la in ("0.0.0.0", "::") and lp_i >= EPHEMERAL_PORT_MIN and owner and owner not in SYSTEM_OWNERS:
                score += 4; rules.append("udp_wildcard_high_port")
                why.append(f"UDP wildcard high-port {lp_i} by non-system ({owner})")

    # ---- VOLUME signals ----
    # R10 Connection burst (+8) or high volume (+6)
    if conn_count >= 50:
        score += 8; rules.append("conn_burst")
        why.append(f"Process has {conn_count} sockets")
    elif conn_count >= 15:
        score += 6; rules.append("many_conns")
        why.append(f"Process has {conn_count} sockets")

    # R11 ToSameRemote (+8)
    if public_remote and same_remote_count >= 8:
        score += 8; rules.append("to_same_remote")
        why.append(f"Multiple sockets ({same_remote_count}) to same remote {fa}")

    # Loopback pair on uncommon ports
    if _is_loopback(la) and fa and _is_loopback(fa) and lp_i and fp_i \
       and lp_i not in COMMON_PORTS and fp_i not in COMMON_PORTS:
        score += 2; rules.append("loopback_pair_uncommon")
        why.append("Loopback pair on uncommon ports (possible IPC)")

    return min(score, SCORE_CAP), why, rules


# === MITRE mapping ============================================================

def _mitre_for_rules(rules: list[str]) -> tuple[list[str], list[str]]:
    ids: list[str] = []
    names: list[str] = []
    rset = set(rules)
    if rset & {"unexpected_listener", "high_port_listener"}:
        ids.append("T1021"); names.append("Remote Services")
    if rset & {"admin_port_outbound", "lolbin_outbound", "established_public_with_cosignal"}:
        ids.append("T1041"); names.append("Exfiltration Over C2")
    if rset & {"suspicious_dest_port", "uncommon_dest_port"}:
        ids.append("T1571"); names.append("Non-Standard Port")
    if rset & {"udp_wildcard_high_port"}:
        ids.append("T1095"); names.append("Non-Application Layer Protocol")
    if not ids:
        ids.append("T1046"); names.append("Network Service Discovery")
    return ids, names


# === Detector =================================================================

class NetworkSuspiciousDetector(Detector):
    name        = "network_suspicious"
    category    = "network"
    description = "VolMemLyzer network scoring (T1571/T1095/T1041/T1021)"
    raw_inputs  = ["netscan"]

    def run(self, docs, raw_inputs, ctx):
        conns = raw_inputs.get("netscan", [])
        if not conns:
            return []

        # === Pre-aggregations ===
        per_pid: dict[int, int] = {}
        per_remote_pub: dict[str, int] = {}
        for d in conns:
            pid = d.get("PID")
            if pid is not None:
                per_pid[pid] = per_pid.get(pid, 0) + 1
            state = (_ng(d, "state") or "").upper()
            fa = d.get("ForeignAddr") or ""
            if state in ("ESTABLISHED", "SYN_SENT") and fa \
               and not _is_private_ip(fa) and not _is_loopback(fa):
                per_remote_pub[fa] = per_remote_pub.get(fa, 0) + 1

        # === Pre-filter + dedupe ===
        seen: set[tuple] = set()
        findings: list[dict[str, Any]] = []

        for d in conns:
            state = (_ng(d, "state") or "").upper()
            if state in SKIP_STATES:
                continue
            la = d.get("LocalAddr") or ""
            fa = d.get("ForeignAddr") or ""
            lp = d.get("LocalPort") or 0
            fp = d.get("ForeignPort") or 0
            proto = (_ng(d, "proto") or "").upper()
            key = (la, lp, fa, fp, proto, state)
            if key in seen:
                continue
            seen.add(key)

            score, why, rules = _score_connection(d, per_pid, per_remote_pub)
            if score < THRESHOLD_EMIT:
                continue

            mitre_ids, mitre_names = _mitre_for_rules(rules)

            indicator = (
                f"{proto} {la}:{lp} -> {fa}:{fp} ({state}) "
                f"by {d.get('Owner') or '?'}"
                f" (PID {d.get('PID')})"
            )

            transport = ("tcp" if (_ng(d, "proto") or "").upper().startswith("TCP")
                         else ("udp" if (_ng(d, "proto") or "").upper().startswith("UDP") else None))
            ntype = ("ipv4" if "V4" in (_ng(d, "proto") or "").upper()
                     else ("ipv6" if "V6" in (_ng(d, "proto") or "").upper() else None))

            f = Finding(
                detector=self.name, category=self.category,
                score=score, risk=_risk_from_score(score),
                indicator=indicator, indicator_type="network_connection",
                rationale=why, matched_rules=rules,
                evidence={
                    "pid":               d.get("PID"),
                    "owner":             d.get("Owner"),
                    "local_ip":          la or None,
                    "local_port":        lp or None,
                    "foreign_ip":        fa or None,
                    "foreign_port":      fp or None,
                    "state":             state,
                    "proto":             proto,
                    "transport":         transport,
                    "ip_type":           ntype,
                    "pid_conn_count":    per_pid.get(d.get("PID"), 0),
                    "same_remote_count": per_remote_pub.get(fa, 0),
                    "source":            "volatility.netscan",
                },
                mitre_ids=mitre_ids, mitre_names=mitre_names,
                timestamp=d.get("Created"),
            )
            findings.append(f.to_dict(ctx))

        findings.sort(key=lambda x: -x["score"])
        return findings


REGISTRY.register(NetworkSuspiciousDetector())
