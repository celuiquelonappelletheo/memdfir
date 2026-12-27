"""Find registry hives visible to HiveScan but missing from HiveList."""
from __future__ import annotations

from analyzer.core.findings import Finding
from analyzer.detectors.base import Detector
from analyzer.detectors.registry import REGISTRY


SCORE_HIVE_ORPHAN = 7
RISK_HIVE_ORPHAN  = "High"


class HiveOrphanDetector(Detector):
    name        = "hive_orphan"
    category    = "persistence"
    description = "Registry hives found by HiveScan but missing from HiveList"
    raw_inputs  = ["registry.hivelist", "registry.hivescan"]

    def run(self, docs, raw_inputs, ctx):
        hl = raw_inputs.get("registry.hivelist", [])
        hs = raw_inputs.get("registry.hivescan", [])
        list_offsets: set[int] = set()
        for x in hl:
            try: list_offsets.add(int(x.get("Offset")))
            except (TypeError, ValueError): pass
        scan_offsets: set[int] = set()
        for x in hs:
            try: scan_offsets.add(int(x.get("Offset")))
            except (TypeError, ValueError): pass

        orphans = sorted(scan_offsets - list_offsets)
        findings = []
        for off in orphans:
            f = Finding(
                detector="hive_orphan", category=self.category,
                score=SCORE_HIVE_ORPHAN, risk=RISK_HIVE_ORPHAN,
                indicator=f"Offset {off}",
                indicator_type="registry.hive_orphan",
                rationale=["Hive page present in scan but absent from hivelist"],
                matched_rules=["hivescan_not_in_hivelist"],
                evidence={"offset": off, "source_plugin": "registry.hivescan"},
                mitre_ids=["T1014"], mitre_names=["Rootkit"],
            )
            findings.append(f.to_dict(ctx))
        return findings


REGISTRY.register(HiveOrphanDetector())
