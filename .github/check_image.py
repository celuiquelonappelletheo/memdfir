"""Evaluate the complete Trivy inventory without hiding accepted findings."""
import json
import sys
from pathlib import Path

BUSYBOX = {"busybox", "busybox-binsh", "ssl_client"}
ACCEPTED = {
    "CVE-2026-124747": "HIGH",
    "CVE-2026-38753": "MEDIUM",
    "CVE-2026-38755": "MEDIUM",
    "CVE-2025-60876": "LOW",
}


def check(report):
    os_info = report["Metadata"]["OS"]
    inventory = set()
    blocked = accepted = 0
    for result in report["Results"]:
        kind = result["Type"]
        for package in result.get("Packages", []):
            inventory.add((kind, package["Name"], package["Version"]))
        for finding in result.get("Vulnerabilities", []):
            cve = finding["VulnerabilityID"]
            name = finding["PkgName"]
            version = finding["InstalledVersion"]
            severity = finding["Severity"]
            allowed = (
                os_info["Family"] == "alpine" and os_info["Name"] == "3.25.1"
                and result["Class"] == "os-pkgs" and kind == "alpine"
                and name in BUSYBOX and version == "1.38.0-r9"
                and (kind, name, version) in inventory
                and cve in ACCEPTED and severity == ACCEPTED[cve]
            )
            if allowed:
                accepted += 1
            else:
                blocked += 1
            print("ACCEPTED" if allowed else "BLOCKED", cve, severity, name, version,
                  "fix", finding.get("FixedVersion") or "unavailable")
    required = {("alpine", "busybox"), ("alpine", "python3"),
                ("python-pkg", "memdfir"), ("python-pkg", "volatility3")}
    if not required.issubset({(kind, name) for kind, name, _ in inventory}):
        raise ValueError("Incomplete OS or Python inventory")
    print(f"Package findings accepted={accepted} blocked={blocked}")
    return blocked == 0


if __name__ == "__main__":
    sys.exit(0 if check(json.loads(Path(sys.argv[1]).read_text("utf-8-sig"))) else 1)
