# memdfir

Triage Windows memory artifacts from Volatility 3 JSON exports. Six detectors produce ranked findings with evidence, matched rules and MITRE ATT&CK references. Review them locally as NDJSON or send them to Elasticsearch and Kibana.

[Guide en français](docs/guide-fr.md) · [Detector reference](docs/reference.md) · [Elastic setup](docs/elastic.md)

## Try a synthetic case

Use Python 3.10 or later. Run these commands from the repository root.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install .
memdfir detect --input-dir examples/demo --case-id DEMO --detector network_suspicious
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` instead of `source`. The demo works offline after installation.

```text
[SUMMARY] ok=1 skipped=0 failed=0 findings=1
[High    ] [score=12] TCPV4 0.0.0.0:3389 -> 0.0.0.0:0 (LISTENING) by demo.exe (PID 4242)
```

The synthetic process listens on an administrative port. Review the process identity and the host's expected services before drawing conclusions. A score measures a rule match and does not establish compromise.

## Analyze an investigation

1. Acquire memory and run Volatility 3 separately. Export each plugin as a UTF-8 JSON array. For example, save `windows.netscan.NetScan` output as `input/image.vmem_netscan.json`. Keep diagnostic messages out of the JSON.
2. Keep one acquisition per input directory. Assign a unique case ID to each investigation and specify the host explicitly.
3. List the plugin requirements and run detection.

```bash
memdfir list
memdfir detect --input-dir input --case-id CASE-042 --host-id lab-host
```

Review `output/findings/case-CASE-042/current` for the run ID. Open the corresponding subdirectory to inspect `manifest.json` and each detector's NDJSON. Missing plugins skip dependent detectors. An error or a run with no successful detectors blocks findings ingestion.

## Development

```bash
python -m unittest discover -s tests -v
```

The tests use temporary directories. The GitHub Actions workflow also installs the package and runs the synthetic case. Keep dumps, real exports, credentials, reports and screenshots with case data outside version control.

## Acknowledgments

This project consumes [Volatility 3](https://github.com/volatilityfoundation/volatility3) output. Several detector modules reference scoring logic from [VolMemLyzer](https://github.com/ahlashkari/VolMemLyzer). Review the source comments for attribution.
