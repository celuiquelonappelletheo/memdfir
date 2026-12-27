[Home](../README.md) / First investigation

# From a memory capture to a finding

## Automatic extraction

From the repository root in an activated virtual environment, install the optional Volatility 3 integration and point memdfir at a Windows capture.

```sh
python -m pip install ".[image]"
memdfir analyze --image "capture.raw" --case-id CASE-042 --host-id lab-host
```

To save time, add `--detector network_suspicious` to extract just Windows information and network sockets. With no filter, memdfir runs the full 56-plugin investigation profile. Use `--profile triage` to limit extraction to Windows information and the ten inputs needed by the six detectors. Keep companion files next to the original capture.

- `--vol-path /path/to/vol.py` selects a trusted local script or executable. By default memdfir looks for `vol` beside Python and then on PATH.
- `--vol-offline` disables online symbol lookup. Prepare the required symbols beforehand.
- `--vol-timeout 3600` allows up to one hour per plugin. The default is 1800 seconds.
- `--connector elk` explicitly sends raw exports, normalized documents and findings to the configured stack. Without it, both images and existing JSON exports stay local. Add the flag to JSON pipelines that previously relied on automatic ingestion.

The run stores JSON and diagnostic files under `output/findings/case-CASE-042/<run>/exports/`. Treat these exports as sensitive. A failed triage plugin or first selected plugin blocks findings ingestion. A failed enrichment plugin is recorded in `extraction.json` and the remaining exports still proceed to detection. Review the extraction summary separately from the detector summary. Inspect the corresponding `.stderr.txt` and `.partial` files. To retry with fewer plugins, select a detector. Do not combine `--image` with `--input-dir`.

Continue to [reading the evidence](#3-read-the-evidence) or follow the manual alternative below.

## Choose Volatility plugins

The [plugin catalog](plugins.md) lists the 56 plugins in the default full profile and the 11 in triage. Use `memdfir list` to see their short names, full Volatility names and detector dependencies.

```sh
# Choose one of the two built-in profiles
memdfir analyze --image capture.raw --profile full --jobs 4
memdfir analyze --image capture.raw --profile triage

# Exact selection, including capture time metadata
memdfir analyze --image capture.raw --plugins info,netscan,malfind

# Start from the default list and remove two plugins
memdfir analyze --image capture.raw --exclude-plugins malfind,psscan

# Reuse a JSON profile
memdfir analyze --image capture.raw --plugin-config examples/plugins.json
```

You can exclude plugins from a profile. An exact list replaces the profile, so do not pass both. A [profile](../examples/plugins.json) contains either `{"plugins":["info","netscan","malfind"]}` or `{"exclude_plugins":["malfind"]}`. Duplicate names run once. An exact selection omits `info` unless listed. Use `--dump-time` if you already know the capture timestamp.

By default, detectors missing an export are skipped. A selection such as `pslist` alone saves the export but returns 1 because no detector can complete. If you explicitly request a detector with `--detector`, memdfir checks its prerequisites before launching Volatility. A detector filter alone selects its dependencies and `info`. Use `--profile full --detector network_suspicious` to collect all artifacts but run only network detection. Unknown names and conflicting options return 2.

## Manual alternative

Already have a NetScan JSON export? Save it as `input/image.vmem_netscan.json` and [skip to step 2](#2-run-the-detector). Use a fresh input directory for each capture.

## 1. Export network connections

With Volatility 3 installed separately, run this example in Bash from the repository root. Replace the sample path with your capture path.

```bash
mkdir -p input
vol -f /path/to/capture.vmem -r json windows.netscan.NetScan > input/image.vmem_netscan.json
```

The `>` operator saves the plugin output to disk. Check that the file contains a JSON array before continuing. If Volatility reports an error, fix the export first. memdfir cannot regenerate it.

The filename prefix `image.vmem_` stays the same even for a dump named `capture.dmp`. Only the plugin suffix changes. Save UTF-8 JSON, with diagnostics in a separate file. The [included example](../examples/demo/image.vmem_netscan.json) shows the expected field names.

## 2. Run the detector

```sh
python -m analyzer.cli detect --input-dir input --case-id CASE-042 --host-id lab-host
```

With only `netscan` present, expect `ok=1 skipped=5 failed=0`. Zero findings is a valid result. It means no supplied row met the detector threshold. To run just the network check, append `--detector network_suspicious`.

## 3. Read the evidence

Open `output/findings/case-CASE-042/current`. Its one-line value names the run folder beside it. In that folder, open `network_suspicious.ndjson`. This excerpt comes from the README demo.

```json
{
  "risk": "High",
  "score": 12,
  "matched_rules": ["unexpected_listener"],
  "rationale": ["demo.exe listening on sensitive port 3389"],
  "evidence": {"pid": 4242, "owner": "demo.exe", "local_port": 3389}
}
```

Compare the socket with the original row. Look for its owner in `pslist` and `pstree` from the same capture. Record why the service is expected or unexpected on that host. Treat MITRE ATT&CK mappings as investigation leads.

## 4. Install the CLI for repeated use

The local demo runs directly from source. Installing the package adds the `memdfir` command, Volatility 3 and dependencies for [Elastic](elastic.md).

**Linux, macOS or WSL**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ".[image]"
memdfir list
```

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".[image]"
.\.venv\Scripts\memdfir.exe list
```

In PowerShell without activation, use `.\.venv\Scripts\memdfir.exe` wherever the guides say `memdfir`.

## Common problems

| Symptom | Check |
| --- | --- |
| `No module named analyzer` | Run from the directory containing `pyproject.toml`. |
| All detectors skipped | Verify `--input-dir`, the fixed filename prefix and [required plugins](reference.md). |
| JSON parsing failed | Check for an empty export, a diagnostic banner or an encoding other than UTF-8. |
| Findings ingestion refused | Check the case and host. Rerun detection after fixing errors or changing inputs. |
| No alerts in Kibana | Check the capture date, case filter and [import report](elastic.md). |

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Memory image missing or empty | Check the file size and the path passed to `--image`. Compose mounts the input folder at `/evidence`. |
| Volatility executable missing | Run `vol --help` in the same environment or use `--vol-path` with the executable or Python script. |
| Windows symbols unavailable | Check the symbol cache used by the selected Volatility installation. If network access is permitted, run once without `--vol-offline`. |
| Plugin timeout | Review its stderr file. Reduce `--jobs` or increase `--vol-timeout` in seconds. |
| Missing inputs | Check `memdfir list` for detector requirements and confirm the original JSON filenames. |
| Incomplete case | Run `memdfir cases list --all-runs` with the correct output directory. Select a completed run explicitly. |
| Elastic authentication or TLS failure | Verify credentials, roles, service hostname and CA path in the environment running memdfir. Use `memdfir elk status` to check connectivity. |

Keep plugin diagnostics, local reports and evidence private. Review and redact sensitive data before sharing logs.
