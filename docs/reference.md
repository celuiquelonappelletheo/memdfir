[Home](../README.md) / [First investigation](first-case.md) / [Elastic](elastic.md)

# Detector reference

## Detectors

All detectors read raw Volatility 3 JSON from `input/image.vmem_<plugin>.json`.

| Detector                       | Category    | Plugin inputs                                  | MITRE                       | What it scores                                                                                                                          |
|--------------------------------|-------------|-------------------------------------------------|-----------------------------|-----------------------------------------------------------------------------------------------------------------------------------------|
| `hive_orphan`                  | persistence | registry.hivelist + registry.hivescan           | T1014                       | Hives found by pool scanning but absent from the live hive list (anti-hiding signal).                                                    |
| `process_suspicious`           | process     | pslist + psscan + psxview + pstree              | T1014, T1036, T1055, T1574  | Hidden from EPROCESS, psxview inconsistency, orphan parent, suspicious path, high entropy or non-ASCII name, child of critical parent.   |
| `process_injection_suspicious` | injection   | malfind                                         | T1055                       | Shellcode markers, private unbacked memory, large commit charge, PE magic bytes (MZ) with confirmation.                                  |
| `network_suspicious`           | network     | netscan                                         | T1571, T1095, T1041, T1021  | Listeners on admin ports by non-system owners, public ESTABLISHED with no PID, LOLBin clients, suspicious destination ports.             |
| `scheduled_task_suspicious`    | persistence | scheduled_tasks                                 | T1053.005, T1059, T1218     | Encoded PowerShell, IEX, base64, script payloads, non-system action paths, LOLBin synergy, autostart triggers, privileged principals.    |
| `userassist_suspicious`        | persistence | registry.userassist                             | T1204                       | Known offensive tool names, Temp/Downloads/Desktop/Public/Recycle/Startup paths, script extensions, usage count boost.                   |

## Detection runs and ingestion

Use the same case and host for both commands. Run detection again whenever
you change the input files, including after upgrading from flat NDJSON output.

```bash
memdfir detect --case-id CASE-042 --host-id server01
memdfir elk ingest --case-id CASE-042 --host-id server01 --source findings --dry-run
```

Each detection starts a new directory under `output/findings/case-<id>/`.
The `current` file selects the latest started run for that case, across hosts.
Only runs with a completed manifest can be ingested. Old runs and legacy
flat files are retained until cleanup. Use distinct case IDs for independent
investigations. Avoid concurrent runs for the same case. Case IDs accept
ASCII letters, digits, underscores, hyphens and internal dots (120 characters max).

The summary counts successful, skipped and failed detectors. Missing inputs
skip the affected detectors. If at least one succeeds and none fail, only
the successful results are published, even for a filtered run or zero alerts.
Any failure or all detectors skipped returns 1 and blocks findings ingestion.
Raw and normalized sources alone do not require a detection run.

## Investigating a finding

Start with `indicator` and `rationale`. Compare `matched_rules` and `evidence` with the original plugin rows. Use `_meta` to identify the host, case and detector. Record any assumptions about missing data. Corroborate suspicious observations with independent artifacts.

The current pointer is scoped to the case. Detection does not monitor file changes. Rerun detection after changing any inputs. Historical runs consume disk space. The cleanup command can remove all local cases, so preview its scope with `memdfir outputs cleanup --dry-run`.
