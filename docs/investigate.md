[Home](../README.md) / [First investigation](first-case.md) / Explore a saved case

# Explore a saved case

Start with the included network example. Run these commands from the repository root after installing memdfir. No capture, Volatility installation or Elastic server is needed for this example.

```sh
memdfir detect --input-dir examples/demo --detector network_suspicious --case-id DEMO
memdfir cases list
memdfir cases show DEMO
memdfir investigate --case DEMO --input-dir examples/demo
```

At the prompt, try the following commands. The sample contains one high-risk listener on port 3389.

```text
overview
findings --severity high
network --pid 4242
process --pid 4242
search "demo.exe"
exit
```

## Get help in the prompt

Type `help` to list commands. Append `--help` to any command for options, examples and related commands.

```text
plugin --help
detector --help
network --help
```

Examples use sample names and PIDs. Check `plugins` and `detectors` for the data available in this run. If you type `plugn pslist`, the prompt suggests `plugin` and waits for your next command. Suggestions never execute automatically. Help and spelling suggestions preserve your current page, filters and history.

## Navigate without repeating filters

The prompt shows the case, current view and selected detector, plugin or PID. For example, on an image run with more than ten processes, try the following sequence. Replace 4242 with a PID from the second page.

```text
plugin pslist --limit 10
next
process --pid 4242
back
prev
```

- `next` and `prev` change the page while keeping filters and page size. The footer shows the displayed row range and the available directions.
- `back` restores the previous view at its last page position. In this example it returns to rows 11–20 of pslist. Page changes do not add history entries.
- `overview` opens the case summary. Tab completion includes the navigation commands.
- The session remembers up to 50 views in memory. An export never enters the history, so going back cannot repeat a file write. Previous views are read again from disk.

These shortcuts are interactive only. Scripts continue to use `--limit` and `--offset`.

## From an alert to the raw evidence

At the prompt, list the detectors that ran and the plugins that produced data. Press Tab after `detector ` or `plugin ` to complete names. The demo supports all four commands below.

```text
detectors
detector network_suspicious --severity high
plugins
plugin netscan --pid 4242
```

A detector returns ranked findings and reasons. A plugin returns observations, including records that triggered no alerts. A detector can have zero findings even when its input contains many records. Use the short export name, such as `pslist` or `registry.hivelist`. The plugin PID filter matches the literal PID field. Displayed values longer than 240 characters are abbreviated. Export to preserve the complete values.

For new image runs, `plugins` shows top-level row counts. A dash means no count was recorded. Nested plugin results are expanded into individual records in the plugin view and NDJSON export. Use the original JSON to retain the hierarchy.

```sh
memdfir investigate --case CASE-042 detector process_suspicious --limit 5
memdfir investigate --case CASE-042 plugin pslist --export output/processes.ndjson
```

## Tables and completion

In an interactive terminal, press Tab to complete commands and options. After `--severity` or `--pid`, suggestions come from the saved findings. You can still enter any PID. Set `NO_COLOR=1` to disable severity colors. Redirected output stays plain. The prompt falls back to basic input when running from source without prompt-toolkit.

`process --pid 4520` groups the current page by source and shows process details, command lines, endpoints, memory ranges and alert reasons when available. Addresses are shown in hexadecimal. NDJSON exports retain the original fields and values.

## Reopen an image analysis

```sh
memdfir investigate --case CASE-042
```

Image analyses store their exports alongside the findings. The prompt stays on the selected run even if a new investigation starts. Use `help`, `network --help` or `exit`. Quote terms or paths containing spaces. The prompt does not run shell commands.

| Command | Data and interpretation |
| --- | --- |
| `overview` | Host, run ID, counts by risk and detector, and available exports. |
| `findings --pid 4520` | Alerts with a matching evidence PID, sorted by score. Severity is an exact, case-insensitive match. |
| `processes --suspicious` | Rows in pslist whose PID appears in any alert. Omit the flag for all pslist rows. |
| `process --pid 4520` | Matching pslist, psscan, cmdline, netscan, netstat, malfind and finding records. Compare timestamps and names because PIDs can be reused. |
| `tree` | The hierarchy recorded by pstree. Its coverage can differ from pslist. |
| `network --pid 4520` | Socket records from netscan and netstat. Both plugins can report the same connection. |
| `timeline --pid 4520` | Process creation and exit from pslist plus socket creation from netscan and netstat. All times are UTC. Timestamps without an offset are treated as UTC. Missing or invalid times are skipped. |
| `search "powershell"` | Case-insensitive literal search across serialized finding and artifact records, including field names. Each plugin file is loaded separately. Matches can appear in multiple sources. |

## Run one command or export results

Place case options before the view name. Each result view displays 25 rows by default. Page with `--limit` and `--offset`.

```sh
memdfir investigate --case CASE-042 findings --severity high --limit 10
memdfir investigate --case CASE-042 findings --severity high --offset 10
memdfir investigate --case CASE-042 network --export output/sockets.ndjson
```

`--export` writes **all filtered matches**, ignoring display pagination. Choose a new filename outside findings and source exports. Existing files are never overwritten. Raw evidence can contain secrets. Protect exported files accordingly.

## Run history and external evidence

```sh
memdfir cases list --all-runs --output-dir output
memdfir cases show CASE-042 --run RUN_ID
memdfir investigate --case CASE-042 --run RUN_ID findings
```

The listing sorts by start time, newest first. New runs store their UTC start, elapsed seconds, host, effective collection profile and status in `run.json`. Duration covers extraction and detection, excluding ELK ingestion. The profile is `full`, `triage`, `custom` or `exports` for pre-existing JSON. Older runs can recover the profile from `extraction.json`. Missing values appear as a dash.

Status reflects the last saved state. A run can be running, completed, partial (optional extraction failures), failed or interrupted. A hard shutdown may leave a running status. Unavailable indicates missing or inconsistent results without a usable status.

Replace RUN_ID with the 32-character ID from the listing. The default opens the current run. An incomplete or inconsistent current run is marked unavailable. An older completed run can be opened explicitly. This does not move the current pointer or change what ELK ingests.

For a case created by `detect`, findings are saved but the original JSON files stay in place. Pass `--input-dir` to read those files. Verify their provenance yourself. The case manifest does not authenticate external files. Runs with embedded exports reject an alternate directory.

## Docker Compose

```sh
docker compose run --rm memdfir cases list
docker compose run --rm memdfir investigate --case CASE-042
docker compose run --rm memdfir investigate --case CASE-042 findings --export /work/output/alerts.ndjson
```

Compose mounts the host output directory at `/work/output`. Use a terminal for the prompt or use a single view in scripts. None of these commands starts extraction or sends data to ELK.
