# Changelog

## 0.3.1rc1 (private candidate)

- Fit categorical dashboard bars to the available width and include the offline demo and image policy in source archives.
- Reject ambiguous TLS verification settings while retaining explicit local overrides.
- Use the official Alpine 3.25 base and run the test suite under Python 3.14.
- Scan both container architectures and report the [accepted BusyBox findings](SECURITY.md#container-risk-acceptance).

- Reject Kibana redirects and invalid service URLs. Avoid copying rejected evidence or server response bodies into ingestion summaries.
- Prevent connector report collisions and reject redirected report directories.
- Improve handling of malformed exports and update the Docker runtime installer.

## 0.3.0 (2026-12-27)

- Share process summaries between `processes --enriched` and Kibana. Browse server-side blocks without loading raw artifacts into Vega. [Rebuild the entity index](docs/elastic.md#process-summaries-and-upgrades) before upgrading existing dashboards.

- Preserve orphaned and scan-only processes in the CLI and Kibana. Show network endpoints, likely accounts and token privileges alongside process evidence.

- Follow a PID across saved exports and findings, reverse-search DLLs, files and IP addresses, and generate a scoped Kibana query. Cache PID summaries in memory and select a PID on the new Kibana dashboard.

- **Migration** - JSON analysis now requires `--connector elk` for ingestion. Image analysis continues to default to local output.
- Check case paths before replay. Review the [cleanup scope](docs/elastic.md) before deleting shared data. Cleanup stops if the inventory changes.
- Pin CI actions and check tracked files for evidence and common credential patterns. See [Safe handling](SECURITY.md).

- Replace duplicate Amcache collection with a registry GetCellRoutine check, retain legacy selectors and verify the plugin catalog in CI. Use Node.js 24 actions and an isolated Docker runtime environment.
- Check prerequisites with `doctor`, recover host IDs during replay, monitor ingestion and write JSON execution reports.
- Show options, examples and related commands with `<command> --help` and suggest corrections for misspelled commands.
- Add recovery steps for image, symbol, case and connector failures. Avoid printing raw backend exceptions in CLI diagnostics.
- Navigate interactive results with `next`, `prev` and `back` without losing the selected filters or page.
- Summarize the five highest scores by default and browse individual detectors and plugin exports.
- Monitor parallel Volatility extraction in a live terminal panel or use `--no-progress` for line logs.
- Run `memdfir` without arguments for a grouped command overview and three examples in Python or Docker.
- Show tabular evidence, severity colors and Tab completion in the terminal. Group PID evidence by source.
- Record start time, duration, profile and status for new runs.
- Browse current and historical runs with `cases list` and `cases show`.
- Open a saved case with [investigate](docs/investigate.md) for interactive exploration or a single command.
- Filter alerts, review PID evidence, inspect process trees and sockets, build a UTC timeline, search artifacts and export matching records as NDJSON.
- Existing 0.2.0 case folders are supported without migration.

## 0.2.0

Check your installation with `memdfir --version`.

### Investigate a capture

Install with `python -m pip install ".[image]"` or build with `docker compose build`. Both options include Volatility 3. No manual JSON export is required.

- Run `memdfir analyze --image capture.raw --case-id CASE-001` to collect 56 Windows artifacts and run six detectors.
- Add `--profile triage` for the 11-plugin collection or use `--plugins` for a custom list. Check extraction.json for optional plugin failures.
- Use `--jobs 2` to run multiple plugins concurrently. Increase to four only if memory and storage allow.
- Keep existing exports with `memdfir detect --input-dir input`.

### Share results with the team

Configure the Elastic connector and use `--connector elk` during analysis. Preview an existing run with `memdfir elk ingest --from-run --case-id CASE-001 --dry-run` before sending it. Replaying a run uses stable document IDs. Older documents indexed with automatic IDs are unaffected and can still duplicate on reimport.
