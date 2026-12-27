[Home](../README.md) / Elastic

# Send findings to Elasticsearch and Kibana

Start with the [installed CLI](first-case.md#4-install-the-cli-for-repeated-use) and a test deployment. The connector was exercised with Elasticsearch and Kibana 9.3.3.

## 1. Configure the destination

Copy [the configuration example](../.env.example) to `.env` in the working directory. Use `cp .env.example .env` in Bash or `Copy-Item .env.example .env` in PowerShell if no configuration exists yet.

Enter the service URLs and encoded API keys without an authorization scheme. Both services verify HTTPS certificates by default. Keep verification enabled in production. For isolated local testing, setting `ELASTIC_VERIFY_CERTS=false` or `KIBANA_VERIFY_CERTS=false` disables verification for that service only. Blank or unrecognized boolean values stop configuration. Omit the keys to use the secure defaults. Set the CA certificate paths if your services use a private CA. Never commit `.env`.

The CLI checks `analyzer/.env` before `.env`. CLI flags take precedence. Shell environment variables are not loaded by the configuration reader.

## Reuse a completed image run

Use the original case ID and output directory. With `--from-run`, memdfir reads the host ID from the current completed run. An explicit `--host-id` must match. A previous run opened in the interactive shell does not change this selection. The following preview reads both artifacts and findings from that run, without launching Volatility.

```sh
memdfir elk ingest --from-run --case-id CASE-042 --dry-run
```

For runs with `extraction.json`, a changed export file list blocks raw, normalized and entity replay. Check the destinations before removing `--dry-run`. Do not repeat the import after a successful `analyze --connector elk`. For a JSON-only run, specify `--input-dir` instead of `--from-run`.

## 2. Preview the synthetic case

```sh
memdfir elk status
memdfir detect --input-dir examples/demo --detector network_suspicious --case-id DEMO --host-id lab-host
memdfir elk ingest --input-dir examples/demo --case-id DEMO --host-id lab-host --source findings --dry-run
```

Check the cluster name and look for **one document** routed to `memory-dfir-alerts-network` with the default prefix. The preview does not index documents.

## 3. Import and verify

The following commands write to the configured stack. Review existing templates and saved objects first.

```sh
memdfir elk ingest --input-dir examples/demo --case-id DEMO --host-id lab-host --source findings
memdfir elk setup-views
```

In Kibana Discover, choose an alerts view. Include **15 January 2025 at 12:00 UTC** in the time range and filter with `case.id : "DEMO" and host.id : "lab-host"`. Look for `demo.exe`. Check `output/connectors/elk/reports/` if the import reports errors.

## 4. Choose how much to send

| Option | Data sent |
| --- | --- |
| `--source findings` | Alerts from the current completed run |
| `--source normalized` | ECS documents and process summaries on unfiltered runs |
| `--source entities` | Rebuild process summaries only |
| `--source raw` | Original plugin rows, which can contain sensitive data |
| `--source all` | Normalized events, raw records and findings (default). Unfiltered normalized ingestion includes process summaries when inventory exports are available. |

Use `memdfir elk setup-dashboards` to install the bundled dashboards. Some panels require normalized process data, which the network-only demo does not include.

Case IDs are fields in shared indices. The local run guard does not remove previously indexed alerts. Preview cleanup with `memdfir elk cleanup --dry-run`. Cleanup can affect **every case sharing a prefix**, including unrelated indices with the same prefix. Reserve a unique prefix and avoid overlapping names such as `team` and `team-east`.

Review the concrete indices, template, data views and saved objects before confirming. The CLI inventories them again and stops if the list changed. Pause concurrent writers during cleanup. Names alone cannot detect an index replaced under the same name. Use `--only-elastic` to leave Kibana untouched and `--keep-template` to preserve the template.

Custom prefixes use lowercase letters, digits, underscores and hyphens, starting with a letter or digit. Provision mappings and views separately for custom prefixes and pass `--no-setup-views` to `analyze`. Bundled template installation, Kibana setup and shared asset removal are reserved for `memory-dfir`.

## Retries and document identity

Each bulk action uses an explicit document ID. The ID combines a SHA-256 digest of the canonical document with its occurrence number within one input file. This keeps repeated identical rows in the source while making a retry of the same export idempotent. Field order in JSON objects does not affect the ID.

- The same case, host, dataset and document content target the same ID in a given index. Retrying an unchanged import updates the existing documents. An acknowledged write does not necessarily mean a new document.
- Changing a field, including a timestamp, changes the digest. Use a distinct case ID for independent captures. Replaying a smaller dataset does not delete older rows.
- Earlier versions used Elasticsearch-generated IDs. Reimporting those records can create duplicates. Validate migrations in an isolated index before switching data views.
- Writing explicit IDs requires permission to index existing documents. A create-only account cannot perform these retries.

## Process pivot

1. Open **Memory DFIR - Process pivot** in Kibana. Set the time range to include both capture and analysis times.
2. Narrow to one case and host. The process selector and the Investigation tree combine PsTree, PsList, PsScan and PsXView. Each page contains ten process instances. Select **Orphans only** before filtering by PID. Parent links are computed from the full supplied inventory before filtering or paging.
3. Click a process. In **Network connections and listeners**, inspect NetScan and NetStat records with local and remote addresses, ports, protocol and state. A listener is not an outbound connection. The count includes duplicate observations from different plugins.
4. Review **Token SIDs** and **Token privileges**. The user label is a SID-based candidate, not a confirmed owner. The enabled count excludes privileges that are merely present. A dash means no matching evidence. These three panels require raw ingestion in addition to normalized process records.
5. Remove the process filter chip before selecting another PID. Reused PIDs and multiple runs can share a case and host. Compare timestamps and names. The PID filter includes all matching lifetimes.

### Process summaries and upgrades

A full, unfiltered normalized ingest writes one document per process instance to `memory-dfir-entities`. Raw records remain in their original indices. The tree and picker now require this index. For old cases, rebuild only the summaries from the original exports with the same case, host and capture time. First inspect the planned count.

```bash
memdfir elk ingest --source entities --input-dir ./exports --case-id CASE-042 --host-id lab-host --dry-run
memdfir elk ingest --source entities --input-dir ./exports --case-id CASE-042 --host-id lab-host
memdfir elk setup-dashboards
```

Entity replay requires unfiltered exports. Omit `--filter`. Replace `--input-dir ./exports` with `--from-run` for the current image run. Use `--dump-time` if windows.info is unavailable. Without capture time, the process start is used where available. Rows without either timestamp are invisible to a dashboard time filter. Keep the original exports together. The collection fingerprint covers the inventory and contributing artifact files, so changing them creates a new collection. Replaying unchanged files with the same case and host updates the same entity IDs.

Vega requests up to 1,001 summaries to display 1,000 and detect another block. **Next block** applies an Elasticsearch filter after the last ordinal and entity ID. Remove the latest **After process** filter to step back. Remove all such filters before switching cases. **Orphans only** applies to the loaded block. For a full local list use `processes --enriched --orphans`. Results are live, so finish ingestion before paging. No change to Elasticsearch result windows is required.

For reused PIDs a tilde marks socket counts compatible with exactly one observed lifetime. Untimed or ambiguous evidence is excluded from instance counts. Selecting a PID still shows all matching raw records for the case and host, across lifetimes. Filter to a single collection when comparing snapshots. The collection fingerprint identifies exports, not a memory image hash.

The selector uses [Kibana's Vega filter function](https://www.elastic.co/docs/explore-analyze/visualize/custom-visualizations-with-vega). It requires normalized process data. For a raw-only run, use KQL instead.

Open an image investigation, select a process with `process 4242`, then type `kibana`. In a script, use `memdfir investigate --case CASE-042 kibana --pid 4242`. The command only prints KQL. Paste it into Discover with the `memory-dfir-all` data view or the **Memory DFIR - Process pivot** dashboard.

The dashboard also includes searches for findings, normalized process records and raw plugin evidence. The filter combines case and host with `process.pid`, `raw.PID` and `raw.Pid`. Set the time picker to include capture and analysis times. Multiple runs or reused PIDs can share these fields. Nested rows stored as serialized raw children are not searchable by their own PID.

Preview the updated bundle with `memdfir elk setup-dashboards --dry-run` before importing. The standard setup command can replace objects with matching IDs. Test in an isolated space and back up customizations first. Existing installations can use the generated query in Discover without importing dashboards.
