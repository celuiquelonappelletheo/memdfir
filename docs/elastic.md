[Home](../README.md) / Elastic

# Send findings to Elasticsearch and Kibana

Start with the [installed CLI](first-case.md#4-install-the-cli-for-repeated-use) and a test deployment. The connector was exercised with Elasticsearch and Kibana 9.3.3.

## 1. Configure the destination

Copy [the configuration example](../.env.example) to `.env` in the working directory. Use `cp .env.example .env` in Bash or `Copy-Item .env.example .env` in PowerShell if no configuration exists yet.

Enter the service URLs and encoded API keys without an authorization scheme. Keep TLS certificate verification enabled. Set the CA certificate paths if your services use a private CA. Never commit `.env`.

The CLI checks `analyzer/.env` before `.env`. CLI flags take precedence. Shell environment variables are not loaded by the configuration reader.

## Reuse a completed image run

Use the original case ID and output directory. With `--from-run`, memdfir reads the host ID from the current completed run. An explicit `--host-id` must match. A previous run opened in the interactive shell does not change this selection. The following preview reads both artifacts and findings from that run, without launching Volatility.

```sh
memdfir elk ingest --from-run --case-id CASE-042 --dry-run
```

For runs with `extraction.json`, a changed export file list blocks raw and normalized replay. Check the destinations before removing `--dry-run`. Do not repeat the import after a successful `analyze --connector elk`. For a JSON-only run, specify `--input-dir` instead of `--from-run`.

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
| `--source normalized` | ECS documents for supported plugins |
| `--source raw` | Original plugin rows, which can contain sensitive data |
| `--source all` | All three sources, also the default when omitted |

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
