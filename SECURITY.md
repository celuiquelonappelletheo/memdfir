# Safe handling

Memory images and their exports can contain credentials, personal data and internal infrastructure details. Treat the entire case directory, reports, terminal recordings and logs as sensitive.

## Before running a case

- Use an isolated, unprivileged workspace. Keep evidence read-only and restrict access to the output directory. Set retention and backup rules before collecting data.
- Use trusted Volatility installations, plugins and symbol caches. The executable selected by `--vol-path` runs with your permissions. Inspect the working directory and configuration before starting.
- Both image and JSON analysis keep results local unless you select a connector. Volatility can still download symbols. For offline work, prepopulate symbols, use `--vol-offline` and enforce isolation at the network boundary.
- Run the synthetic [first case](docs/first-case.md) before processing evidence. A successful command does not guarantee complete coverage. Review missing inputs, plugin diagnostics and skipped detectors.

## When sharing results

Use a dedicated [Elastic destination](docs/elastic.md) with scoped credentials. Review the destination, case and sources with `elk ingest --dry-run`. Raw ingestion may expose material outside the detector results. Keep certificate verification enabled and configure the trusted CA for private services. See [Elastic TLS configuration](https://www.elastic.co/docs/reference/elasticsearch/clients/python/configuration).

JSON exports and plugin selection files are limited to 256 nested arrays or objects. The reader loads one complete export into memory. Set resource limits when handling untrusted inputs.

Configure the final HTTP(S) endpoint directly. Kibana redirects are refused. Keep authentication in the dedicated credential settings and never embed it in service URLs. Connector reports retain error categories and counts. Treat diagnostic logs and results as sensitive even when a summary is redacted.

Keep secrets outside version control and build contexts. Use synthetic data for reports and tests. Review staged files before pushing. If a secret was exposed, revoke it and review access logs.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting option if available, or arrange a private channel with the maintainer. Include the version, platform, impact and a minimal synthetic example. Never post real case files, tokens, internal URLs or unredacted logs in an issue.

## Container risk acceptance

The maintainer accepts the following residual risk to keep the official Alpine base packages unchanged. The image has known vulnerabilities. The exception applies only to Alpine 3.25.1 packages `busybox`, `busybox-binsh` and `ssl_client` at `1.38.0-r9`.

| Advisory | Severity | Fixed package version reported by Trivy |
| --- | --- | --- |
| CVE-2026-124747 | High | 1.38.0-r12 |
| CVE-2026-38753 | Medium | 1.38.0-r10 |
| CVE-2026-38755 | Medium | 1.38.0-r13 |
| CVE-2025-60876 | Low | 1.38.0-r11 |

[The image check](.github/check_image.py) prints each accepted or blocked package finding. New vulnerabilities, changed severity or version, findings outside this scope and missing core inventory entries block publication. Review this list before each release and remove it when the official image incorporates the fixes. Rebuild with fresh layers and rerun both architecture checks.

Keep evidence read-only, run without added privileges, and disable networking during extraction. Use a separate ingestion step with restricted credentials and verified TLS.
