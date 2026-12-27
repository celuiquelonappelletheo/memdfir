[Home](../README.md) / Maintainer guide

# Private stabilization and publication gates

0.3.1rc1 is a private release candidate. Keep the 0.3.0 tag, release and registry image intact. No public publication is scheduled.

## Reproduce the checks

1. Follow [Contributing](../CONTRIBUTING.md) in a clean checkout. Use the same exports and case ID in native and Docker runs. Compare every parsed finding, including the evidence and score, before sending data to Elastic.
2. Use a disposable workspace and a read-only capture. Disconnect the container from the network and supply a populated symbol cache. Pass `--vol-offline --no-connectors`. Verify plugin counts and check the extraction report for failures. Repeat with missing symbols and malformed inputs in a separate workspace.
3. For an existing image run, preview each source with `memdfir elk ingest --from-run --case-id CASE-042 --dry-run`. Use a disposable Elastic deployment for live replay tests. Check counts after a repeated import. Restore connectivity after an outage and retry from the completed run.
4. In Kibana, scope to one case, host and capture time. Compare process identities, missing parents and reused PIDs with the CLI. Click a process and check the raw network and token panels. Test **Next block** with more than 1,000 instances. Use synthetic data for screenshots and examples.
5. Check published image digests, signatures, SBOMs and unresolved advisories separately for each platform. The [image policy](../SECURITY.md#container-risk-acceptance) blocks every finding outside the documented BusyBox exception, including unknown severities and unfixed findings. A clean scan only covers recognized components and advisories in the database at scan time.

## Evidence from the stabilization pass

| Check | Result | Scope |
| --- | --- | --- |
| Offline image extraction | Six successful plugins, 12 network findings | 0.3.0 container, one 8 GiB Windows capture, cached symbols |
| Native and Linux container comparison | 310 matching findings across six detectors | Existing 56 exports from one capture |
| Process summary load | 2,000,000 handles counted in 4.89 seconds, about 544 MiB peak RSS | One synthetic PID, two CPUs, 1.5 GiB container limit, excludes extraction and indexing |
| Large inventory regression | 10,001 instances, 100,001 handles, parent link across blocks | Synthetic unit test |

These measurements do not establish coverage across Windows versions or memory formats. Record independent results for Windows 10, Windows 11 and Windows Server before claiming that matrix. The JSON reader loads a complete plugin export into memory.

## Redistribution review

Keep the candidate private. The bundled license texts match the [pinned upstream revisions](../THIRD_PARTY.md) after whitespace normalization. Both notices must remain in the wheel and source distribution.

The Volatility Software License covers the CLI wrapper and requires public availability of covered additions when shared with others. GPLv3 sections 5, 10 and 12 also matter if the package incorporates protected VolMemLyzer material in a combined work. The matching port and tool lists and related scoring rules need a rights determination before redistribution. Attribution alone does not establish permission to apply a single license. Do not distribute the combined package until the scope and compatibility questions in [LICENSE.md](../LICENSE.md) are resolved.

## Repository controls

- Review Git history, Actions logs, artifacts and release assets for sensitive data before any visibility change. Remove compromised credentials at their source. Do not rely on history rewriting alone.
- The [ruleset template](main.ruleset.json.example) requires a pull request, resolved conversations, the Python matrix, Docker and security checks. It blocks deletion and force pushes. Verify that the plan supports enforcement. Review the check names on a test PR before importing it under **Settings > Rules > Rulesets**. The template permits a solo maintainer to merge after checks pass.
- [Dependabot](../.github/dependabot.yml) proposes updates. Confirm dependency graph and security alerts separately in repository settings. [Security checks](../.github/workflows/security.yml) run Bandit and pip-audit without registry write access.
- Keep the [container release workflow](../.github/workflows/container.yml) restricted to private repositories. It uses a release-specific key without a public transparency log. The authenticated release is the trust anchor.

## Before any future public distribution

Require an explicit visibility decision and complete the separate redistribution review. Review old tags and release assets as well as the current tree. Keep repository and package visibility as separate decisions.

Prepare keyless signing in an isolated release job with a protected environment, a verified release commit, minimum token permissions and OIDC. Verify the signed multi-platform digest against the expected repository workflow identity and issuer. Check provenance, per-platform inventories and an anonymous pull from a clean environment before advertising public installation. Never submit private image metadata to a public transparency log. No public publishing job is enabled here.
