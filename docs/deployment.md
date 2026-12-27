[Home](../README.md) / Deployment

# One engine, two workflows

| Goal | Command | Result |
| --- | --- | --- |
| Local investigation | `memdfir analyze --image capture.raw` | Terminal, JSON exports and NDJSON findings |
| Team investigation | `memdfir analyze --image capture.raw --connector elk` | Same local files plus raw, normalized and alert documents in your existing Elastic stack |

## Where does Volatility run?

| Installation | Where Volatility comes from | Executable |
| --- | --- | --- |
| `python -m pip install .` | Bring your own Volatility installation for image analysis. JSON detection works without Volatility. | Supply `--vol-path` or use an existing `vol` on PATH. |
| `python -m pip install ".[image]"` | The `image` extra in [pyproject.toml](../pyproject.toml) installs Volatility 3 version 2.28.0. | In the active environment, `bin/vol` on Linux and macOS or `Scripts/vol.exe` on Windows. |
| `docker compose build` | The [Dockerfile](../Dockerfile) builds wheels and installs `memdfir[image]` into the runtime image. No host Python installation is needed. | `/opt/venv/bin/vol` inside the container. |

[The CLI](../analyzer/cli.py) passes `--image` to [the orchestrator](../analyzer/orchestrator.py). [The extraction module](../analyzer/core/extraction.py) resolves the executable, runs each plugin as a separate child process and checks the exit code and JSON output. Volatility runs inside the same container as memdfir. It does not need a separate service.

For example, `--detector network_suspicious` runs the equivalent of these commands. memdfir saves stdout as JSON and stderr in separate diagnostic files under the current run.

```sh
vol -q -f capture.raw -r json windows.info.Info
vol -q -f capture.raw -r json windows.netscan.NetScan
```

Verify the installed version without reading evidence.

```sh
python -m pip show volatility3
docker compose run --rm memdfir doctor --local
```

## Native CLI

Use Python 3.10+ in an activated virtual environment. Install with `python -m pip install ".[image]"`. This installs Volatility 3 alongside memdfir. This distribution requires Python.

```sh
memdfir analyze --image input/capture.raw --case-id CASE-042 --host-id pc01 --jobs 2
```

After [configuring Elastic](elastic.md), preview the same run without repeating extraction. Remove `--dry-run` to send the documents. Skip this import if you already used `--connector elk`.

```sh
memdfir elk ingest --from-run --case-id CASE-042 --dry-run
```

## Docker Compose

Install Docker with Linux containers. From the repository root, create `input/` and `output/`. Put the capture and any VMware companion files together in `input/`. On Linux, grant container UID 10001 read access to evidence and write access to output. Keep evidence read-only.

```sh
docker compose build
docker compose run --rm memdfir doctor --local
docker compose run --rm memdfir detect --input-dir examples/demo --detector network_suspicious
docker compose run --rm memdfir analyze --image /evidence/capture.raw --case-id CASE-042 --host-id pc01 --jobs 2
```

The container includes Python and Volatility. Compose mounts the evidence directory read-only, writes to `./output` and keeps symbols in a named volume at `/cache`. The first run may download symbols. Use `--vol-offline` once they are cached. For a manually populated cache mount the entire writable cache at `/cache` with symbols under `volatility3/symbols/windows/`.

## Team pipeline with Docker

Use a reachable cluster hostname in your local `.env`. Inside the container, localhost refers to the container. Mount any private CA certificate read-only and use its container path. Run these examples in Bash. The first command previews a completed image run. The second runs a new investigation and writes to ELK.

```bash
docker compose run --rm -v "$PWD/.env:/work/.env:ro" memdfir elk ingest --from-run --case-id CASE-042 --dry-run
docker compose run --rm -v "$PWD/.env:/work/.env:ro" memdfir analyze --image /evidence/another.raw --case-id CASE-043 --host-id pc02 --connector elk --no-setup-views --no-show
```

Set up the [Kibana views and dashboards](elastic.md) once for the team. Check [retry behavior](elastic.md#retries-and-document-identity) before reimporting. Do not copy secrets into the image.

## Pipeline reports

Run `memdfir doctor --local` to check Python, Volatility, cache access and input/output permissions without reading ELK configuration. The cache check tests write access, not symbol coverage for a particular capture. An absent input folder is a warning because an image may live elsewhere. Pass `--input-dir` and `--output-dir` to check alternate locations.

To check configured services, use `memdfir doctor` or the first Compose command below. Missing service URLs are skipped. The default check reads service status, the index template and dashboard IDs. It does not index data. Warnings include disabled certificate verification and missing assets.

```bash
docker compose run --rm -T -v "$PWD/.env:/work/.env:ro" memdfir doctor
docker compose run --rm -T -v "$PWD/.env:/work/.env:ro" memdfir analyze --image /evidence/capture.raw --case-id CASE-042 --host-id pc01 --connector elk --no-progress --no-show --no-setup-views --report output/job-042.json
```

If ingestion fails after extraction, fix the service issue, then preview the current run. Remove `--dry-run` and use a **new report filename** to send the records. The host ID is recovered from the manifest.

```sh
memdfir elk ingest --case-id CASE-042 --from-run --dry-run --report output/preview-042.json
```

Use `--report` with `analyze` or `elk ingest`. Choose a new JSON path outside the findings and evidence folders. The report reserves the file before processing. It includes the case, host, command, status, exit code, elapsed seconds and available stage counts. Preview totals are under `ingestion.elk.<source>.planned`. Actual writes use `indexed` and `errors`. A partial status can indicate an optional plugin or view setup failure. Credentials, raw findings and connection URLs are excluded. Protect reports as case metadata.

| Exit code | Meaning for these commands |
| --- | --- |
| 0 | Completed or completed with warnings. Check the report for partial results. |
| 1 | Local, setup or combined analysis failure, including a failed connector during analysis |
| 2 | Invalid CLI arguments. Parsing occurs before report creation. |
| 5 | Standalone ingestion failed or the selected run was rejected |
| 6 | Standalone ingestion reported source or document errors |
| 130 | Interrupted execution while writing a report |

In a wide interactive terminal, ingestion shows counts per source, elapsed time and errors. The panel counts documents in an extra local pass, then updates after each file. No documents are indexed during counting. Use `--no-progress`, redirection or Compose `-T` for line logs without the extra pass.

## Private container registry

The public source build and the GHCR package have separate access controls. If `docker pull ghcr.io/celuiquelonappelletheo/memdfir:latest` returns `unauthorized`, use [Docker Compose](#docker-compose) or sign in with an account that can read the package. Compose builds `memdfir:dev` locally.

### Maintainer workflow

The [container workflow](../.github/workflows/container.yml) runs on stable releases in a private repository. For a previously published release, use **Actions > Private container release > Run workflow** on `main` and enter the latest stable tag, for example `v0.3.0`. Keep the GHCR package private. Check access to the `ghcr-release` environment and enable package writes for the repository. Review [licensing](../LICENSE.md) before redistribution.

The workflow builds Linux AMD64 and ARM64 from the tagged source. Each image must pass an offline diagnostic and demo. The runtime starts from the official alpine:3.25 image and installs Python and CA certificates from Alpine. Only the build stage installs pip. The application and Volatility run in a virtual environment as UID 10001. The Dockerfile does not upgrade the base packages. Trivy scans all severities. Both architectures must pass the [image policy](../SECURITY.md#container-risk-acceptance), including checks for a complete package inventory. Rebuild with fresh base layers and an updated database before distribution. Each platform gets a CycloneDX inventory. The release includes the multi-platform digest and a release-specific Cosign public key. The private key exists only on the runner. No public transparency log is used. Verification depends on trusting the key from the authenticated GitHub release. Save the key and digest independently.

### Pull and verify

After a successful run, authenticate to GHCR using an account with package read access. Select the [versioned image](https://github.com/users/celuiquelonappelletheo/packages/container/memdfir/1854194747?tag=0.3.0) rather than the separate `.sig` entry. For example, pull the private 0.3.0 image with the following command.

```sh
docker pull ghcr.io/celuiquelonappelletheo/memdfir:0.3.0
```

Download `image-digest.txt` and `cosign.pub` from the same release. With Cosign 2.6.6, verify the digest before running it.

```sh
image=$(cat image-digest.txt)
cosign verify --key cosign.pub --insecure-ignore-tlog "$image"
docker pull "$image"
docker run --rm --network none "$image" --version
```

The version tag omits the leading `v`. The `latest` tag moves with releases. Pin the verified digest for investigations. Compose continues to build locally from source.

### Analyze with the verified image

In Bash, use the verified `image` variable above. Create `input/` and `output/` with the [same permissions as Compose](#docker-compose). Place the capture in `input/`.

```bash
docker run --rm --init --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/input:/evidence:ro" -v "$PWD/output:/work/output" -v memdfir-symbols:/cache \
  "$image" analyze --image /evidence/capture.raw --case-id CASE-042 --host-id pc01
docker run --rm -it --network none -v "$PWD/output:/work/output" \
  "$image" investigate --case CASE-042
```

## Extraction progress

The base CLI and Docker image include Rich. A terminal with at least 60 columns and 17 lines shows a live panel during extraction. The first plugin runs alone to initialize symbols. The next plugins run with the selected concurrency. The panel refreshes four times per second.

The progress bar counts finished plugin attempts. Each successful plugin contributes its top-level JSON row count. The panel keeps three recent results and all active workers. Warnings count failed optional plugins. Their diagnostic paths appear below the panel. A required plugin failure aborts the run. Review `extraction.json` after a successful run for the full selection and any optional failures.

Use `--no-progress` for ordinary logs even in a terminal. Redirection, small terminals, `TERM=dumb` and installations without Rich automatically use line output. Use `--no-color` to disable panel colors while keeping live updates. In a Compose pipeline, disable terminal allocation with `docker compose run --rm -T memdfir analyze --image /evidence/capture.raw --no-progress`.

## Capacity and coverage

Start with one worker. `--jobs 2` runs up to two plugin processes after the first initializes the symbol cache. The maximum is four. Each process reads the capture independently. Higher concurrency can increase memory and disk pressure. Measure on your storage before scaling. Use a distinct case ID for each concurrent job and separate cache volumes for independent workers if necessary.

Image mode defaults to [56 plugins](plugins.md). Use `--profile triage` to restrict collection to 11. Only successful, nonempty exports produce raw documents. To ingest precomputed exports use `memdfir analyze --input-dir input --connector elk`. Never mix captures in one input folder.

## Triage benchmark

One offline Docker Desktop run per setting on the same 8 GiB VMware capture, with symbols already cached. Docker reported 12 CPUs and 7.7 GiB of RAM. The eleven-plugin dataset corresponds to the triage profile. These timings include container startup. Warm filesystem caches and storage contention can affect results.

| Workers | Wall time | Findings |
| --- | ---: | ---: |
| 1 | 459.6 s | 310 |
| 2 | 276.8 s | 310 |
| 4 | 198.0 s | 310 |

These measurements do not predict the runtime of the full 56-plugin profile.
