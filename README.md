# memdfir · Windows memory forensics

[![Offline tests](https://github.com/celuiquelonappelletheo/memdfir/actions/workflows/tests.yml/badge.svg)](https://github.com/celuiquelonappelletheo/memdfir/actions/workflows/tests.yml)
[![Security checks](https://github.com/celuiquelonappelletheo/memdfir/actions/workflows/security.yml/badge.svg)](https://github.com/celuiquelonappelletheo/memdfir/actions/workflows/security.yml)

Python 3.10+ | Volatility 3 | Docker AMD64 and ARM64 | [Roadmap](ROADMAP.md) | [Contributing](CONTRIBUTING.md)

**Give memdfir a Windows memory image. It runs Volatility 3, ranks suspicious activity and shows the evidence behind each alert.** Investigate in your terminal or send the results to Elasticsearch and Kibana for your team.

[Quick start](#quick-start) · [Local CLI](#local-investigation) · [ELK pipeline](#team-investigation-with-elk) · [Docker](docs/deployment.md#docker-compose) · [Detector reference](docs/reference.md) · [Safe handling](SECURITY.md)

| Starting point | What to run |
| --- | --- |
| Memory image on your workstation | `memdfir analyze --image capture.raw` |
| Memory image for a shared investigation | `memdfir analyze --image capture.raw --connector elk` after [configuring ELK](docs/elastic.md) |
| Reopen a saved investigation | [`memdfir investigate --case CASE-042`](docs/investigate.md) |
| Existing Volatility JSON exports | `memdfir detect --input-dir input` |
| No capture yet | Try the [included demo](#quick-start) |

## Quick start

After installation, run `memdfir` or `docker compose run --rm memdfir` to see the command overview. Use `memdfir --help` for the full reference.

Clone the project and run the synthetic case with Python 3.10 or later. This example reads [one exported socket](examples/demo/image.vmem_netscan.json) and needs no package installation or server.

```sh
git clone https://github.com/celuiquelonappelletheo/memdfir.git
cd memdfir
python -m analyzer.cli detect --input-dir examples/demo --detector network_suspicious --case-id DEMO
```

Use `python3` or `py` if needed. If you downloaded a ZIP, run the last command in the extracted folder containing `pyproject.toml`.

```text
[SUMMARY] ok=1 skipped=0 failed=0 findings=1
[High    ] [score=12] TCPV4 0.0.0.0:3389 -> 0.0.0.0:0 (LISTENING) by demo.exe (PID 4242)
```

**Why did it fire?** The `unexpected_listener` rule flagged `demo.exe` listening on the port commonly used for Remote Desktop. Check PID 4242 and its parent in the process tree. A listener alone does not establish that anyone connected.

Follow the same PID without rerunning detection.

```sh
python -m analyzer.cli investigate --case DEMO --input-dir examples/demo network --pid 4242
```

```text
SOURCE   PID   OWNER     PROTO  LOCAL         REMOTE     STATE
-------  ----  --------  -----  ------------  ---------  ---------
netscan  4242  demo.exe  TCPv4  0.0.0.0:3389  0.0.0.0:0  LISTENING
```

The demo contains only NetScan. A full capture adds process ancestry, DLLs and token evidence when the corresponding plugins succeed. See the [investigation guide](docs/investigate.md).

## Install for real captures

Choose one installation method. Both include Volatility 3 and the Elastic connector. [Where does Volatility run?](docs/deployment.md#where-does-volatility-run)

**Python** · Run in an [activated virtual environment](docs/first-case.md#4-install-the-cli-for-repeated-use) from the repository root.

```sh
python -m pip install ".[image]"
memdfir list
```

**Docker** · Use Linux containers. Put your capture and any VMware companion files in `input/`. Make `output/` writable by container UID 10001. [Docker setup and volumes](docs/deployment.md#docker-compose)

```sh
docker compose build
docker compose run --rm memdfir analyze --image /evidence/capture.raw --case-id CASE-042 --host-id pc01
```

## Check your installation

Run `memdfir doctor --local` for local checks only. Run `memdfir doctor` to include the services configured in your local `.env`. [Docker checks and automation reports](docs/deployment.md#pipeline-reports)

## Local investigation

```sh
memdfir analyze --image input/capture.raw --case-id CASE-042 --host-id pc01
```

**No manual Volatility export is required.** The default **full** profile runs 56 Volatility plugins for investigation and six detectors for alerting. The **triage** profile runs only 11 plugins for the same detectors. It keeps results on disk. Volatility may download missing Windows symbols. Use `--vol-offline` for an offline investigation with cached symbols.

```mermaid
flowchart LR
    A["Windows memory image"] --> B["Automatic Volatility 3 extraction"]
    B --> C["JSON artifacts"]
    X["Existing exports"] --> C
    C --> D["Six detectors"]
    D --> E["Terminal and NDJSON"]
    C -->|Raw and normalized events| F["Elasticsearch"]
    C --> H["Process summaries"]
    H --> E
    H -->|Entity index| F
    D -->|Alerts| F
    F --> G["Kibana"]
```

The Elastic branches run only when ingestion is enabled. To inspect the local run, read `output/findings/case-CASE-042/current` and open the folder with that ID.

```text
output/findings/case-CASE-042/<run-id>/
├── exports/                   Volatility JSON and diagnostics
├── manifest.json              Case, host and finding counts
└── network_suspicious.ndjson  One finding per line, one file per detector
```

| Collection scope | Command | What changes |
| --- | --- | --- |
| Full investigation (default) | `memdfir analyze --image capture.raw` | 56 plugins, including command lines, open handles, files, drivers, services and registry data. |
| Detector triage | `memdfir analyze --image capture.raw --profile triage` | Windows info plus the ten exports needed by all six detectors. |
| Focused investigation | `memdfir analyze --image capture.raw --plugins info,netscan,netstat` | Only the named plugins. Detectors without the required exports are skipped. |

Review [plugin coverage](docs/plugins.md) before sharing raw data. Full collection can include command-line arguments and environment variables containing secrets.

For a faster network check, append `--detector network_suspicious`. To [choose plugins](docs/first-case.md#choose-volatility-plugins), use `--plugins info,netscan` or `--plugin-config examples/plugins.json`. Start with one worker and try `--jobs 2` if memory and disk throughput allow.

### Watch extraction progress

Run `memdfir analyze --image capture.raw --jobs 4` to see active plugins, the last three results, row counts, elapsed time and errors. The percentage counts finished plugins, including failures. It does not estimate remaining time. Use `--no-progress` for line-by-line logs. [Terminal and pipeline behavior](docs/deployment.md#extraction-progress)

### Review the results

The final summary shows detector counts, severity distribution and the five highest scores. Image runs also report plugin coverage and top-level artifact counts. Use `--top 10` to see more, `--per-module-top 0` for all alerts by detector or `--no-show` to skip the summary.

## Explore a saved case

```sh
memdfir cases list
memdfir cases show CASE-042
memdfir investigate --case CASE-042
```

For an image run, start with `processes`. Use `processes --enriched` to see possible users, network observations, enabled privileges, DLLs and handles. Add `--orphans` to isolate missing parents. Pick a PID and [follow its evidence](docs/investigate.md#follow-a-process).

```text
process 4242
tree
dlls
network
findings
home
```

To compare modules across processes, try `dll kernel32.dll`. For team investigations, select a PID on the [Kibana Process pivot dashboard](docs/elastic.md#process-pivot) or type `kibana` in the process view to print the corresponding KQL filter.

At the prompt, use `detectors` and `plugins` to list results, then `detector network_suspicious` or `plugin netscan` to inspect them. Try `findings --severity high`, `processes --suspicious` or `search "powershell"`. Use `next` and `prev` to page through results, then `back` to restore the previous view and its filters. Type `help` for the command list, `plugin --help` for examples or `exit` to leave. [Browse previous runs, filter by PID and export NDJSON](docs/investigate.md). These commands read saved results without rerunning Volatility or connecting to ELK.

### Prebuilt Docker image

With [private registry access](docs/deployment.md#private-container-registry), run the Linux AMD64 or ARM64 image with Volatility 3 included.

```sh
docker run --rm --network none ghcr.io/celuiquelonappelletheo/memdfir:0.3.0 --version
```

## Team investigation with ELK

[Configure your cluster and credentials](docs/elastic.md#1-configure-the-destination) in `.env`, then choose **one** path.

**A. Analyze a new capture and ingest it in one command**

```sh
memdfir doctor
memdfir analyze --image input/capture.raw --case-id CASE-042 --host-id pc01 --connector elk
```

**B. Reuse an existing local image run** without rerunning Volatility. Preview the destinations first. Run the second command only when ready to write.

```sh
memdfir elk ingest --from-run --case-id CASE-042 --dry-run
memdfir elk ingest --from-run --case-id CASE-042
```

Both paths send raw plugin records, normalized ECS events for supported plugins and alerts. Unfiltered normalized runs also build the process index used by Kibana when inventory exports are available. For existing cases, [rebuild only the process index](docs/elastic.md#process-summaries-and-upgrades) with `--source entities` before updating the dashboards. For alerts alone, use path B with `--source findings`. Replaying unchanged documents preserves their IDs. See [retry behavior](docs/elastic.md#retries-and-document-identity). [Docker team pipeline](docs/deployment.md#team-pipeline-with-docker)

In Kibana Discover, select a time range covering the capture and filter by `case.id : "CASE-042" and host.id : "pc01"`. See the [Elastic guide](docs/elastic.md) for dashboard setup and troubleshooting.

## Already have Volatility exports?

Keep one capture per directory and name each export `image.vmem_<plugin>.json`. For example, `input/image.vmem_netscan.json` enables the network detector.

```sh
memdfir detect --input-dir input --case-id CASE-042 --host-id pc01
```

Check `skipped` before interpreting a clean result. A single NetScan export leaves five detectors without their required inputs. Both `detect` and `analyze` keep results local by default. **Pipeline upgrade** - add `--connector elk` to existing JSON ingestion jobs. See [Safe handling](SECURITY.md) before processing real evidence.

## What can I investigate?

| Question | Required plugins |
| --- | --- |
| Which processes own unusual network listeners? | `netscan` |
| Do the process listings disagree? | `pslist`, `psscan`, `psxview`, `pstree` |
| Which memory regions warrant an injection review? | `malfind` |
| Which scheduled tasks run unusual commands? | `scheduled_tasks` |
| Which programs appear in UserAssist history? | `registry.userassist` |
| Which scanned registry hives are missing from the live list? | `registry.hivelist`, `registry.hivescan` |

[First investigation](docs/first-case.md) · [Detection rules and ATT&CK mappings](docs/reference.md) · [Deployment](docs/deployment.md) · [Elastic setup](docs/elastic.md)

## Contribute

Run `python -m unittest discover -s tests -v`. To [report a false positive](https://github.com/celuiquelonappelletheo/memdfir/issues/new), include the detector, expected behavior and a synthetic example. Keep real evidence and credentials private.

If memdfir helped with an investigation, **star this repository** to help other analysts find it.

See the [changelog](CHANGELOG.md) for release notes.

### Credits and licensing

memdfir uses [Volatility 3](https://github.com/volatilityfoundation/volatility3). Several detectors reference scoring logic from [VolMemLyzer](https://github.com/ahlashkari/VolMemLyzer).

Original memdfir contributions use the [Volatility Software License 1.0](LICENSE.md). See the [component inventory and upstream licenses](THIRD_PARTY.md) for third-party terms and redistribution limits.
