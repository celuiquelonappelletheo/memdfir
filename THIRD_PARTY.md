# Third-party notices

## Volatility 3

[Volatility 3 v2.28.0](https://github.com/volatilityfoundation/volatility3/tree/v2.28.0), copyright 2019 Volatility Foundation. [Bundled license text](LICENSES/Volatility.txt) and [official notice](https://www.volatilityfoundation.org/license/vsl-v1.0).

- The Python image extra and Docker image install Volatility 3. The memdfir wheel declares the optional dependency.
- [Extraction](analyzer/core/extraction.py) invokes the Volatility CLI and reads JSON results. The [plugin catalog](docs/plugins.md) maps Windows plugin classes to exports.
- The license expressly includes wrappers designed to execute Volatility and parse its results in the definition of additions.

## VolMemLyzer

Credit goes to the [VolMemLyzer authors and contributors](https://github.com/ahlashkari/VolMemLyzer). [Bundled GPL version 3](LICENSES/VolMemLyzer.txt) and [upstream license](https://github.com/ahlashkari/VolMemLyzer/blob/7c0019db6407878628fbb23867c9f782abc7f279/LICENSE).

The comparison below uses revision `7c0019db6407878628fbb23867c9f782abc7f279`. It identifies matching material and related heuristics. It does not establish which revision first inspired the detectors. VolMemLyzer is not installed or invoked at runtime.

| memdfir detector | Upstream reference | Relationship |
| --- | --- | --- |
| [Network](analyzer/detectors/network_suspicious.py) | [Network scoring](https://github.com/ahlashkari/VolMemLyzer/blob/7c0019db6407878628fbb23867c9f782abc7f279/src/volmemlyzer/analysis.py#L625) | All 29 values in COMMON_PORTS match in source order. The detector scores listeners and outbound connections. |
| [UserAssist](analyzer/detectors/userassist_suspicious.py) | [UserAssist scoring](https://github.com/ahlashkari/VolMemLyzer/blob/7c0019db6407878628fbb23867c9f782abc7f279/src/volmemlyzer/analysis.py#L842) | All 35 strings in KNOWN_REDTEAM_TOOLS match in source order. |
| [Scheduled tasks](analyzer/detectors/scheduled_task_suspicious.py) | [Task scoring](https://github.com/ahlashkari/VolMemLyzer/blob/7c0019db6407878628fbb23867c9f782abc7f279/src/volmemlyzer/analysis.py#L730) | Similar checks for script content, payloads, paths and system utilities use the same initial weights of 12, 10, 10 and 8. |
| [Processes](analyzer/detectors/process_suspicious.py) | [Process scoring](https://github.com/ahlashkari/VolMemLyzer/blob/7c0019db6407878628fbb23867c9f782abc7f279/src/volmemlyzer/analysis.py#L430) and [utilities](https://github.com/ahlashkari/VolMemLyzer/blob/7c0019db6407878628fbb23867c9f782abc7f279/src/volmemlyzer/utilities.py#L162) | Process visibility and parentage heuristics. The character entropy calculation matches a common mathematical expression. |
| [Process injection](analyzer/detectors/process_injection_suspicious.py) | [Injection scoring](https://github.com/ahlashkari/VolMemLyzer/blob/7c0019db6407878628fbb23867c9f782abc7f279/src/volmemlyzer/analysis.py#L546) | Related Malfind heuristics for private memory, code patterns and PE signatures. |

See the [licensing scope](LICENSE.md) before redistribution.
