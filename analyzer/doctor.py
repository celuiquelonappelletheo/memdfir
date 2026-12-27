"""Check local prerequisites and configured services without indexing data."""
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
import platform
from uuid import uuid4

from analyzer.diagnostics import backend_issue
from analyzer.terminal import table


def register(sub):
    p = sub.add_parser("doctor", help="Check local requirements and configured Elastic services.")
    p.add_argument("--local", action="store_true", help="Skip configuration and network checks.")
    p.add_argument("--input-dir", type=Path, default=Path("/evidence") if Path("/evidence").is_dir() else Path("input"))
    p.add_argument("--output-dir", type=Path, default=Path("output"))


def writable(path):
    directory = path.resolve()
    while not directory.exists() and directory != directory.parent:
        directory = directory.parent
    probe = directory / (".memdfir-check-" + uuid4().hex)
    with probe.open("xb"):
        pass
    probe.unlink()
    return "Writable" if path.exists() else "Parent writable"


def services(env, rows):
    from analyzer.connector.elk.connector import ELKConnector
    from analyzer.connector.elk.kibana.dashboards import DEFAULT_BUNDLE

    if not env.get("ELASTIC_URL"):
        rows.append(("Elastic stack", "SKIP", "ELASTIC_URL not configured"))
        return
    connector = None
    try:
        connector = ELKConnector.from_env(env)
        status = connector.status()
        for key in ("elastic", "kibana"):
            info = status[key]
            if key == "kibana" and not env.get("KIBANA_URL"):
                rows.append(("Kibana", "SKIP", "KIBANA_URL not configured"))
                continue
            if "error" in info:
                rows.append((key, "FAIL", backend_issue(info["error"])))
                continue
            rows.append((key, "OK", info.get("version") or "Connected"))
            if key == "elastic":
                state = info.get("template_state", "Unknown")
                rows.append(("Index template", "OK" if state == "up-to-date" else "WARN", state))
            else:
                expected = {o["id"] for o in map(json.loads, DEFAULT_BUNDLE.read_text(
                    encoding="utf-8").splitlines()) if o["type"] == "dashboard"}
                installed = {o["id"] for o in connector._kbn().find_saved_objects(["dashboard"])}
                count = len(expected & installed)
                rows.append(("Dashboards", "OK" if expected and count == len(expected) else "WARN",
                             f"{count}/{len(expected)} installed"))
        for key in ("ELASTIC", "KIBANA"):
            if env.get(key + "_URL") and env.get(key + "_VERIFY_CERTS", "true").lower() in ("false", "0", "no"):
                rows.append((key + " TLS", "WARN", "Certificate verification disabled"))
    except Exception as exc:
        rows.append(("Elastic stack", "FAIL", backend_issue(exc)))
    finally:
        if connector:
            connector.close()


def run(args, env):
    from analyzer.core.extraction import command

    rows = [("Python", "OK", platform.python_version())]
    try:
        command(None)
        try:
            label = version("volatility3")
        except PackageNotFoundError:
            label = "External executable"
        rows.append(("Volatility", "OK", label))
    except ValueError:
        rows.append(("Volatility", "FAIL", 'Install with pip install ".[image]" for image analysis'))
    try:
        from volatility3.framework.constants import CACHE_PATH
        rows.append(("Cache directory", "OK", writable(Path(CACHE_PATH))))
    except (ImportError, OSError):
        rows.append(("Cache directory", "WARN", "Check the Volatility installation and permissions"))
    try:
        next(args.input_dir.iterdir(), None)
        rows.append(("Input directory", "OK", "Readable"))
    except OSError:
        rows.append(("Input directory", "FAIL" if args.input_dir.exists() else "WARN",
                     "Check --input-dir or the evidence mount"))
    try:
        rows.append(("Output directory", "OK", writable(args.output_dir)))
    except OSError:
        rows.append(("Output directory", "FAIL", "Check --output-dir permissions"))
    if not args.local:
        services(env, rows)
    table(["CHECK", "STATUS", "DETAIL"], rows)
    return int(any(status == "FAIL" for _, status, _ in rows))
