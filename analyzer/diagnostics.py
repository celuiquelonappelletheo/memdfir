"""Actionable CLI diagnostics. Do not echo backend responses or Volatility logs."""
import errno
import json
from pathlib import Path
import subprocess

from analyzer.terminal import clean


def problem(reason, action):
    return f"{clean(reason)}\n  Next: {clean(action)}"


def file_issue(exc):
    if exc.errno == errno.ENOSPC:
        return problem("Storage is full.", "Free space or choose another --output-dir.")
    if isinstance(exc, PermissionError):
        return problem("Access denied.", "Check read access to evidence and write access to the output directory.")
    if isinstance(exc, FileExistsError):
        return problem("The destination already exists.", "Choose a new file or directory. Existing data was preserved.")
    return problem(f"File operation failed ({type(exc).__name__}).",
                   "Check paths, Docker mounts and available disk space.")


def investigation_issue(exc):
    if isinstance(exc, FileNotFoundError):
        name = Path(exc.filename or "").name
        if name in ("current", "manifest.json"):
            return problem("No completed run found for this case or run ID.",
                           "Check --output-dir and run memdfir cases list --all-runs to select a completed run.")
        return problem("A file or directory is missing.", "Check the evidence path and the parent directory of --export.")
    if isinstance(exc, OSError):
        return file_issue(exc)
    if isinstance(exc, (json.JSONDecodeError, UnicodeError, KeyError, TypeError, AttributeError, RecursionError)):
        return problem("The run metadata or evidence is unreadable.",
                       "Verify the original files and select an intact run with memdfir cases list --all-runs.")
    msg = str(exc)
    if msg.startswith(("Invalid run", "Invalid case path", "Invalid or mismatched", "Finding files",
                       "Incorrect count", "Mismatched record", "Invalid findings")):
        return problem(msg, "Use memdfir cases list --all-runs and check the case, host and run ID.")
    if msg.startswith("Missing exports"):
        return problem(msg, "Use plugins to see available data. For detect runs, pass the original --input-dir.")
    if msg.startswith("This run already"):
        return problem(msg, "Reopen the run without --input-dir.")
    if msg.startswith("No image.vmem_"):
        return problem(msg, "Point --input-dir at the folder containing image.vmem_<plugin>.json files.")
    return clean(msg)


def plugin_issue(exc, log, timeout, offline):
    if isinstance(exc, subprocess.TimeoutExpired):
        return problem(f"Plugin timed out after {timeout}s.",
                       "Increase --vol-timeout or reduce --jobs before retrying.")
    if isinstance(exc, OSError):
        return file_issue(exc)
    if isinstance(exc, (json.JSONDecodeError, UnicodeError)):
        return problem("Volatility returned invalid JSON.", "Check the plugin diagnostics and verify vol --help.")
    try:
        with log.open("rb") as stream:
            stream.seek(max(0, log.stat().st_size - 32768))
            tail = stream.read().lower()
    except OSError:
        tail = b""
    if b"offlineexception" in tail or b"symbol_table_name" in tail or b"symbol table requirement" in tail:
        action = ("Populate the symbol cache for this Volatility installation or retry without --vol-offline "
                  "if downloads are permitted." if offline else
                  "Check symbol download access, the symbol cache and the Windows image format.")
        return problem("Volatility could not resolve Windows symbols.", action)
    if b"layer_name" in tail or b"translation layer" in tail:
        return problem("Volatility could not build the memory layer.",
                       "Check the image format and place VMware companion files beside the capture.")
    return problem(str(exc), "Inspect the plugin log and verify the image and Volatility installation.")


def backend_issue(exc):
    # Only emit fixed messages. Exceptions may include credentials, URLs or evidence.
    msg = str(exc).lower()
    if "elastic_url" in msg:
        return problem("Elasticsearch URL missing or invalid.", "Set ELASTIC_URL in .env or supply --url to memdfir elk status.")
    if "kibana_url" in msg:
        return problem("Kibana URL missing or invalid.", "Set KIBANA_URL in .env and run memdfir elk status.")
    if any(s in msg for s in ("no completed detection", "no image exports", "export set changed",
                              "case or host differs", "manifest", "invalid run id")):
        return problem("The selected run cannot be ingested.",
                       "Check memdfir cases list --all-runs, case and host IDs. Use --input-dir for external exports.")
    if "mapper_parsing" in msg or "document_parsing" in msg or "mapping" in msg:
        return problem("Elasticsearch rejected the document format.",
                       "Compare the affected index mapping with the memdfir index template.")
    if "403" in msg or "forbidden" in msg or "privilege" in msg:
        return problem("Access to the requested operation was denied.",
                       "Check the account's index, template or Kibana privileges for this operation.")
    if any(s in msg for s in ("401", "unauthorized", "authentication", "api_key")):
        return problem("Backend authentication failed.",
                       "Check the configured account or API key and run memdfir elk status.")
    if any(s in msg for s in ("certificate", "ssl", "tls", "ca_certs")):
        return problem("The TLS connection failed.",
                       "Check the certificate hostname and trusted CA path, including any Docker mount.")
    if any(s in msg for s in ("connect", "reach", "timeout", "timed out", "refused")):
        return problem("Backend connection failed.",
                       "Check the service URL, port and network from this host or container. Run memdfir elk status.")
    return problem("Backend operation failed.",
                   "Check memdfir elk status and the backend logs. Preview ingestion with --dry-run before retrying.")
