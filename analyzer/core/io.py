"""Read and write JSON and newline-delimited JSON."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Iterator


def _check_depth(value, depth=0):
    if depth >= 256:
        raise ValueError("Excessive JSON nesting")
    for child in value.values() if isinstance(value, dict) else value:
        if isinstance(child, (dict, list)):
            _check_depth(child, depth + 1)


def read_json(path: Path | str) -> Any:
    """Load a complete Volatility JSON file."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular export file: {path.name}")
    try:
        result = json.loads(path.read_bytes())
        if isinstance(result, (dict, list)):
            _check_depth(result)
        return result
    except RecursionError:
        raise ValueError(f"Excessive JSON nesting in {path.name}") from None


def read_ndjson(path: Path | str) -> Iterator[dict[str, Any]]:
    """Yield valid records and log malformed lines without interrupting the reader."""
    import logging as _log
    logger = _log.getLogger("analyzer.io")
    skipped = 0
    with open(path, encoding="utf-8") as f:
        for ln_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as e:
                skipped += 1
                logger.warning(f"NDJSON corrupt skip {path}:{ln_no}: {e}")
    if skipped:
        logger.warning(f"NDJSON {path}: {skipped} malformed records skipped")


def write_ndjson(path: Path | str, docs: Iterable[dict[str, Any]]) -> int:
    """Write one JSON document per line and return the record count."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(path, "w", encoding="utf-8") as f:
        for doc in docs:
            f.write(json.dumps(doc, ensure_ascii=False))
            f.write("\n")
            count += 1
    return count


def write_es_bulk(path: Path | str, docs: Iterable[dict[str, Any]], index_name: str) -> int:
    """Write Elasticsearch bulk actions and documents in alternating lines."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(path, "w", encoding="utf-8") as f:
        for doc in docs:
            f.write(json.dumps({"index": {"_index": index_name}}, ensure_ascii=False))
            f.write("\n")
            f.write(json.dumps(doc, ensure_ascii=False))
            f.write("\n")
            count += 1
    return count
