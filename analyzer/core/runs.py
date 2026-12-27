"""Case-scoped detection runs. Only the latest started run can be ingested."""
import json
import re
from pathlib import Path
from uuid import uuid4


def case_name(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,119}", value) or value.endswith("."):
        raise ValueError("Invalid case ID (use letters, digits, underscores, dots or hyphens)")
    return value


def case_dir(output: Path, case_id: str) -> Path:
    return output / "findings" / ("case-" + case_name(case_id))


def check_case_paths(*paths: Path) -> None:
    """Reject redirected case entries, including Windows directory junctions."""
    for path in paths:
        if path.is_symlink() or path.resolve() != path.parent.resolve() / path.name:
            raise ValueError(f"Redirected case path: {path.name}")


def start_run(root: Path) -> Path:
    check_case_paths(root.parent, root)
    run = root / uuid4().hex
    run.mkdir(parents=True)
    pointer = run / "pointer.tmp"
    pointer.write_text(run.name, encoding="ascii")
    pointer.replace(root / "current")
    return run


def publish_run(run, ctx, results):
    manifest = {"case": ctx.case_id, "host": ctx.host_id, "counts": results}
    tmp = run / "manifest.tmp"
    tmp.write_text(json.dumps(manifest), encoding="utf-8")
    tmp.replace(run / "manifest.json")


def current_files(output, ctx):
    root = case_dir(output, ctx.case_id)
    check_case_paths(root.parent, root, root / "current")
    try:
        name = (root / "current").read_text(encoding="ascii")
        if not re.fullmatch("[0-9a-f]{32}", name):
            raise ValueError("Invalid run ID")
        run = root / name
        check_case_paths(run, run / "manifest.json", run / "exports", run / "extraction.json")
        manifest = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"No completed detection for {ctx.case_id}. Run detect first.") from exc
    if (manifest["case"], manifest["host"]) != (ctx.case_id, ctx.host_id):
        raise ValueError("Detection case or host differs from ingestion context")
    files = sorted(run.glob("*.ndjson"))
    check_case_paths(*files)
    if not files or not all(f.is_file() for f in files) or {f.stem for f in files} != set(manifest["counts"]):
        raise ValueError("Finding files differ from the detection manifest")
    return files

def collection_profile(plugins):
    """Classify the effective selection, including historical extraction reports."""
    from analyzer.core.extraction import PLUGINS, TRIAGE_PLUGINS
    selected = set(plugins)
    # Older full runs stored the same Amcache records under both names.
    legacy = (set(PLUGINS) - {"registry.getcellroutine"}) | {"amcache"}
    if selected == set(PLUGINS) or selected == legacy:
        return "full"
    if selected == set(TRIAGE_PLUGINS):
        return "triage"
    return "custom"
