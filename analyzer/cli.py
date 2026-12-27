"""memdfir CLI.

Top-level commands:
    list                    list registered detectors and connectors
    detect                  read raw Vol3 (input/), emit neutral findings, color-print
    analyze                 detect + dispatch findings to all registered connectors
    <connector> <action>    ingest / cleanup / setup-views / status of one connector
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path
from typing import Optional

from analyzer import __version__, doctor, pipeline
from analyzer.diagnostics import backend_issue, file_issue, problem
from analyzer.connector import REGISTRY as CONN_REGISTRY
from analyzer.core.context import NormalizationContext
from analyzer.core.env import load_env_file
from analyzer.core.extraction import PLUGINS, plugin_plan
from analyzer.core.logging import (
    final_status, get_connector_logger, setup_logging,
)
from analyzer.core.runs import case_name
from analyzer.core.time import parse_vol3_time
from analyzer.detectors import REGISTRY as DETECTOR_REGISTRY
from analyzer.orchestrator import Orchestrator


# === .env loading ============================================================

DEFAULT_DOTENV_LOCATIONS = [
    Path("analyzer/.env"),
    Path(".env"),
]


def _load_dotenv() -> tuple[Optional[Path], dict[str, str]]:
    """Load the first .env found. Returns (path, env_dict)."""
    for p in DEFAULT_DOTENV_LOCATIONS:
        if p.exists():
            return p, load_env_file(p)
    return None, {}


# === Common helpers ==========================================================

def _build_ctx(args) -> NormalizationContext:
    return NormalizationContext(
        case_id=args.case_id,
        host_id=args.host_id,
        dump_time=parse_vol3_time(args.dump_time) if args.dump_time else None,
    )


def _add_pipeline_args(p: argparse.ArgumentParser, *, images=False) -> None:
    p.add_argument("--case-id", type=case_name, default="CASE-001")
    p.add_argument("--host-id", default="unknown-host")
    p.add_argument("--dump-time", default=None,
                   help="Dump SystemTime (ISO 8601). Used by detectors that lack a native timestamp.")
    source = p.add_mutually_exclusive_group()
    if images:
        source.add_argument("--image", type=Path, help="Windows memory image. Local findings by default.")
        p.add_argument("--profile", choices=["full", "triage"],
                       help="Full runs 56 plugins by default. Triage runs 11 including Windows info.")
        selection = p.add_mutually_exclusive_group()
        selection.add_argument("--plugins", metavar="LIST", help="Exact comma-separated plugin list.")
        selection.add_argument("--exclude-plugins", metavar="LIST", help="Omit plugins from the default list.")
        selection.add_argument("--plugin-config", type=Path, help="JSON file with plugins or exclude_plugins.")
        p.add_argument("--vol-path", type=Path, help="Path to vol, vol.exe or vol.py.")
        p.add_argument("--vol-offline", action="store_true", help="Disable online symbol lookup.")
        p.add_argument("--jobs", type=int, choices=range(1, 5),
                       help="Concurrent Volatility processes after initialization (default 1).")
        p.add_argument("--no-progress", action="store_true",
                       help="Print one line per plugin event instead of the live extraction panel.")
        p.add_argument("--vol-timeout", type=int, help="Seconds per plugin (default 1800).")
    source.add_argument("--input-dir", default="input", type=Path,
                   help="Directory of raw Volatility 3 inputs (image.vmem_*.json).")
    p.add_argument("--output-dir", default="output", type=Path,
                   help="Output root (will contain findings/ and connectors/).")


def _add_display_args(p: argparse.ArgumentParser) -> None:
    """Display flags shared by detect and analyze."""
    p.add_argument("--no-show", action="store_true",
                   help="Do not print findings to the terminal (NDJSON only).")
    p.add_argument("--no-color", action="store_true",
                   help="Disable ANSI colors (useful when piping output).")
    p.add_argument("--per-module-top", default=None, type=int,
                   help="Maximum findings displayed per detector (0 = all).")
    p.add_argument("--top", default=5, type=int,
                   help="Top N findings across all detectors (0 = hidden).")


def _summary(orch, args):
    from analyzer.investigation import Case, details
    from analyzer.terminal import clean, highlight, table

    case = Case(args.output_dir, args.case_id, orch.findings_dir.name)
    report = case.extraction
    _, profile, elapsed, status = details(case.path)
    print("\nINVESTIGATION SUMMARY")
    print(f"  Case       {case.case}")
    print(f"  Profile    {profile} ({status})")
    print(f"  Duration   {elapsed}")
    if report:
        total = len(report["plugins"])
        print(f"  Image      {clean(report['image'])}")
        print(f"  Plugins    {total - len(report['failed'])}/{total}")
        print(f"  Artifacts  {sum(report['counts'].values()):,} top-level rows")
    print(f"  Findings   {len(case.alerts):,}")
    print("\nDETECTION RESULTS")
    table(["DETECTOR", "FINDINGS"], sorted(case.counts.items()))
    if case.alerts:
        print("\nSEVERITY")
        risks = Counter(a["risk"] for a in case.alerts)
        for risk in dict.fromkeys(["Critical", "High", "Medium", "Low", *risks]):
            count = risks[risk]
            size = max(1, round(24 * count / len(case.alerts))) if count else 0
            line = f"  {risk:<10} {'#' * size:<24} {count:>5}"
            print(line if args.no_color else highlight(line, risk))

    def show(items):
        for a in items:
            risk = a["risk"]
            line = clean(f"  [{risk:<8}] [score={a['score']:>2}] {a['indicator']}  ({a['_meta']['detector']})")
            print(line if args.no_color else highlight(line, risk))

    ranked = sorted(case.alerts, key=lambda a: -a["score"])
    if args.per_module_top is not None:
        for detector in sorted(case.counts):
            items = [a for a in ranked if a["_meta"]["detector"] == detector]
            if items:
                print(f"\n{detector}")
                show(items[:args.per_module_top or None])
    if args.top > 0 and ranked:
        print(f"\nTOP {min(args.top, len(ranked))} FINDINGS BY SCORE")
        show(ranked[:args.top])

    output = "" if args.output_dir == Path("output") else f' --output-dir "{args.output_dir}"'
    source = "" if report else f' --input-dir "{args.input_dir}"'
    print("\nNEXT STEPS")
    print(clean(f"  memdfir investigate --case {case.case}{output}{source}"))
    print(clean(f"  memdfir cases show {case.case}{output}"))


# === Commands ================================================================

def _cmd_list() -> int:
    print("Detectors:")
    if len(DETECTOR_REGISTRY) == 0:
        print("  (none)")
    for d in DETECTOR_REGISTRY:
        print(f"  - {d.name:<32} raw_inputs: {d.raw_inputs}")
    print()
    print("Volatility plugins (image mode):")
    for key, full in PLUGINS.items():
        print(f"  - {key:<24} {full}")
    print()
    print("Connectors:")
    for cls in CONN_REGISTRY:
        print(f"  - {cls.name:<10} {cls.description}")
    return 0


def _cmd_detect(args) -> int:
    """Run detectors against raw Vol3 input and optionally print the result."""
    ctx = _build_ctx(args)
    orch = Orchestrator(ctx=ctx, input_dir=args.input_dir, output_dir=args.output_dir, env_dict={}, connector_names=[])
    results = orch.detect(args.detector)
    if not results or orch.failed:
        return 1
    if not args.no_show:
        _summary(orch, args)
    return 0


def _cmd_analyze(args) -> int:
    """Full workflow: detect + dispatch findings to connectors (or offline)."""
    ctx = _build_ctx(args)
    do_connectors = bool(args.connector) and not args.no_connectors
    env_dict = _load_dotenv()[1] if do_connectors else {}
    do_setup_views = do_connectors and not args.no_setup_views

    all_names = CONN_REGISTRY.names()
    target_names = ([n for n in args.connector if n in all_names]
                    if args.connector else [])

    total_steps = 1 + (1 if do_connectors else 0) + (1 if do_setup_views else 0)
    step = 1

    print()
    print("=" * 70)
    print("  Memory DFIR Analysis")
    print(f"  case={args.case_id}  host={args.host_id}")
    if args.dump_time:
        print(f"  dump_time={args.dump_time}")
    print("=" * 70)
    print()

    orch = Orchestrator(
        ctx=ctx, input_dir=args.input_dir, output_dir=args.output_dir,
        env_dict=env_dict, connector_names=target_names,
    )

    try:
        print(f"[{step}/{total_steps}] Detect")
        det_res = orch.detect(args.detector, image=args.image, vol_path=args.vol_path,
                              vol_offline=args.vol_offline, vol_timeout=args.vol_timeout or 1800,
                              plugins=args.plugin_plan, jobs=args.jobs or 1,
                              live=not args.no_progress, color=not args.no_color)
        args.metrics.update(run=orch.findings_dir.name, detectors=det_res, findings=sum(det_res.values()),
                            partial=orch.partial)
        if args.report and orch.findings_dir.is_dir():
            from analyzer.investigation import read_json
            for file, key in (("run.json", "analysis"), ("extraction.json", "collection")):
                path = orch.findings_dir / file
                if path.is_file():
                    meta = read_json(path)
                    if key == "analysis":
                        args.metrics[key] = {k: meta[k] for k in ("profile", "status", "seconds")}
                    else:
                        args.metrics[key] = {"selected": len(meta["plugins"]), "failed": len(meta["failed"]),
                                             "rows": sum(meta["counts"].values())}
        if not det_res or orch.failed:
            return 1
        print(f"      -> {sum(det_res.values())} findings produced over {len(det_res)} detectors")
        print()
        step += 1

        if do_connectors and target_names:
            print(f"[{step}/{total_steps}] Ingest via connectors : {target_names}")
            ingest_res = orch.ingest_all(progress=not args.no_progress and not args.no_color)
            args.metrics["ingestion"] = {name: pipeline.ingestion_stats(result)
                                         for name, result in ingest_res.items()}
            ingest_failed = False
            for cname, r in ingest_res.items():
                ingest_failed |= "error" in r or bool(r.get("total_err"))
                if "error" in r:
                    print(f"      [FAIL] {cname}: {r['error']}")
                else:
                    print(f"      -> {cname}: {r.get('total_ok', 0)} ok, {r.get('total_err', 0)} errors")
            print()
            step += 1

            if ingest_failed:
                print(problem("Ingestion did not complete.",
                              "Check memdfir elk status and the ingestion report before retrying."), file=sys.stderr)
                return 1
            if do_setup_views:
                print(f"[{step}/{total_steps}] Setup views via connectors : {target_names}")
                sv_res = orch.setup_views_all()
                args.metrics["view_errors"] = sum(int("error" in r) + len(r.get("errors", []))
                                                  for r in sv_res.values())
                args.metrics["partial"] |= bool(args.metrics["view_errors"])
                for cname, r in sv_res.items():
                    if "error" in r:
                        print(f"      [FAIL] {cname}: {r['error']}")
                    else:
                        c_n = len(r.get("created", []))
                        e_n = len(r.get("existed", []))
                        err_n = len(r.get("errors", []))
                        print(f"      -> {cname}: {c_n} created, {e_n} existed, {err_n} errors")
                print()
    finally:
        orch.close()

    if args.no_show:
        return 0

    _summary(orch, args)
    return 0


def _cmd_outputs(args) -> int:
    """Dispatch for 'memdfir outputs <action>'."""
    if args.outputs_action == "cleanup":
        return _do_outputs_cleanup(args)
    return 2


def _cmd_logs(args) -> int:
    """Dispatch for 'memdfir logs <action>'."""
    if args.logs_action == "cleanup":
        return _do_logs_cleanup(args)
    return 2


def _do_logs_cleanup(args) -> int:
    """Wipe logs/ contents. Recreates an empty logs/ + logs/connectors/."""
    import shutil
    log_dir = Path(args.log_dir)
    if not log_dir.exists():
        print(f"  {log_dir} does not exist, nothing to clean.")
        return 0
    files = [p for p in log_dir.rglob("*") if p.is_file()]
    if not files:
        print(f"  {log_dir} is already empty.")
        return 0
    print(f"  Will delete {len(files)} file(s) under {log_dir.resolve()}/ :")
    for p in files[:20]:
        print(f"    - {p.relative_to(log_dir.parent)}")
    if len(files) > 20:
        print(f"    ... ({len(files) - 20} more)")
    if args.dry_run:
        print("  [DRY RUN] nothing actually deleted.")
        return 0
    if not args.yes:
        try:
            sys.stderr.write("\n*** Confirm log deletion ? [y/N] ")
            sys.stderr.flush()
            ans = input("").strip().lower()
            if ans not in ("y", "yes"):
                print("  Aborted."); return 0
        except (EOFError, KeyboardInterrupt):
            print("  Aborted."); return 0
    try:
        shutil.rmtree(log_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / "connectors").mkdir(parents=True, exist_ok=True)
        print(f"  [ OK ] {log_dir}/ wiped (empty dir recreated)")
        return 0
    except Exception as e:
        print(f"  [FAIL] {e}")
        return 1


def _do_outputs_cleanup(args) -> int:
    """Remove output/findings/ and/or output/connectors/. Does NOT touch logs/ or input/."""
    import shutil

    output_dir = Path(args.output_dir)
    targets: list[Path] = []
    if not args.keep_findings:
        targets.append(output_dir / "findings")
    if not args.keep_reports:
        targets.append(output_dir / "connectors")

    existing = [p for p in targets if p.exists()]

    if not existing:
        print(f"  Nothing to delete under {output_dir}/")
        return 0

    print(f"  Will delete the following paths under {output_dir.resolve()}/ :")
    for p in existing:
        n_files = sum(1 for _ in p.rglob("*") if _.is_file())
        print(f"    - {p}  ({n_files} files)")

    if args.dry_run:
        print("  [DRY RUN] nothing actually deleted.")
        return 0

    if not args.yes:
        try:
            sys.stderr.write("\n*** Confirm deletion ? [y/N] ")
            sys.stderr.flush()
            ans = input("").strip().lower()
            if ans not in ("y", "yes"):
                print("  Aborted.")
                return 0
        except (EOFError, KeyboardInterrupt):
            print("  Aborted."); return 0

    for p in existing:
        try:
            shutil.rmtree(p)
            print(f"  [ OK ] removed {p}")
        except Exception as e:
            print(f"  [FAIL] {p} : {e}")
            return 1

    return 0


def _cmd_connector_dispatch(args) -> int:
    """Generic dispatch for 'memdfir <connector_name> <action>'."""
    from analyzer.connector.base import ConnectorError

    name = args.command
    action = args.elk_action

    # Setup root logging + silence backend warnings
    _, env_dict = _load_dotenv()
    log_level = env_dict.get("LOG_LEVEL", "INFO")
    log_dir   = env_dict.get("LOG_DIR", "logs")
    verify    = env_dict.get("ELASTIC_VERIFY_CERTS", "true").lower() in ("1", "true", "yes")
    setup_logging(level=log_level, log_dir=log_dir,
                  silence_urllib3=(not verify),
                  extra_silence_modules=["elasticsearch"])

    # Connector-specific logger
    log = get_connector_logger(name, log_dir=log_dir)

    try:
        cls = CONN_REGISTRY.get(name)
    except KeyError as e:
        log.error(str(e))
        final_status(log, success=False, errors_count=1); return 1

    # Build a NormalizationContext from ingest-specific args (case-id / host-id /
    # dump-time live on the 'ingest' subparser only). Other actions don't need
    # a ctx; the connector will fall back to a default NormalizationContext().
    ctx = None
    if action == "ingest":
        if args.from_run:
            from analyzer.investigation import Case, ERRORS
            try:
                case = Case(Path(args.output_dir), args.case_id)
                if args.host_id is not None and args.host_id != case.host:
                    raise ValueError("Host mismatch")
            except ERRORS:
                log.error("Cannot resume this case. Check the host and memdfir cases list --all-runs.")
                return 5
            args.host_id = case.host
            args.metrics.update(run=case.path.name, partial=bool(case.extraction.get("failed")))
        elif args.host_id is None:
            args.host_id = "unknown-host"
        ctx = NormalizationContext(
            case_id   = getattr(args, "case_id", "CASE-001"),
            host_id   = getattr(args, "host_id", "unknown-host"),
            dump_time = parse_vol3_time(args.dump_time) if getattr(args, "dump_time", None) else None,
        )

    # Build connector via from_env with CLI overrides
    overrides = {
        "url":             getattr(args, "url", None),
        "user":            getattr(args, "user", None),
        "password":        getattr(args, "password", None),
        "api_key":         getattr(args, "api_key", None),
        "ca_cert":         getattr(args, "ca_cert", None),
        "verify":          (False if getattr(args, "no_verify_certs", False) else None),
        "timeout":         getattr(args, "timeout", None),
        "bulk_size":       getattr(args, "bulk_size", None),
        "index_prefix":    getattr(args, "index_prefix", None),
        "kibana_url":      getattr(args, "kibana_url", None),
        "kibana_user":     getattr(args, "kibana_user", None),
        "kibana_password": getattr(args, "kibana_password", None),
        "kibana_api_key":  getattr(args, "kibana_api_key", None),
        "kibana_ca_cert":  getattr(args, "kibana_ca_cert", None),
        "ctx":             ctx,
    }
    try:
        connector = cls.from_env(env_dict, **overrides)
    except (ValueError, ConnectorError) as e:
        log.error(f"[CFG ] {backend_issue(e)}")
        final_status(log, success=False, errors_count=1); return 1

    try:
        if action == "status":
            return _do_status(connector, log)
        if action == "ingest":
            return _do_ingest(connector, args, log)
        if action == "setup-views":
            return _do_setup_views(connector, args, log)
        if action == "setup-dashboards":
            return _do_setup_dashboards(connector, args, log)
        if action == "cleanup":
            return _do_cleanup(connector, args, log)
        log.error(f"Unknown action: {action}")
        return 2
    except ConnectorError as exc:
        log.error(backend_issue(exc))
        return 5
    finally:
        connector.close()


def _do_status(connector, log) -> int:
    try:
        st = connector.status()
    except Exception as e:
        log.error(f"status failed: {backend_issue(e)}"); return 5
    for backend, info in st.items():
        log.info(f"=== {backend.upper()} ===")
        if "error" in info:
            log.error(backend_issue(info["error"]))
            continue
        for k, v in info.items():
            if k == "url":
                continue
            if isinstance(v, list) and k.endswith("_names"):
                log.info(f"  {k} :")
                for n in v[:20]:
                    log.info(f"      - {n}")
                if len(v) > 20:
                    log.info(f"      ... ({len(v) - 20} more)")
            elif isinstance(v, dict):
                log.info(f"  {k} :")
                for sk, sv in v.items():
                    log.info(f"      {sk:<12} = {sv}")
            else:
                log.info(f"  {k:<18} = {v}")
    return 0


def _do_ingest(connector, args, log) -> int:
    requested = args.source or ["all"]
    if "all" in requested:
        sources = ["normalized", "raw", "findings"]
    else:
        order = ["normalized", "entities", "raw", "findings"]
        sources = [s for s in order if s in requested]

    log.info(f"[CFG ] sources       = {sources}")
    log.info(f"[CFG ] filter        = {args.filter or '(none)'}")
    log.info(f"[CFG ] dry-run       = {args.dry_run}")
    log.info(f"[CFG ] input-dir     = {args.input_dir}")
    log.info(f"[CFG ] output-dir    = {args.output_dir}")
    log.info(f"[CFG ] case-id       = {args.case_id}")
    log.info(f"[CFG ] host-id       = {args.host_id}")
    log.info(f"[CFG ] dump-time     = {args.dump_time or '(auto)'}")

    try:
        res = connector.ingest(
            output_dir=Path(args.output_dir),
            sources=sources,
            input_dir=Path(args.input_dir),
            filter_stems=args.filter,
            dry_run=args.dry_run,
            skip_template=args.skip_template,
            from_run=args.from_run,
            expected_run=args.metrics.get("run"),
            progress=not args.no_progress,
        )
    except Exception as e:
        log.error(f"ingest failed: {backend_issue(e)}")
        final_status(log, success=False, errors_count=1); return 5

    if isinstance(getattr(args, "metrics", None), dict):
        args.metrics["ingestion"] = {"elk": pipeline.ingestion_stats(res)}
    if args.dry_run:
        log.info("=== DRY RUN ===")
        for src, src_res in res["sources"].items():
            if src_res.get("skipped"):
                log.info(f"  --- {src} (SKIP : {src_res.get('reason')}) ---")
                continue
            log.info(f"  --- source: {src} ---")
            for f in src_res.get("files", []):
                if "skipped" in f:
                    continue
                log.info(f"    {f['file']:<40} -> {f.get('index', '?'):<45} {f.get('docs', 0)} docs")
        return 6 if res["total_err"] else 0

    log.info("=== Summary per source ===")
    for src, src_res in res["sources"].items():
        if src_res.get("skipped"):
            log.warning(f"  {src:<12} : SKIP ({src_res.get('reason')})")
            continue
        log.info(f"  {src:<12} : {src_res.get('ok', 0)} ok, {src_res.get('err', 0)} errors")
        for f in src_res.get("files", []):
            if "error" in f:
                log.error(f"      [FAIL] {f['file']} : {backend_issue(f['error'])}"); continue
            if "skipped" in f:
                continue
            status = "[ OK ]" if f.get("err", 0) == 0 else "[WARN]"
            log.info(f"      {status} {f['file']:<35} -> {f['index']:<45} "
                     f"{f.get('ok', 0)} ok, {f.get('err', 0)} err")
            for summ in f.get("errors_summary", []):
                log.warning(f"          {summ['count']}x {backend_issue(summ['signature'])}")

    log.info(f"=== TOTAL : {res['total_ok']} ok, {res['total_err']} errors ===")
    if res["total_err"] > 0:
        final_status(log, success=False, errors_count=res["total_err"])
    return 0 if res["total_err"] == 0 else 6


def _do_setup_views(connector, args, log) -> int:
    try:
        res = connector.setup_views(recreate=args.recreate, dry_run=args.dry_run)
    except Exception as e:
        log.error(f"setup_views failed: {backend_issue(e)}")
        final_status(log, success=False, errors_count=1); return 5
    if res.get("dry_run"):
        log.info("=== DRY RUN setup_views ===")
        for n in res.get("would_create", []):
            log.info(f"    - {n}")
        return 0
    for n in res.get("created", []):
        log.info(f"[ OK ] {n} created")
    for n in res.get("existed", []):
        log.info(f"[SKIP] {n} already exists")
    for n, err in res.get("errors", []):
        log.error(f"[FAIL] {n} : {backend_issue(err)}")
    return 0


def _do_setup_dashboards(connector, args, log) -> int:
    overwrite = not getattr(args, "no_overwrite", False)
    try:
        res = connector.setup_dashboards(dry_run=args.dry_run, overwrite=overwrite)
    except Exception as e:
        log.error(f"setup_dashboards failed: {backend_issue(e)}")
        final_status(log, success=False, errors_count=1); return 5
    if res.get("dry_run"):
        log.info("=== DRY RUN setup_dashboards ===")
        for n in res.get("would_import", []):
            log.info(f"    - {n}")
        return 0
    success_count = res.get("successCount", 0)
    success = res.get("success", False)
    log.info(f"[ OK ] {success_count} saved object(s) imported "
             f"(overwrite={overwrite}, success={success})")
    for w in res.get("warnings", []) or []:
        log.warning(f"      WARN : {backend_issue(w)}")
    errs = res.get("errors", []) or []
    for e in errs:
        log.error(f"      [FAIL] {backend_issue(e)}")
    if errs:
        final_status(log, success=False, errors_count=len(errs))
        return 6
    return 0


def _do_cleanup(connector, args, log) -> int:
    res = connector.cleanup(
        keep_template=args.keep_template,
        keep_views=args.keep_dataviews,
        only_indices=args.only_elastic,
        dry_run=True,
    )
    log.info(f"=== Indices to delete ({len(res['indices_to_delete'])}) ===")
    for n in res["indices_to_delete"]:
        log.info(f"    - {n}")
    log.info(f"=== Data views to delete ({len(res['dataviews_to_delete'])}) ===")
    for n in res["dataviews_to_delete"]:
        log.info(f"    - {n}")
    objects = res.get("objects_to_delete", [])
    log.info(f"=== Saved objects to delete ({len(objects)}) ===")
    for kind, obj_id in objects:
        log.info(f"    - {kind}: {obj_id}")
    tpl = res.get("template_to_delete")
    log.info(f"=== Template : {tpl or '(none)'} ===")

    if args.dry_run:
        log.info("=== DRY RUN : nothing deleted ===")
        return 0

    if not args.yes:
        try:
            sys.stderr.write(
                f"\n*** Confirm deletion of {len(res['indices_to_delete'])} indices, "
                f"{len(res['dataviews_to_delete'])} data views, {len(objects)} saved objects, "
                f"template={tpl or 'none'} ? [y/N] "
            )
            sys.stderr.flush()
            ans = input("").strip().lower()
            if ans not in ("y", "yes"):
                log.info("Aborted."); return 0
        except (EOFError, KeyboardInterrupt):
            log.info("Aborted."); return 0

    res = connector.cleanup(
        keep_template=args.keep_template,
        keep_views=args.keep_dataviews,
        only_indices=args.only_elastic,
        dry_run=False, approved=res,
    )
    log.info(f"[ OK ] indices deleted : {len(res.get('indices_deleted', []))}")
    if res.get("template_deleted"):
        log.info("[ OK ] template deleted")
    if res.get("dataviews_deleted"):
        log.info(f"[ OK ] data views deleted : {len(res['dataviews_deleted'])}")
    errs = (len(res.get("indices_errors") or []) +
            len(res.get("dataviews_errors") or []) +
            len(res.get("dashboards_errors") or []) +
            (1 if res.get("template_error") else 0))
    if errs:
        final_status(log, success=False, errors_count=errs)
    return 0 if errs == 0 else 6


# === Main ====================================================================

def main(argv=None) -> int:
    try:
        return _main(argv)
    except BrokenPipeError:
        return 1
    except OSError as exc:
        print(f"[FAIL] {file_issue(exc)}", file=sys.stderr)
        return 1


def _main(argv=None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        from analyzer.terminal import welcome
        welcome(__version__)
        return 0

    p = argparse.ArgumentParser(
        prog="memdfir",
        description=(
            "memdfir.\n\n"
            "Analyze Windows memory images with Volatility 3 or read existing JSON exports. "
            "Review local findings or send evidence and alerts to Elasticsearch and Kibana."
        ),
        epilog=(
            "Examples:\n"
            "  memdfir list                                  List registered detectors and connectors\n"
            "  memdfir detect                                Run detectors and color-print findings\n"
            "  memdfir detect --detector hive_orphan         Run a single detector\n"
            "  memdfir analyze --image capture.raw           Extract with Volatility 3 and detect locally\n"
            "  memdfir analyze --no-connectors               Offline (detect + summary only)\n"
            "  memdfir analyze --connector elk               Detect and ingest into ELK\n"
            "  memdfir elk ingest --source findings          Push findings into Elasticsearch\n"
            "  memdfir elk cleanup --dry-run                 Preview ELK cleanup\n"
            "  memdfir elk status                            Test ELK connectivity\n"
            "  memdfir outputs cleanup --dry-run             Preview local outputs cleanup\n"
            "  memdfir logs cleanup --dry-run                Preview logs cleanup\n"
            "\n"
            "See README.md for details.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="<command>")

    from analyzer import investigation
    investigation.register(sub)
    doctor.register(sub)

    # memdfir list
    sub.add_parser("list", help="List registered detectors and connectors.")

    # memdfir detect
    p_det = sub.add_parser(
        "detect",
        help="Read raw Vol3 and emit neutral findings (+ colored terminal output).",
    )
    p_det.add_argument("--detector", choices=DETECTOR_REGISTRY.names(), action="append", default=None)
    _add_pipeline_args(p_det)
    _add_display_args(p_det)

    # memdfir analyze
    p_ana = sub.add_parser(
        "analyze",
        help="Analyze a Windows image locally or process existing JSON exports.",
    )
    _add_pipeline_args(p_ana, images=True)
    p_ana.add_argument("--report", type=Path, help="Write an execution summary to a new JSON file.")
    p_ana.add_argument("--connector", choices=CONN_REGISTRY.names(), action="append", default=None,
                       help="Send results to this connector (default: local files only).")
    p_ana.add_argument("--no-connectors", action="store_true",
                       help="Disable backend ingestion. Use --vol-offline to disable symbol downloads.")
    p_ana.add_argument("--no-setup-views", action="store_true",
                       help="Skip the view setup step after ingestion.")
    p_ana.add_argument("--detector", choices=DETECTOR_REGISTRY.names(), action="append", default=None)
    _add_display_args(p_ana)

    # memdfir outputs <action>
    p_out = sub.add_parser(
        "outputs",
        help="Manage local outputs (output/findings/, output/connectors/).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    out_sub = p_out.add_subparsers(dest="outputs_action", required=True, metavar="<action>")
    p_out_cln = out_sub.add_parser(
        "cleanup",
        help="Remove output/findings/ and/or output/connectors/.",
        description=(
            "Remove the local NDJSON findings and connector reports so the next run "
            "starts from a clean state. Logs and ELK indices are untouched (use "
            "'memdfir logs cleanup' and 'memdfir elk cleanup' for those)."
        ),
        epilog=(
            "Examples:\n"
            "  memdfir outputs cleanup                       Wipe findings + connector reports\n"
            "  memdfir outputs cleanup --dry-run             Show what would be deleted\n"
            "  memdfir outputs cleanup --yes                 Skip confirmation\n"
            "  memdfir outputs cleanup --keep-reports        Wipe findings only\n"
            "  memdfir outputs cleanup --keep-findings       Wipe connector reports only"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p_out_cln.add_argument("--output-dir", default="output", type=Path,
                            help="Output root to clean (default: output).")
    p_out_cln.add_argument("--dry-run", action="store_true")
    p_out_cln.add_argument("--yes", "-y", action="store_true")
    p_out_cln.add_argument("--keep-reports", action="store_true",
                            help="Keep output/connectors/<name>/reports/ (delete findings only).")
    p_out_cln.add_argument("--keep-findings", action="store_true",
                            help="Keep output/findings/ (delete connector reports only).")

    # memdfir logs <action>
    p_logs = sub.add_parser(
        "logs",
        help="Manage local logs (logs/ directory).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    logs_sub = p_logs.add_subparsers(dest="logs_action", required=True, metavar="<action>")
    p_logs_cln = logs_sub.add_parser(
        "cleanup",
        help="Remove the contents of the logs/ directory.",
        description=(
            "Remove all log files under logs/ (memdfir.log, detectors.log, "
            "connectors/*.log and their rotations). The directory itself is recreated empty."
        ),
        epilog=(
            "Examples:\n"
            "  memdfir logs cleanup                Wipe logs/ (with confirmation)\n"
            "  memdfir logs cleanup --dry-run      Show what would be deleted\n"
            "  memdfir logs cleanup --yes          Skip confirmation"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p_logs_cln.add_argument("--log-dir", default="logs", type=Path,
                             help="Logs directory to clean (default: logs).")
    p_logs_cln.add_argument("--dry-run", action="store_true")
    p_logs_cln.add_argument("--yes", "-y", action="store_true")

    # Dynamic per-connector subparsers
    for conn_cls in CONN_REGISTRY:
        cn = conn_cls.name
        p_conn = sub.add_parser(
            cn,
            help=f"Connector '{cn}' : {conn_cls.description}",
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        c_sub = p_conn.add_subparsers(dest="elk_action", required=True, metavar="<action>")

        p_c_ing = c_sub.add_parser(
            "ingest", help=f"Push docs to {cn}.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        conn_cls.add_cli_args(p_c_ing, "ingest")

        p_c_cln = c_sub.add_parser(
            "cleanup", help=f"Cleanup {cn} (indices/views/templates).",
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        conn_cls.add_cli_args(p_c_cln, "cleanup")

        p_c_dv = c_sub.add_parser(
            "setup-views", help=f"Create views/dashboards in {cn}.",
        )
        conn_cls.add_cli_args(p_c_dv, "setup-views")

        p_c_dash = c_sub.add_parser(
            "setup-dashboards", help=f"Auto-deploy dashboards in {cn}.",
        )
        conn_cls.add_cli_args(p_c_dash, "setup-dashboards")

        p_c_st = c_sub.add_parser(
            "status", help=f"Test connectivity and inventory for {cn}.",
        )
        conn_cls.add_cli_args(p_c_st, "status")

    args = p.parse_args(argv)
    if args.command in ('cases', 'investigate'):
        return investigation.execute(args)

    if args.command == "analyze":
        selection = (args.plugins, args.exclude_plugins, args.plugin_config, args.profile)
        args.plugin_plan = None
        if any(value is not None for value in selection):
            if args.image is None:
                p.error("Plugin selection requires --image")
            detectors = [DETECTOR_REGISTRY.get(n) for n in args.detector] if args.detector else list(DETECTOR_REGISTRY)
            try:
                args.plugin_plan = plugin_plan(
                    detectors, profile=args.profile, strict=bool(args.detector), config=args.plugin_config,
                    include=args.plugins.split(",") if args.plugins is not None else None,
                    exclude=args.exclude_plugins.split(",") if args.exclude_plugins is not None else None,
                )
            except (ValueError, OSError) as exc:
                if isinstance(exc, OSError):
                    p.error(problem("Cannot read the plugin configuration.", "Check the path and permissions for --plugin-config."))
                if args.plugin_config:
                    p.error(problem(str(exc), "Check the JSON structure against examples/plugins.json."))
                p.error(str(exc))
        if args.image is None and (args.vol_path or args.vol_offline or args.jobs or args.vol_timeout is not None):
            p.error("Volatility options require --image")
        if args.vol_timeout is not None and args.vol_timeout < 1:
            p.error("--vol-timeout must be positive")
        if args.connector and args.no_connectors:
            p.error("Choose either --connector or --no-connectors")

    # Dispatch
    if args.command == "doctor":
        return doctor.run(args, {} if args.local else _load_dotenv()[1])
    if args.command == "list":
        return _cmd_list()
    if args.command == "detect":
        return _cmd_detect(args)
    if args.command == "analyze":
        return pipeline.execute(args, _cmd_analyze)
    if args.command == "outputs":
        return _cmd_outputs(args)
    if args.command == "logs":
        return _cmd_logs(args)
    if args.command in CONN_REGISTRY.names():
        if args.command == "elk" and args.elk_action == "ingest":
            return pipeline.execute(args, _cmd_connector_dispatch)
        return _cmd_connector_dispatch(args)

    return 0


if __name__ == "__main__":
    sys.exit(main())
