"""Orchestrator: single entry point for detection + connector dispatch.

Responsibilities:
  - run detectors against raw Volatility 3 input (input/image.vmem_*.json)
  - persist neutral findings to output/findings/case-<id>/<run>/<detector>.ndjson
  - dispatch findings to one or several backend connectors
  - coordinate cleanup, view setup, status across connectors

Designed to be usable both from the CLI and as a Python API.
"""
from __future__ import annotations

import json
import sys
from analyzer.diagnostics import backend_issue, file_issue, problem
from datetime import datetime, timezone
from time import monotonic
from pathlib import Path
from typing import Any, Optional

from analyzer.connector import REGISTRY as CONN_REGISTRY
from analyzer.core.context import NormalizationContext
from analyzer.core.runs import case_dir, start_run, publish_run, collection_profile
from analyzer.core.io import read_json, write_ndjson
from analyzer.core.logging import get_logger
from analyzer.detectors import REGISTRY as DETECTOR_REGISTRY


def _auto_dump_time(input_dir):
    """Try to extract SystemTime from input/image.vmem_info.json (Vol3 windows.info)."""
    from analyzer.core.time import parse_vol3_time
    info_path = input_dir / "image.vmem_info.json"
    if not info_path.exists():
        return None
    try:
        rows = read_json(info_path)
        if isinstance(rows, list):
            for r in rows:
                if isinstance(r, dict) and r.get("Variable") == "SystemTime":
                    return parse_vol3_time(r.get("Value"))
    except Exception:
        return None
    return None


class Orchestrator:
    """Coordinate detection and the registered backend connectors."""

    def __init__(
        self,
        ctx: NormalizationContext,
        input_dir: Path | str = Path("input"),
        output_dir: Path | str = Path("output"),
        env_dict: Optional[dict[str, str]] = None,
        connector_names: Optional[list[str]] = None,
    ):
        self.ctx = ctx
        self.input_dir = Path(input_dir)
        self.output_dir = Path(output_dir)
        self.case_dir = case_dir(self.output_dir, ctx.case_id)
        self.findings_dir = self.case_dir
        self.failed = 0
        self.env_dict = env_dict or {}
        self.connector_names = (
            connector_names if connector_names is not None else CONN_REGISTRY.names()
        )
        self._connectors: dict = {}
        self.log = get_logger("memdfir.orchestrator")

    # === Detection (backend-agnostic) =======================================

    def detect(self, detector_names: Optional[list[str]] = None, *,
               image: Path | None = None, vol_path: Path | None = None,
               vol_offline: bool = False, vol_timeout: int = 1800,
               plugins: list[str] | None = None, jobs: int = 1,
               live: bool = True, color: bool = True) -> dict[str, int]:
        """Run detectors and write neutral findings to output/findings/case-<id>/<run>/<detector>.ndjson.

        Each detector reads raw Volatility 3 input from input/image.vmem_<plugin>.json
        (paths declared via Detector.raw_inputs) and returns neutral findings.
        Returns a mapping {detector_name: count_of_findings}.
        """
        self.findings_dir = start_run(self.case_dir)
        profile = "exports"
        if image is not None:
            from analyzer.core.extraction import plugin_plan
            if plugins is None:
                targets = ([DETECTOR_REGISTRY.get(n) for n in detector_names]
                           if detector_names else list(DETECTOR_REGISTRY))
                plugins = plugin_plan(targets, strict=bool(detector_names))
            profile = collection_profile(plugins)
        started = monotonic()
        metadata = {"started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "host": self.ctx.host_id, "profile": profile}

        def save(status):
            tmp = self.findings_dir / "run.tmp"
            metadata.update(status=status, seconds=round(monotonic() - started, 3))
            tmp.write_text(json.dumps(metadata), encoding="utf-8")
            tmp.replace(self.findings_dir / "run.json")

        save("running")
        status = "failed"
        self.partial = False
        try:
            results = self._detect(detector_names, image, vol_path, vol_offline, vol_timeout, plugins, jobs, live, color)
            if results and not self.failed:
                status = "partial" if self.partial else "completed"
            return results
        except KeyboardInterrupt:
            status = "interrupted"
            raise
        finally:
            save(status)

    def _detect(self, detector_names, image, vol_path, vol_offline, vol_timeout, plugins, jobs, live, color):
        self.failed = skipped = 0
        self.log.info(f"[orch] detect : {detector_names or 'all'}")

        targets = (
            [DETECTOR_REGISTRY.get(n) for n in detector_names]
            if detector_names
            else list(DETECTOR_REGISTRY)
        )

        if image is not None:
            from analyzer.core.extraction import extract, plugin_plan
            self.input_dir = self.findings_dir / "exports"
            try:
                plan = plugin_plan(targets, include=plugins, strict=bool(detector_names))
                counts = {}
                failures = extract(image, self.input_dir, plan, executable=vol_path,
                                   offline=vol_offline, timeout=vol_timeout, jobs=jobs,
                                   case=self.ctx.case_id, live=live, color=color, counts=counts)
                self.partial = bool(failures)
                report = {"plugins": plan, "failed": failures, "counts": counts, "image": image.name}
                (self.findings_dir / "extraction.json").write_text(
                    json.dumps(report, indent=2), encoding="utf-8")
                print(f"[EXTRACTION] ok={len(plan)-len(failures)} failed={len(failures)}")
            except (OSError, ValueError) as exc:
                self.failed = 1
                issue = file_issue(exc) if isinstance(exc, OSError) else exc
                print(f"[FAIL] Extraction aborted: {issue}", file=sys.stderr)
                return {}

        # Auto-fill ctx.dump_time from windows.info so detectors that lack a
        # native timestamp produce findings with a meaningful @timestamp
        # (otherwise Kibana time-based data views hide them).
        if self.ctx.dump_time is None:
            ts = _auto_dump_time(self.input_dir)
            if ts is not None:
                self.ctx.dump_time = ts
                self.log.info(f"[orch] dump_time auto-extracted from windows.info : {ts}")

        results: dict[str, int] = {}
        for det in targets:
            try:
                raw_inputs: dict[str, list[dict]] = {}
                missing: list[str] = []
                for plugin_name in det.raw_inputs:
                    f = self.input_dir / f"image.vmem_{plugin_name}.json"
                    if not f.exists():
                        missing.append(f"input/{plugin_name}")
                        continue
                    try:
                        payload = read_json(f)
                    except (json.JSONDecodeError, UnicodeError) as exc:
                        raise ValueError(f"Invalid Volatility rows in {f.name}") from exc
                    if not isinstance(payload, (list, dict)) or (
                        isinstance(payload, list) and any(not isinstance(row, dict) for row in payload)
                    ):
                        raise ValueError(f"Invalid Volatility rows in {f.name}")
                    raw_inputs[plugin_name] = payload if isinstance(payload, list) else [payload]

                if missing:
                    skipped += 1
                    print(f"[SKIP] {det.name:<28} missing inputs : {missing}")
                    continue

                findings = det.run({}, raw_inputs, self.ctx)
                for f in findings:
                    meta = f.setdefault("_meta", {})
                    if "category" not in meta:
                        meta["category"] = det.category
                output_file = self.findings_dir / f"{det.name}.ndjson"
                n = write_ndjson(output_file, findings)
                results[det.name] = n
                print(f"[ OK ] {det.name:<28} -> {output_file.name}  ({n} findings)")
            except Exception as e:
                self.failed += 1
                if isinstance(e, OSError):
                    issue = file_issue(e)
                elif isinstance(e, ValueError) and str(e).startswith("Invalid Volatility rows in "):
                    issue = problem(f"{det.name}: {e}",
                                    "Check the Volatility JSON format and the detector inputs listed by memdfir list.")
                else:
                    issue = problem(f"{det.name} failed ({type(e).__name__}).",
                                    "Verify the exports and retry this detector with --detector.")
                print(f"[FAIL] {issue}", file=sys.stderr)
        print(f"[SUMMARY] ok={len(results)} skipped={skipped} failed={self.failed} "
              f"findings={sum(results.values())}")
        if results and not self.failed:
            publish_run(self.findings_dir, self.ctx, results)
        else:
            if self.failed:
                print("[ERROR] Detection failed. No results were published for ingestion.", file=sys.stderr)
            else:
                print(problem("No detector had all required inputs.",
                              "Check --input-dir for image.vmem_<plugin>.json files. Run memdfir list for requirements."),
                      file=sys.stderr)
        return results

    # === Per-connector dispatch =============================================

    def _get_connector(self, name: str):
        """Instantiate the connector via from_env (lazy and cached).

        The orchestrator's NormalizationContext is forwarded so connectors
        can stamp ECS docs with the correct case.id / host.id / @timestamp.
        """
        if name not in self._connectors:
            try:
                cls = CONN_REGISTRY.get(name)
                self._connectors[name] = cls.from_env(self.env_dict, ctx=self.ctx)
            except Exception as e:
                self.log.error(f"[orch] connector '{name}' init failed : {backend_issue(e)}")
                raise
        return self._connectors[name]

    def ingest_all(self, sources: Optional[list[str]] = None,
                   filter_stems: Optional[list[str]] = None,
                   dry_run: bool = False, progress: bool = False) -> dict[str, Any]:
        """Call ingest() on every target connector.

        Connectors receive both input_dir (raw Vol3) and output_dir
        (findings) so they can choose the right source on-the-fly.
        """
        sources = sources or ["normalized", "raw", "findings"]
        results: dict[str, Any] = {}
        for name in self.connector_names:
            try:
                conn = self._get_connector(name)
                self.log.info(f"[orch] ingest -> {name} (sources={sources})")
                results[name] = conn.ingest(
                    output_dir=self.output_dir,
                    sources=sources,
                    input_dir=self.input_dir,
                    filter_stems=filter_stems,
                    dry_run=dry_run,
                    **({"progress": progress, "expected_run": self.findings_dir.name} if name == "elk" else {}),
                )
            except Exception as e:
                self.log.error(f"[orch] ingest {name} failed : {backend_issue(e)}")
                results[name] = {"error": backend_issue(e)}
        return results

    def setup_views_all(self, recreate: bool = False, dry_run: bool = False) -> dict[str, Any]:
        results: dict[str, Any] = {}
        for name in self.connector_names:
            try:
                conn = self._get_connector(name)
                self.log.info(f"[orch] setup_views -> {name}")
                results[name] = conn.setup_views(recreate=recreate, dry_run=dry_run)
            except Exception as e:
                self.log.error(f"[orch] setup_views {name} failed : {backend_issue(e)}")
                results[name] = {"error": backend_issue(e)}
        return results

    def cleanup_all(self, keep_template: bool = False, keep_views: bool = False,
                    only_indices: bool = False, dry_run: bool = False) -> dict[str, Any]:
        results: dict[str, Any] = {}
        for name in self.connector_names:
            try:
                conn = self._get_connector(name)
                self.log.info(f"[orch] cleanup -> {name}")
                results[name] = conn.cleanup(
                    keep_template=keep_template, keep_views=keep_views,
                    only_indices=only_indices, dry_run=dry_run,
                )
            except Exception as e:
                self.log.error(f"[orch] cleanup {name} failed : {backend_issue(e)}")
                results[name] = {"error": backend_issue(e)}
        return results

    def status_all(self) -> dict[str, Any]:
        results: dict[str, Any] = {}
        for name in self.connector_names:
            try:
                conn = self._get_connector(name)
                results[name] = conn.status()
            except Exception as e:
                results[name] = {"error": backend_issue(e)}
        return results

    # === Combined workflow ==================================================

    def analyze(self, do_connectors: bool = True, do_setup_views: bool = True,
                detector_names: Optional[list[str]] = None) -> dict[str, Any]:
        """Full workflow: detect + (ingest + setup_views) when enabled."""
        out: dict[str, Any] = {}
        out["detect"] = self.detect(detector_names)
        if do_connectors and self.connector_names:
            out["ingest"] = self.ingest_all()
            if do_setup_views:
                out["setup_views"] = self.setup_views_all()
        return out

    def close(self) -> None:
        """Close every instantiated connector."""
        for conn in self._connectors.values():
            try:
                conn.close()
            except Exception:
                pass
        self._connectors.clear()
