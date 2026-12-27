"""ELKConnector: unified Elasticsearch + Kibana backend.

Implements the Connector ABC. The CLI dispatches generic actions
(ingest / cleanup / setup-views / status) without knowing any ELK
specifics: all backend-specific logic (ECS docs, data views, index
templates, etc.) lives in this package.

ingest() supports four sources:
  - 'entities'   : rebuilds process summaries from unfiltered exports.
                    Also included in full normalized ingestion.
  - 'normalized' : reads raw Vol3 input/image.vmem_*.json, runs the
                    matching normalizer in-memory, pushes ECS docs to
                    memory-dfir-<category>.
  - 'raw'        : reads raw Vol3 input/image.vmem_*.json, stringifies
                    every entry into raw.* keyword fields, pushes to
                    memory-dfir-<plugin>-raw.
  - 'findings'   : reads output_dir/findings/<detector>.ndjson (neutral
                    Finding format), transforms via neutral_finding_to_ecs(),
                    pushes to memory-dfir-alerts-<category>.
"""
from __future__ import annotations

from analyzer.diagnostics import backend_issue

import json
from pathlib import Path
from typing import Any, Optional

from analyzer.connector.base import (
    Connector,
    ConnectorAuthError,
    ConnectorConnectionError,
    ConnectorError,
)
from analyzer.connector.elk.format import neutral_finding_to_ecs
from analyzer.connector.elk.elastic import (
    ElasticConnector,
    INDEX_TEMPLATE_NAME,
    INDEX_TEMPLATE_VERSION,
    resolve_index_name,
    resolve_raw_index_name,
)
from analyzer.core.context import NormalizationContext
from analyzer.core.env import resolve, resolve_bool, resolve_int, require
from analyzer.core.io import read_json, read_ndjson
from analyzer.core.logging import get_connector_logger
from analyzer.core.reports import write_connector_report
from analyzer.core.time import parse_vol3_time


# Input file pattern: image.vmem_<plugin>.json
_INPUT_GLOB = "image.vmem_*.json"
_INPUT_PREFIX = "image.vmem_"


def _plugin_from_input_path(path: Path) -> str:
    """image.vmem_pslist.json -> 'pslist'."""
    stem = path.stem
    if stem.startswith(_INPUT_PREFIX):
        return stem[len(_INPUT_PREFIX):]
    return stem


def _stringify(value: Any) -> Any:
    """Recursively stringify primitives so raw.* always maps to keyword."""
    if value is None:
        return None
    if isinstance(value, dict):
        return {k: _stringify(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_stringify(v) for v in value]
    return str(value)


def _build_raw_doc(plugin: str, entry: dict, ctx: NormalizationContext) -> dict:
    """Build a raw doc (all fields under raw.*, no parsing/typing)."""
    doc: dict[str, Any] = {
        "event.module":  "volatility",
        "event.dataset": f"volatility.{plugin}_raw",
        "event.kind":    "event",
        "case.id":       ctx.case_id,
        "host.id":       ctx.host_id,
    }
    if ctx.dump_time is not None:
        doc["@timestamp"] = ctx.dump_time.isoformat()

    children = entry.get("__children", []) if isinstance(entry, dict) else []
    for key, value in entry.items():
        if key == "__children":
            continue
        doc[f"raw.{key}"] = _stringify(value)

    if children:
        doc["raw.children_count"] = len(children)
        doc["raw.children"] = json.dumps(children, default=str, ensure_ascii=False)
    else:
        doc["raw.children_count"] = 0

    return doc


def _auto_dump_time(input_dir: Path):
    """Try to extract SystemTime from input/image.vmem_info.json."""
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


class ELKConnector(Connector):
    """Connector for ELK = Elasticsearch + Kibana under a single interface."""

    name        = "elk"
    description = "Elasticsearch + Kibana (push docs + data views + cleanup)"

    def __init__(self, elastic: ElasticConnector, kibana_config: Optional[dict] = None,
                 index_prefix: str = "memory-dfir", ctx: Optional[NormalizationContext] = None):
        self._elastic = elastic
        self._kibana_cfg = kibana_config or {}
        self._kibana_client = None
        self.index_prefix = index_prefix
        self.ctx = ctx or NormalizationContext()
        self.logger = get_connector_logger(self.name)

    # === Factory =============================================================

    @classmethod
    def from_env(cls, env_dict: dict, **overrides) -> "ELKConnector":
        url = require(resolve(overrides.get("url"), env_dict, "ELASTIC_URL"),
                      "ELASTIC_URL")
        user     = resolve(overrides.get("user"),     env_dict, "ELASTIC_USER")
        password = resolve(overrides.get("password"), env_dict, "ELASTIC_PASSWORD")
        api_key  = resolve(overrides.get("api_key"),  env_dict, "ELASTIC_API_KEY")
        ca_cert  = resolve(overrides.get("ca_cert"),  env_dict, "ELASTIC_CA_CERT")
        verify   = resolve_bool(overrides.get("verify"), env_dict,
                                "ELASTIC_VERIFY_CERTS", default=True)
        kibana_verify = resolve_bool(overrides.get("kibana_verify"), env_dict,
                                     "KIBANA_VERIFY_CERTS", default=True)
        timeout  = resolve_int(overrides.get("timeout"), env_dict,
                               "ELASTIC_TIMEOUT", default=30)
        bulk_size = resolve_int(overrides.get("bulk_size"), env_dict,
                                "ELASTIC_BULK_SIZE", default=500)
        index_prefix = resolve(overrides.get("index_prefix"), env_dict,
                               "ELASTIC_INDEX_PREFIX", default="memory-dfir")

        elastic = ElasticConnector(
            url=url, user=user, password=password, api_key=api_key,
            verify_certs=verify, ca_cert=ca_cert, timeout=timeout,
            bulk_size=bulk_size, index_prefix=index_prefix,
        )

        kibana_cfg = {
            "url":      resolve(overrides.get("kibana_url"),      env_dict, "KIBANA_URL"),
            "user":     resolve(overrides.get("kibana_user"),     env_dict, "KIBANA_USER"),
            "password": resolve(overrides.get("kibana_password"), env_dict, "KIBANA_PASSWORD"),
            "api_key":  resolve(overrides.get("kibana_api_key"),  env_dict, "KIBANA_API_KEY"),
            "ca_cert":  resolve(overrides.get("kibana_ca_cert"),  env_dict, "KIBANA_CA_CERT"),
            "verify":   kibana_verify,
            "timeout":  resolve_int(overrides.get("kibana_timeout"), env_dict,
                                    "KIBANA_TIMEOUT", default=30),
        }
        return cls(elastic=elastic, kibana_config=kibana_cfg,
                   index_prefix=index_prefix, ctx=overrides.get("ctx"))

    # === CLI args ============================================================

    @classmethod
    def add_cli_args(cls, parser, action: str) -> None:
        parser.add_argument("--url", default=None, help="ELASTIC_URL")
        parser.add_argument("--user", default=None, help="ELASTIC_USER")
        parser.add_argument("--password", default=None, help="ELASTIC_PASSWORD")
        parser.add_argument("--api-key", default=None,
                            help="ELASTIC_API_KEY (takes precedence over basic auth)")
        parser.add_argument("--no-verify-certs", action="store_true",
                            help="Disable TLS verification")
        parser.add_argument("--ca-cert", default=None, help="ELASTIC_CA_CERT")
        parser.add_argument("--index-prefix", default=None,
                            help="ELASTIC_INDEX_PREFIX (default: memory-dfir)")
        parser.add_argument("--timeout", default=None, type=int)

        if action in ("cleanup", "setup-views", "status", "ingest"):
            parser.add_argument("--kibana-url",      default=None, help="KIBANA_URL")
            parser.add_argument("--kibana-user",     default=None, help="KIBANA_USER")
            parser.add_argument("--kibana-password", default=None, help="KIBANA_PASSWORD")
            parser.add_argument("--kibana-api-key",  default=None, help="KIBANA_API_KEY")
            parser.add_argument("--kibana-ca-cert",  default=None, help="KIBANA_CA_CERT")

        if action == "ingest":
            parser.add_argument("--bulk-size", default=None, type=int)
            parser.add_argument("--source", action="append", default=None,
                                choices=["normalized", "entities", "raw", "findings", "all"],
                                help="Sources to ingest (repeatable). Default: all. "
                                     "'normalized', 'entities' and 'raw' read Vol3 from --input-dir, "
                                     "'findings' reads from --output-dir/findings/.")
            parser.add_argument("--filter", action="append", default=None,
                                help="Filter by plugin/detector name (repeatable).")
            origin = parser.add_mutually_exclusive_group()
            origin.add_argument("--from-run", action="store_true",
                                help="Use exports and findings from the current image run.")
            origin.add_argument("--input-dir", default="input",
                                help="Raw Vol3 input directory (image.vmem_*.json), "
                                     "used for sources 'normalized', 'entities' and 'raw'.")
            parser.add_argument("--output-dir", default="output",
                                help="Output directory (used for source 'findings').")
            parser.add_argument("--case-id", default="CASE-001",
                                help="Investigation case id (embedded in ECS docs).")
            parser.add_argument("--host-id", help="Host ID. Inferred from the manifest with --from-run.")
            parser.add_argument("--report", type=Path, help="Write an execution summary to a new JSON file.")
            parser.add_argument("--no-progress", action="store_true", help="Disable the live ingestion panel.")
            parser.add_argument("--dump-time", default=None,
                                help="Dump SystemTime (ISO 8601). Auto-extracted from "
                                     "input/image.vmem_info.json if absent.")
            parser.add_argument("--dry-run", action="store_true",
                                help="Show routing without pushing.")
            parser.add_argument("--skip-template", action="store_true",
                                help="Skip the index template auto-apply.")

        elif action == "cleanup":
            parser.add_argument("--yes", "-y", action="store_true",
                                help="Skip confirmation (DANGER : deletes silently)")
            parser.add_argument("--dry-run", action="store_true")
            parser.add_argument("--keep-template", action="store_true",
                                help="Keep the memory-dfir index template")
            parser.add_argument("--keep-dataviews", action="store_true",
                                help="Keep Kibana data views and saved objects")
            parser.add_argument("--only-elastic", action="store_true",
                                help="Do not touch Kibana (just indices + template)")

        elif action == "setup-views":
            parser.add_argument("--recreate", action="store_true",
                                help="Drop then recreate existing data views")
            parser.add_argument("--dry-run", action="store_true")

        elif action == "setup-dashboards":
            parser.add_argument("--no-overwrite", action="store_true",
                                help="Do not overwrite existing saved objects with same id")
            parser.add_argument("--dry-run", action="store_true",
                                help="List the saved objects without importing")

        parser.add_argument("--log-level", default=None,
                            choices=["DEBUG", "INFO", "WARNING", "ERROR"])

    # === Internal helpers ====================================================

    def _kbn(self):
        if self._kibana_client is not None:
            return self._kibana_client
        from analyzer.connector.elk.kibana import KibanaClient
        cfg = self._kibana_cfg
        if not cfg.get("url"):
            raise ConnectorError("KIBANA_URL not configured (required for data views)")
        self._kibana_client = KibanaClient(
            url=cfg["url"], user=cfg.get("user"), password=cfg.get("password"),
            api_key=cfg.get("api_key"), verify_certs=cfg.get("verify", True),
            ca_cert=cfg.get("ca_cert"), timeout=cfg.get("timeout", 30),
        )
        return self._kibana_client

    def _iter_input_files(self, input_dir: Path,
                          filter_stems: Optional[list[str]] = None) -> list[Path]:
        files = sorted(input_dir.glob(_INPUT_GLOB))
        if filter_stems:
            wanted = set(filter_stems)
            files = [f for f in files if _plugin_from_input_path(f) in wanted]
        return files

    def _resolve_ctx(self, input_dir: Path) -> NormalizationContext:
        ctx = self.ctx
        if ctx.dump_time is None:
            ts = _auto_dump_time(input_dir)
            if ts is not None:
                ctx = NormalizationContext(
                    case_id=ctx.case_id, host_id=ctx.host_id, dump_time=ts,
                )
                self.logger.info(f"dump_time auto-extracted from windows.info : {ts}")
        return ctx

    # === Connector interface =================================================

    def status(self) -> dict[str, Any]:
        out: dict[str, Any] = {"elastic": {}, "kibana": {}}
        try:
            info = self._elastic.test_connection()
            out["elastic"]["url"] = self._elastic.url
            out["elastic"]["cluster"] = info.get("cluster_name")
            out["elastic"]["version"] = info.get("version")
            try:
                resp = self._elastic.client.indices.get_index_template(name=INDEX_TEMPLATE_NAME)
                tpl = resp.get("index_templates", [])
                if tpl:
                    dv = tpl[0].get("index_template", {}).get("_meta", {}).get("version")
                    out["elastic"]["template_version"]  = dv
                    out["elastic"]["template_embedded"] = INDEX_TEMPLATE_VERSION
                    out["elastic"]["template_state"] = ("up-to-date" if dv == INDEX_TEMPLATE_VERSION
                                                         else f"OUT OF DATE (deployed v{dv}, embedded v{INDEX_TEMPLATE_VERSION})")
            except Exception:
                out["elastic"]["template_state"] = "ABSENT"
            pattern = f"{self.index_prefix}-*"
            try:
                rows = self._elastic.client.cat.indices(index=pattern, format="json",
                                                         expand_wildcards="all")
                grouped: dict[str, int] = {"normalized": 0, "raw": 0, "alerts": 0}
                names = []
                for r in rows:
                    idx = r.get("index", "")
                    names.append(idx)
                    if "-alerts-" in idx:    grouped["alerts"] += 1
                    elif idx.endswith("-raw"): grouped["raw"] += 1
                    else:                    grouped["normalized"] += 1
                out["elastic"]["indices_total"] = len(rows)
                out["elastic"]["indices_by_kind"] = grouped
                out["elastic"]["indices_names"] = names
            except Exception:
                out["elastic"]["indices_total"] = 0
        except (ConnectorAuthError, ConnectorConnectionError, ConnectorError) as e:
            out["elastic"]["error"] = backend_issue(e)

        if self._kibana_cfg.get("url"):
            try:
                client = self._kbn()
                st = client.status()
                out["kibana"]["url"] = self._kibana_cfg["url"]
                out["kibana"]["version"] = (st.get("version", {}) or {}).get("number")
                dvs = client.list_data_views()
                my_dvs = [d for d in dvs if (d.get("name") or "").startswith(self.index_prefix)]
                out["kibana"]["dataviews_total"] = len(dvs)
                out["kibana"]["dataviews_ours"] = len(my_dvs)
                out["kibana"]["dataviews_names"] = sorted(d.get("name") for d in my_dvs)
            except Exception as e:
                out["kibana"]["error"] = backend_issue(e)
        else:
            out["kibana"]["error"] = "KIBANA_URL not configured"
        return out

    # === Ingestion ===========================================================

    def ingest(self, output_dir, sources, input_dir=None, filter_stems=None,
               dry_run=False, skip_template=False, from_run=False,
               expected_run=None, progress=False) -> dict[str, Any]:
        output_dir = Path(output_dir)
        input_dir = Path(input_dir) if input_dir else Path("input")
        result: dict[str, Any] = {"sources": {}, "total_ok": 0, "total_err": 0,
                                  "dry_run": dry_run}

        from analyzer.core.runs import current_files
        files = current_files(output_dir, self.ctx) if from_run or "findings" in sources else []
        if expected_run and files and files[0].parent.name != expected_run:
            raise ValueError("The case manifest changed during ingestion preparation.")
        if from_run:
            input_dir = files[0].parent / "exports"
            if not any(input_dir.glob("image.vmem_*.json")) and {"raw", "normalized", "entities"}.intersection(sources):
                raise ValueError("Current run has no image exports. Specify --input-dir for a JSON run.")
            report_path = input_dir.parent / "extraction.json"
            if report_path.exists() and {"raw", "normalized", "entities"}.intersection(sources):
                report = read_json(report_path)
                expected = set(report["plugins"]) - set(report["failed"])
                candidates = list(input_dir.glob(_INPUT_GLOB))
                if input_dir.is_symlink() or any(f.is_symlink() or not f.is_file() for f in candidates):
                    raise ValueError("Image export set changed: invalid file path")
                actual = {_plugin_from_input_path(f) for f in candidates}
                if actual != expected:
                    raise ValueError(f"Image export set changed: {sorted(actual ^ expected)}")
                if report["failed"]:
                    self.logger.warning(f"Partial collection: {sorted(report['failed'])}")
            self.logger.info(f"Using current image exports: {input_dir}")
        if "entities" in sources and filter_stems:
            raise ValueError("Entity replay requires unfiltered exports")
        if not dry_run:
            self._elastic.test_connection()
            if not skip_template and self.index_prefix == "memory-dfir":
                self._elastic.ensure_template()

        from analyzer.connector.elk.normalizers import REGISTRY as NORM_REGISTRY
        ctx = self._resolve_ctx(input_dir)

        from analyzer.progress import ingestion_panel

        def collect(src, preview, update=None):
            if src == "normalized":
                return self._ingest_normalized(input_dir, ctx, NORM_REGISTRY, filter_stems, preview, update)
            if src == "entities":
                return self._ingest_entities(self._iter_input_files(input_dir), ctx, preview)
            if src == "raw":
                return self._ingest_raw(input_dir, ctx, filter_stems, preview, update)
            if src == "findings":
                return self._ingest_findings(files, filter_stems, preview, update)
            return {"skipped": True, "reason": f"unknown source '{src}'"}

        titles = {"normalized": "Normalized events", "raw": "Raw artifacts", "findings": "Findings"}
        with ingestion_panel(progress and not dry_run) as meter:
            for src in sources:
                if src == "entities" and "normalized" in sources:
                    continue
                update = None
                if meter is not None:
                    plan = collect(src, True)
                    total = sum(f.get("docs", 0) for f in plan.get("files", []))
                    task = meter.add_task(titles.get(src, src), total=total, errors=0)

                    def update(ok, err):
                        meter.update(task, completed=ok + err, errors=err)

                src_res = collect(src, dry_run, update)
                result["sources"][src] = src_res
                result["total_ok"] += src_res.get("ok", 0)
                result["total_err"] += src_res.get("err", 0)
                if update:
                    update(src_res.get("ok", 0), src_res.get("err", 0))
                    meter.stop_task(task)

        try:
            path = write_connector_report(output_dir, self.name, "ingest", result)
            self.logger.info(f"ingest report written : {path}")
        except Exception as e:
            self.logger.warning(f"could not write ingest report : {e}")

        return result

    def _ingest_normalized(self, input_dir, ctx, registry, filter_stems, dry_run, update=None):
        if not input_dir.is_dir():
            return {"skipped": True, "reason": f"input dir absent: {input_dir}"}
        files = self._iter_input_files(input_dir, filter_stems)
        if not files:
            return {"skipped": True, "reason": "no matching image.vmem_*.json"}

        per_file: list[dict[str, Any]] = []
        ok_total = 0
        err_total = 0
        for f in files:
            plugin = _plugin_from_input_path(f)
            if plugin not in registry:
                per_file.append({"file": f.name, "skipped": True,
                                  "reason": f"no normalizer for '{plugin}'"})
                continue
            try:
                normalizer = registry.get(plugin)
                records = read_json(f)
                docs = normalizer.parse_records(records, ctx)
            except Exception as e:
                per_file.append({"file": f.name, "error": "Invalid plugin records"})
                err_total += 1
                continue
            if not docs:
                per_file.append({"file": f.name, "skipped": True, "reason": "no docs produced"})
                continue
            idx = resolve_index_name(docs[0], prefix=self.index_prefix)
            if dry_run:
                per_file.append({"file": f.name, "index": idx, "docs": len(docs)})
                continue
            try:
                res = self._elastic.ingest_docs(docs, idx)
                ok = res.get("success", 0)
                err = len(res.get("errors", []))
                ok_total += ok
                err_total += err
                if update:
                    update(ok_total, err_total)
                per_file.append({"file": f.name, "index": idx, "ok": ok, "err": err,
                                  "errors_summary": res.get("errors_summary", [])})
            except ConnectorError as e:
                per_file.append({"file": f.name, "error": backend_issue(e)})
                err_total += len(docs)
        # A filtered export cannot establish whether a parent or another lifetime is missing.
        if not filter_stems and not err_total:
            summary = self._ingest_entities(files, ctx, dry_run, optional=True)
            per_file.extend(summary["files"])
            ok_total += summary["ok"]
            err_total += summary["err"]
        return {"ok": ok_total, "err": err_total, "files": per_file}

    def _ingest_entities(self, files, ctx, dry_run, optional=False):
        from analyzer.entities import INVENTORY, documents
        paths = {_plugin_from_input_path(path): path for path in files}
        idx = self.index_prefix + "-entities"
        report = {"file": "process entities", "index": idx}
        try:
            if not paths.keys() & set(INVENTORY):
                if optional:
                    return {"ok": 0, "err": 0, "files": []}
                raise ValueError("No process inventory exports")
            entities = list(documents(paths, ctx))
            report["docs"] = len(entities)
            if entities and not dry_run:
                result = self._elastic.ingest_docs(entities, idx)
                report.update(ok=result["success"], err=len(result.get("errors", [])),
                              errors_summary=result.get("errors_summary", []))
        except (ConnectorError, ValueError, OSError) as exc:
            report.update(error=backend_issue(exc), err=1)
        return {"ok": report.get("ok", 0), "err": report.get("err", 0), "files": [report]}

    def _ingest_raw(self, input_dir, ctx, filter_stems, dry_run, update=None):
        if not input_dir.is_dir():
            return {"skipped": True, "reason": f"input dir absent: {input_dir}"}
        files = self._iter_input_files(input_dir, filter_stems)
        if not files:
            return {"skipped": True, "reason": "no matching image.vmem_*.json"}

        per_file: list[dict[str, Any]] = []
        ok_total = 0
        err_total = 0
        for f in files:
            plugin = _plugin_from_input_path(f)
            try:
                records = read_json(f)
            except Exception as e:
                per_file.append({"file": f.name, "error": "Could not read plugin records"})
                err_total += 1
                continue
            if isinstance(records, list):
                entries = [r for r in records if isinstance(r, dict)]
            elif isinstance(records, dict):
                entries = [records]
            else:
                per_file.append({"file": f.name, "skipped": True,
                                  "reason": f"unexpected JSON root type: {type(records).__name__}"})
                continue
            if not entries:
                per_file.append({"file": f.name, "skipped": True, "reason": "empty"})
                continue
            docs = [_build_raw_doc(plugin, e, ctx) for e in entries]
            idx = resolve_raw_index_name(plugin, prefix=self.index_prefix)
            if dry_run:
                per_file.append({"file": f.name, "index": idx, "docs": len(docs)})
                continue
            try:
                res = self._elastic.ingest_docs(docs, idx)
                ok = res.get("success", 0)
                err = len(res.get("errors", []))
                ok_total += ok
                err_total += err
                if update:
                    update(ok_total, err_total)
                per_file.append({"file": f.name, "index": idx, "ok": ok, "err": err,
                                  "errors_summary": res.get("errors_summary", [])})
            except ConnectorError as e:
                per_file.append({"file": f.name, "error": backend_issue(e)})
                err_total += len(docs)
        return {"ok": ok_total, "err": err_total, "files": per_file}

    def _ingest_findings(self, files, filter_stems, dry_run, update=None):
        if filter_stems:
            files = [f for f in files if f.stem in filter_stems]
        if not files:
            return {"skipped": True, "reason": "no NDJSON in output/findings/"}

        per_file: list[dict[str, Any]] = []
        ok_total = 0
        err_total = 0
        for fpath in files:
            docs = list(read_ndjson(fpath))
            if not docs:
                per_file.append({"file": fpath.name, "skipped": True, "reason": "empty"})
                continue
            ecs_docs = [neutral_finding_to_ecs(d) for d in docs]
            idx = resolve_index_name(ecs_docs[0], prefix=self.index_prefix)
            if dry_run:
                per_file.append({"file": fpath.name, "index": idx, "docs": len(ecs_docs)})
                continue
            try:
                res = self._elastic.ingest_docs(ecs_docs, idx)
                ok = res.get("success", 0)
                err = len(res.get("errors", []))
                ok_total += ok
                err_total += err
                if update:
                    update(ok_total, err_total)
                per_file.append({"file": fpath.name, "index": idx, "ok": ok, "err": err,
                                  "errors_summary": res.get("errors_summary", [])})
            except ConnectorError as e:
                per_file.append({"file": fpath.name, "error": backend_issue(e)})
                err_total += len(ecs_docs)
        return {"ok": ok_total, "err": err_total, "files": per_file}

    def setup_views(self, recreate=False, dry_run=False) -> dict[str, Any]:
        if self.index_prefix != "memory-dfir":
            raise ConnectorError("Bundled Kibana assets require the default memory-dfir prefix.")
        from analyzer.connector.elk.kibana import ensure_data_views
        from analyzer.connector.elk.kibana.dataviews import DEFAULT_DATA_VIEWS
        if dry_run:
            return {"dry_run": True, "would_create": [name for name, *_ in DEFAULT_DATA_VIEWS]}
        client = self._kbn()
        client.status()
        res = ensure_data_views(client, recreate=recreate)
        try:
            path = write_connector_report(Path("output"), self.name, "setup_views", res)
            self.logger.info(f"setup_views report written : {path}")
        except Exception as e:
            self.logger.warning(f"could not write setup_views report : {e}")
        return res


    def setup_dashboards(self, dry_run: bool = False, overwrite: bool = True) -> dict[str, Any]:
        """Auto-deploy the project dashboards (Vega + dashboard bundle)."""
        if self.index_prefix != "memory-dfir":
            raise ConnectorError("Bundled Kibana assets require the default memory-dfir prefix.")
        from analyzer.connector.elk.kibana.dashboards import (
            build_investigation_bundle, import_bundle, DEFAULT_BUNDLE, write_bundle,
        )
        if dry_run:
            objs = build_investigation_bundle()
            return {
                "dry_run": True,
                "would_import": [f"{o['type']}:{o['id']}" for o in objs],
            }
        client = self._kbn()
        client.status()
        # Ensure the prebuilt NDJSON exists (regenerate if missing)
        if not DEFAULT_BUNDLE.exists():
            write_bundle(DEFAULT_BUNDLE)
        res = import_bundle(client, DEFAULT_BUNDLE, overwrite=overwrite)
        try:
            path = write_connector_report(Path("output"), self.name, "setup_dashboards", res)
            self.logger.info(f"setup_dashboards report written : {path}")
        except Exception as e:
            self.logger.warning(f"could not write setup_dashboards report : {e}")
        return res

    def cleanup(self, keep_template=False, keep_views=False, only_indices=False,
                dry_run=True, approved=None) -> dict[str, Any]:
        from analyzer.connector.elk.kibana.dataviews import DEFAULT_DATA_VIEWS
        from analyzer.connector.elk.kibana.dashboards import project_objects

        shared = self.index_prefix == "memory-dfir"
        indices = self._elastic.cleanup_indices()
        views = []
        objects = []
        template = None
        if shared and not keep_template:
            try:
                self._elastic.client.indices.get_index_template(name=INDEX_TEMPLATE_NAME)
                template = INDEX_TEMPLATE_NAME
            except Exception as exc:
                if getattr(exc, "status_code", None) != 404:
                    raise ConnectorError("Cannot check template. Cleanup cancelled.") from exc

        if shared and not only_indices and not keep_views and self._kibana_cfg.get("url"):
            try:
                client = self._kbn()
                names = {name for name, *_ in DEFAULT_DATA_VIEWS}
                views = sorted(dv["id"] for dv in client.list_data_views()
                               if dv.get("id") in names and dv.get("name") == dv["id"])
                objects = project_objects(client)
            except Exception as exc:
                raise ConnectorError("Cannot check Kibana resources. Cleanup cancelled.") from exc

        result = {"dry_run": True, "indices_to_delete": indices, "dataviews_to_delete": views,
                  "template_to_delete": template, "objects_to_delete": objects}
        if dry_run:
            return result
        if approved != result:
            raise ConnectorError("Cleanup inventory changed or was not approved. Review it again.")
        result["dry_run"] = False
        ind_res = self._elastic.delete_indices(indices)
        result["indices_deleted"] = ind_res["deleted"]
        result["indices_errors"] = ind_res["errors"]
        if template:
            try:
                result["template_deleted"] = self._elastic.delete_template(template)["deleted"]
            except ConnectorError as exc:
                result["template_error"] = backend_issue(exc)

        for kind, obj_id in objects:
            try:
                client.delete_saved_object(kind, obj_id)
                result.setdefault("dashboards_deleted", []).append(obj_id)
            except Exception as exc:
                result.setdefault("dashboards_errors", []).append((obj_id, backend_issue(exc)))
        for view in views:
            try:
                client.delete_data_view(view)
                result.setdefault("dataviews_deleted", []).append(view)
            except Exception as exc:
                result.setdefault("dataviews_errors", []).append((view, backend_issue(exc)))

        try:
            path = write_connector_report(Path("output"), self.name, "cleanup", result)
            self.logger.info(f"cleanup report written : {path}")
        except Exception as e:
            self.logger.warning(f"could not write cleanup report : {e}")
        return result

    def close(self) -> None:
        try:
            self._elastic.close()
        except Exception:
            pass
