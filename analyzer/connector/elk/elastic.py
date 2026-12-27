"""Manage Elasticsearch bulk ingestion and the bundled field mappings."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import re
from typing import Any, Optional
from urllib.parse import urlsplit

from analyzer.connector.base import (
    Connector,
    ConnectorAuthError,
    ConnectorConnectionError,
    ConnectorError,
)


def bulk_actions(docs, index_name):
    """Keep distinct occurrences within a source and stable IDs across replays."""
    occurrences = Counter()
    for doc in docs:
        payload = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        occurrences[digest] += 1
        yield {
            "_op_type": "index",
            "_index": index_name,
            "_id": (doc["process.entity_id"] if doc.get("event.dataset") == "memdfir.entity"
                    else f"{digest}-{occurrences[digest]}"),
            "_source": doc,
        }


# Map datasets to index suffixes.
DATASET_TO_INDEX_SUFFIX = {
    "volatility.info":     "system",
    "volatility.pslist":   "process",
    "volatility.psscan":   "process",
    "volatility.pstree":   "process",
    "volatility.psxview":  "process",
    "volatility.malfind":  "injection",
    "volatility.netscan":     "network",
    "volatility.netstat":     "network",
    "volatility.svcscan":     "persistence",
    "volatility.scheduled_tasks": "persistence",
    "volatility.amcache":     "persistence",
    "volatility.shimcache":   "persistence",
    "volatility.modules":     "kernel",
    "volatility.modscan":     "kernel",
    "volatility.callbacks":   "kernel",
    "volatility.ssdt":        "kernel",
    "volatility.driverscan":  "kernel",
    "volatility.driverirp":   "kernel",
    "volatility.hashdump":    "credentials",
    "volatility.lsadump":     "credentials",
    "volatility.cachedump":   "credentials",
    "volatility.skeleton_key":"credentials",
    "volatility.filescan":    "filesystem",
    "volatility.mftscan":     "filesystem",
}


# Increment the template version when changing mappings.

INDEX_TEMPLATE_NAME = "memory-dfir"
INDEX_TEMPLATE_VERSION = 5

INDEX_TEMPLATE_BODY: dict[str, Any] = {
    "index_patterns": ["memory-dfir-*"],
    "priority": 500,
    "_meta": {
        "description": "memdfir - unified template for memory-dfir-*",
        "version": INDEX_TEMPLATE_VERSION,
        "managed_by": "memory_dfir.connector.elastic",
    },
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "index.mapping.total_fields.limit": 50000,
        },
        "mappings": {
            "dynamic_templates": [
                # Specific mappings take precedence.
                # Store serialized children as text.
                {"raw_children_text": {
                    "path_match": "raw.children",
                    "mapping": {"type": "text"},
                }},
                {"raw_children_count_long": {
                    "path_match": "raw.children_count",
                    "mapping": {"type": "long"},
                }},
                {"volatility_children_text": {
                    "path_match": "volatility.*.children",
                    "mapping": {"type": "text"},
                }},
                {"volatility_children_count_long": {
                    "path_match": "volatility.*.children_count",
                    "mapping": {"type": "long"},
                }},
                # Fallback mappings.
                {"raw_force_keyword": {
                    "path_match": "raw.*",
                    "match_mapping_type": "*",
                    "mapping": {"type": "keyword", "ignore_above": 8192},
                }},
                {"volatility_strings_keyword": {
                    "path_match": "volatility.*",
                    "match_mapping_type": "string",
                    "mapping": {"type": "keyword", "ignore_above": 8192},
                }},
                {"memory_dfir_strings_keyword": {
                    "path_match": "memory_dfir.*",
                    "match_mapping_type": "string",
                    "mapping": {"type": "keyword", "ignore_above": 8192},
                }},
                {"all_strings_keyword": {
                    "match_mapping_type": "string",
                    "mapping": {"type": "keyword", "ignore_above": 2048},
                }},
            ],
            "properties": {
                "@timestamp":                   {"type": "date"},
                "event.module":                 {"type": "keyword"},
                "event.dataset":                {"type": "keyword"},
                "event.kind":                   {"type": "keyword"},
                "event.category":               {"type": "keyword"},
                "event.severity":               {"type": "long"},
                "event.risk_score":             {"type": "long"},
                "case.id":                      {"type": "keyword"},
                "host.id":                      {"type": "keyword"},
                "host.name":                    {"type": "keyword"},
                "host.os.platform":             {"type": "keyword"},
                "host.os.family":               {"type": "keyword"},
                "host.os.type":                 {"type": "keyword"},
                "host.os.version":              {"type": "keyword"},
                "host.os.kernel":               {"type": "keyword"},
                "host.os.full":                 {"type": "keyword"},
                "host.architecture":            {"type": "keyword"},
                "host.cpu.cores":               {"type": "long"},
                "process.pid":                  {"type": "long"},
                "process.parent.pid":           {"type": "long"},
                "process.entity_id":            {"type": "keyword"},
                "process.parent.entity_id":     {"type": "keyword"},
                "process.parent.name":          {"type": "keyword"},
                "process.name":                 {"type": "keyword"},
                "process.start":                {"type": "date"},
                "process.end":                  {"type": "date"},
                "process.thread.count":         {"type": "long"},
                "process.executable":           {"type": "keyword"},
                "process.command_line": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword", "ignore_above": 8192},
                    },
                },
                "threat.technique.id":          {"type": "keyword"},
                "threat.technique.name":        {"type": "keyword"},
            },
        },
    },
}


def resolve_raw_index_name(plugin: str, prefix: str = "memory-dfir") -> str:
    """Build the raw index name for a plugin."""
    safe = plugin.replace(".", "-").replace("_", "-")
    return f"{prefix}-{safe}-raw"


def resolve_index_name(
    doc: dict[str, Any],
    prefix: str = "memory-dfir",
    fallback_suffix: str = "misc",
) -> str:
    """Choose the destination index from the document dataset."""
    dataset = doc.get("event.dataset") or doc.get("event", {}).get("dataset")
    if dataset is None:
        return f"{prefix}-{fallback_suffix}"
    if dataset.endswith("_raw"):
        plugin = dataset[len("volatility."):-len("_raw")] if dataset.startswith("volatility.") else dataset[:-len("_raw")]
        return resolve_raw_index_name(plugin, prefix=prefix)
    # Route alerts by detector category.
    if dataset.startswith("memory_dfir."):
        category = (doc.get("memory_dfir.category") or fallback_suffix).lower()
        return f"{prefix}-alerts-{category}"
    suffix = DATASET_TO_INDEX_SUFFIX.get(dataset)
    if suffix is None:
        suffix = dataset.split(".")[-1]
    return f"{prefix}-{suffix}"


class ElasticConnector:
    """Internal Elasticsearch client used by ELKConnector."""

    name = "elastic"
    description = "Bulk indexing into Elasticsearch (auto-apply index template)"

    def __init__(
        self,
        url: str,
        user: Optional[str] = None,
        password: Optional[str] = None,
        api_key: Optional[str] = None,
        verify_certs: bool = True,
        ca_cert: Optional[str] = None,
        timeout: int = 30,
        bulk_size: int = 500,
        index_prefix: str = "memory-dfir",
    ) -> None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", index_prefix):
            raise ConnectorError("Use a lowercase index prefix starting with a letter or digit.")
        parsed = urlsplit(url)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None
                or parsed.query or parsed.fragment or any(c.isspace() or not c.isprintable() for c in url)):
            raise ConnectorError("Expected an HTTP(S) Elasticsearch base URL without credentials, query or fragment")
        self.url = url
        self.index_prefix = index_prefix
        self.bulk_size = bulk_size

        try:
            from elasticsearch import Elasticsearch
        except ImportError as e:
            raise ConnectorError(
                "The 'elasticsearch' package is not installed.\n"
                "  pip install elasticsearch"
            ) from e

        kwargs: dict[str, Any] = {
            "hosts":         [url],
            "request_timeout": timeout,
            "verify_certs":  verify_certs,
        }
        if ca_cert:
            kwargs["ca_certs"] = ca_cert
        if api_key:
            kwargs["api_key"] = api_key
        elif user and password:
            kwargs["basic_auth"] = (user, password)

        try:
            self.client = Elasticsearch(**kwargs)
        except Exception as e:
            raise ConnectorConnectionError(
                f"Could not initialize the Elasticsearch client : {e}"
            ) from e

    def test_connection(self) -> dict[str, Any]:
        try:
            info = self.client.info()
        except Exception as e:
            msg = str(e).lower()
            if "403" in msg or "forbidden" in msg:
                raise ConnectorAuthError("Elasticsearch returned 403 Forbidden.") from e
            if "unauthorized" in msg or "401" in msg:
                raise ConnectorAuthError(
                    f"Authentication rejected by {self.url}.\n"
                    "  Check ELASTIC_USER and ELASTIC_PASSWORD or ELASTIC_API_KEY."
                ) from e
            raise ConnectorConnectionError(
                f"Could not reach {self.url} : {e}"
            ) from e
        return {
            "cluster_name": info.get("cluster_name"),
            "version":      info.get("version", {}).get("number"),
            "tagline":      info.get("tagline"),
        }

    def ensure_template(self) -> dict[str, Any]:
        """Install or update the bundled index template."""
        client = self.client
        existing_version = None
        try:
            resp = client.indices.get_index_template(name=INDEX_TEMPLATE_NAME)
            templates = resp.get("index_templates", [])
            if templates:
                meta = templates[0].get("index_template", {}).get("_meta", {})
                existing_version = meta.get("version")
        except Exception:
            existing_version = None

        if existing_version == INDEX_TEMPLATE_VERSION:
            return {"action": "unchanged", "version": INDEX_TEMPLATE_VERSION}

        try:
            client.indices.put_index_template(
                name=INDEX_TEMPLATE_NAME,
                body=INDEX_TEMPLATE_BODY,
            )
        except Exception as e:
            msg = str(e).lower()
            if "security_exception" in msg or "unauthorized" in msg or "privileges" in msg:
                raise ConnectorError(
                    f"Could not apply index template '{INDEX_TEMPLATE_NAME}'.\n"
                    "  The Elasticsearch user needs the 'manage_index_templates' privilege."
                ) from e
            raise ConnectorError(
                f"Could not apply the template : {e}"
            ) from e

        action = "created" if existing_version is None else "updated"
        return {"action": action, "version": INDEX_TEMPLATE_VERSION,
                "previous_version": existing_version}

    def ingest_docs(
        self,
        docs: list[dict[str, Any]],
        index_name: str,
    ) -> dict[str, Any]:
        from elasticsearch import helpers
        actions = bulk_actions(docs, index_name)
        try:
            success, errors = helpers.bulk(
                self.client,
                actions,
                chunk_size=self.bulk_size,
                raise_on_error=False,
                raise_on_exception=False,
            )
        except Exception as e:
            raise ConnectorError("Bulk indexing failed") from e
        errors_list = errors if isinstance(errors, list) else []

        # Error bodies can echo the original evidence or credentials.
        agg: Counter = Counter()
        sanitized = []
        for item in errors_list:
            inner = next(iter(item.values()), {}) if isinstance(item, dict) else {}
            error = inner.get("error") if isinstance(inner, dict) else None
            kind = error.get("type") if isinstance(error, dict) else None
            if kind not in ("mapper_parsing_exception", "document_parsing_exception", "security_exception",
                            "es_rejected_execution_exception", "illegal_argument_exception"):
                kind = "indexing_error"
            agg[kind] += 1
            sanitized.append({"type": kind})

        return {
            "index":   index_name,
            "success": success,
            "errors":  sanitized,
            "errors_summary": [
                {"signature": k, "count": v}
                for k, v in agg.most_common()
            ],
            "total":   len(docs),
        }

    def cleanup_indices(self) -> list[str]:
        """Resolve concrete indices in the configured namespace."""
        prefix = self.index_prefix + "-"
        try:
            rows = self.client.cat.indices(index=prefix + "*", format="json", expand_wildcards="all")
        except Exception as exc:
            if getattr(exc, "status_code", None) == 404:
                return []
            raise ConnectorError("Could not inventory indices. Cleanup cancelled.") from exc
        return sorted(row["index"] for row in rows
                      if row.get("index", "").startswith(prefix)
                      and re.fullmatch(r"[a-z0-9_-]+", row["index"]))

    def delete_indices(self, indices: list[str]) -> dict[str, Any]:
        """Delete only the concrete names reviewed by the operator."""
        if any(not idx.startswith(self.index_prefix + "-") or
               not re.fullmatch(r"[a-z0-9_-]+", idx) for idx in indices):
            raise ConnectorError("Invalid index in cleanup plan.")
        deleted: list[str] = []
        errors: list[tuple[str, str]] = []
        for idx in indices:
            try:
                self.client.indices.delete(index=idx, ignore_unavailable=True)
                deleted.append(idx)
            except Exception as e:
                errors.append((idx, str(e)))
        return {"deleted": deleted, "errors": errors, "total": len(indices)}

    def delete_template(self, name: str) -> dict[str, Any]:
        """Delete a template by name and report whether it existed."""
        try:
            self.client.indices.get_index_template(name=name)
            existed = True
        except Exception:
            existed = False
        if not existed:
            return {"deleted": False, "existed": False}
        try:
            self.client.indices.delete_index_template(name=name)
            return {"deleted": True, "existed": True}
        except Exception as e:
            raise ConnectorError(f"Could not delete template '{name}' : {e}") from e

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:
            pass
