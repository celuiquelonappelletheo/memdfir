"""Connector ABC: uniform interface for backend connectors.

A connector encapsulates all interaction with a backend system (SIEM,
visualisation platform, ...):
  - Configuration (loaded via from_env)
  - Ingestion of normalised, raw and findings NDJSON files
  - Setup of views/dashboards/index templates
  - Cleanup
  - Status (connectivity, inventory)

The CLI dispatches generically: 'memdfir <connector_name> <action>'.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, ClassVar, Optional


class ConnectorError(Exception):
    """Generic connector error."""


class ConnectorAuthError(ConnectorError):
    """Authentication refused by the backend."""


class ConnectorConnectionError(ConnectorError):
    """Cannot reach the backend."""


class Connector(ABC):
    """Uniform interface for every backend connector."""

    name:        ClassVar[str]
    description: ClassVar[str] = ""

    # === Factory ===

    @classmethod
    @abstractmethod
    def from_env(cls, env_dict: dict[str, str], **overrides) -> "Connector":
        """Build an instance from the .env values + CLI overrides."""
        ...

    @classmethod
    def add_cli_args(cls, parser, action: str) -> None:
        """Add CLI arguments specific to this connector for a given action.

        Override in each connector. The default does nothing.
        action : "ingest" | "cleanup" | "setup-views" | "status"
        """
        pass

    # === Lifecycle ===

    @abstractmethod
    def status(self) -> dict[str, Any]:
        """Test connectivity and return backend info (version, indices, ...)."""
        ...

    @abstractmethod
    def ingest(
        self,
        output_dir: Path,
        sources: list[str],
        input_dir: Optional[Path] = None,
        filter_stems: Optional[list[str]] = None,
        dry_run: bool = False,
        skip_template: bool = False,
    ) -> dict[str, Any]:
        """Push documents to the backend.

        sources : subset of ['normalized', 'raw', 'findings', 'entities']
          - 'entities' rebuilds process summaries from unfiltered exports.
          - 'normalized' and 'raw' read raw Volatility 3 input from
            input_dir/image.vmem_*.json and produce backend-specific docs
            in memory (no intermediate disk files).
          - 'findings' reads output_dir/findings/<detector>.ndjson and
            transforms the neutral findings to backend-specific docs.
        input_dir : raw Vol3 input directory (required for 'normalized', 'entities' and 'raw').
        filter_stems : if provided, only push files whose stem is in the list.
        Returns a dict with per-source results and totals.
        """
        ...

    @abstractmethod
    def setup_views(self, recreate: bool = False, dry_run: bool = False) -> dict[str, Any]:
        """Create views / dashboards / data views on the backend side."""
        ...

    @abstractmethod
    def cleanup(
        self,
        keep_template: bool = False,
        keep_views: bool = False,
        only_indices: bool = False,
        dry_run: bool = True,
        approved: Optional[dict] = None,
    ) -> dict[str, Any]:
        """Preview cleanup or apply a previously reviewed inventory."""
        ...

    def close(self) -> None:
        """Optional: release any backend resources."""
        pass
