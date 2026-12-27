"""Define the Volatility 3 to ECS normalization interface."""
from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar, Optional

from pydantic import BaseModel

from analyzer.core.context import NormalizationContext
from analyzer.connector.elk.ecs import build_ecs_doc
from analyzer.core.io import read_json


class Normalizer(ABC):
    """Describe the input pattern, record schema and ECS field mapping for one plugin."""

    plugin_name:   ClassVar[str]
    input_pattern: ClassVar[str]            = "image.vmem_{plugin_name}.json"
    ecs_mapping:   ClassVar[dict[str, str]] = {}

    @abstractmethod
    def parse_entry(self, raw: dict[str, Any]) -> BaseModel:
        """Parse a raw Volatility record into a Pydantic model."""

    def get_timestamp(self, entry: BaseModel, ctx: NormalizationContext) -> Optional[datetime]:
        return ctx.dump_time

    def to_ecs_extras(self, entry: BaseModel, ctx: NormalizationContext) -> dict[str, Any]:
        return {}

    @property
    def input_filename(self) -> str:
        return self.input_pattern.format(plugin_name=self.plugin_name)

    def parse_records(self, records, ctx):
        docs = []
        for r in records:
            entry = self.parse_entry(r)
            ts = self.get_timestamp(entry, ctx)
            extras = self.to_ecs_extras(entry, ctx)
            children = r.get("__children", []) if isinstance(r, dict) else []
            docs.append(build_ecs_doc(
                self.plugin_name, entry, ctx,
                timestamp=ts,
                ecs_mapping=self.ecs_mapping,
                ecs_extras=extras,
                children=children,
            ))
        return docs

    def parse_file(self, path, ctx):
        return self.parse_records(read_json(path), ctx)
