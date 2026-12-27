"""Index normalizers by plugin name."""
from __future__ import annotations

from typing import Iterator

from analyzer.connector.elk.normalizers.base import Normalizer


class NormalizerRegistry:
    """Registry of available normalizers."""

    def __init__(self) -> None:
        self._normalizers: dict[str, Normalizer] = {}

    def register(self, normalizer: Normalizer) -> Normalizer:
        """Register a normalizer, replacing any previous entry for the same key."""
        self._normalizers[normalizer.plugin_name] = normalizer
        return normalizer

    def get(self, plugin_name: str) -> Normalizer:
        if plugin_name not in self._normalizers:
            raise KeyError(f"Unknown normalizer : {plugin_name}. "
                           f"Available options: {sorted(self._normalizers)}")
        return self._normalizers[plugin_name]

    def names(self) -> list[str]:
        return sorted(self._normalizers)

    def __iter__(self) -> Iterator[Normalizer]:
        return iter(self._normalizers.values())

    def __len__(self) -> int:
        return len(self._normalizers)

    def __contains__(self, plugin_name: str) -> bool:
        return plugin_name in self._normalizers


# Global singleton
REGISTRY = NormalizerRegistry()
