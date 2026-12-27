"""Store connector classes and instantiate them through the connector factory."""
from __future__ import annotations

from typing import Iterator, Type

from analyzer.connector.base import Connector


class ConnectorRegistry:
    """Registry of available connector classes."""

    def __init__(self) -> None:
        self._connectors: dict[str, Type[Connector]] = {}

    def register(self, cls: Type[Connector]) -> Type[Connector]:
        self._connectors[cls.name] = cls
        return cls

    def get(self, name: str) -> Type[Connector]:
        if name not in self._connectors:
            raise KeyError(f"Unknown connector : {name}. "
                           f"Available options: {sorted(self._connectors)}")
        return self._connectors[name]

    def names(self) -> list[str]:
        return sorted(self._connectors)

    def __iter__(self) -> Iterator[Type[Connector]]:
        return iter(self._connectors.values())

    def __len__(self) -> int:
        return len(self._connectors)

    def __contains__(self, name: str) -> bool:
        return name in self._connectors


REGISTRY = ConnectorRegistry()
