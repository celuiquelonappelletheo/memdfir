"""Register available detectors."""
from __future__ import annotations

from typing import Iterator

from analyzer.detectors.base import Detector


class DetectorRegistry:
    def __init__(self) -> None:
        self._detectors: dict[str, Detector] = {}

    def register(self, detector: Detector) -> Detector:
        self._detectors[detector.name] = detector
        return detector

    def get(self, name: str) -> Detector:
        if name not in self._detectors:
            raise KeyError(f"Unknown detector : {name}. "
                           f"Available options: {sorted(self._detectors)}")
        return self._detectors[name]

    def names(self) -> list[str]:
        return sorted(self._detectors)

    def __iter__(self) -> Iterator[Detector]:
        return iter(self._detectors.values())

    def __len__(self) -> int:
        return len(self._detectors)

    def __contains__(self, name: str) -> bool:
        return name in self._detectors


REGISTRY = DetectorRegistry()
