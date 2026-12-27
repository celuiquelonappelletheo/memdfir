"""Detectors: read raw Volatility 3 input, emit neutral findings."""
from analyzer.detectors import (  # noqa: F401
    hive_orphan,
    network_suspicious,
    process_injection_suspicious,
    process_suspicious,
    scheduled_task_suspicious,
    userassist_suspicious,
)
from analyzer.detectors.registry import REGISTRY  # noqa: F401
