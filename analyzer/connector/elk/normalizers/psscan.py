"""Apply process list mappings to pool scan results."""
from __future__ import annotations

from analyzer.connector.elk.normalizers.pslist import PsListNormalizer
from analyzer.connector.elk.normalizers.registry import REGISTRY


class PsScanNormalizer(PsListNormalizer):
    """Use the process list schema with the scan dataset."""
    plugin_name = "psscan"
    # Inherit the process list field mapping.


REGISTRY.register(PsScanNormalizer())
