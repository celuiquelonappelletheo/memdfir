"""Kibana exceptions."""
from __future__ import annotations


class KibanaError(Exception):
    """Base error for Kibana operations."""


class KibanaAuthError(KibanaError):
    """Kibana rejected the credentials."""


class KibanaConnectionError(KibanaError):
    """Network error, refused connection or timeout."""
