"""Register export connectors."""
from analyzer.connector.base import (  # noqa: F401
    Connector,
    ConnectorError,
    ConnectorAuthError,
    ConnectorConnectionError,
)
from analyzer.connector.registry import REGISTRY  # noqa: F401

# Register available connectors on import.
from analyzer.connector.elk import ELKConnector  # noqa: F401
REGISTRY.register(ELKConnector)
