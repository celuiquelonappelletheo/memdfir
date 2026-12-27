"""Register Volatility 3 normalizers for ECS and plugin-specific fields."""
from analyzer.connector.elk.normalizers import info  # noqa: F401
from analyzer.connector.elk.normalizers import malfind  # noqa: F401
from analyzer.connector.elk.normalizers import network  # noqa: F401
from analyzer.connector.elk.normalizers import pslist  # noqa: F401
from analyzer.connector.elk.normalizers import psscan  # noqa: F401
from analyzer.connector.elk.normalizers import pstree  # noqa: F401
from analyzer.connector.elk.normalizers import psxview  # noqa: F401
from analyzer.connector.elk.normalizers import scheduled_tasks  # noqa: F401
from analyzer.connector.elk.normalizers.registry import REGISTRY  # noqa: F401
