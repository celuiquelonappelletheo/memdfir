"""Hierarchical logging for memdfir.

Architecture:
  - Root logger 'memdfir'                    -> logs/memdfir.log + stdout
  - Sub-logger 'memdfir.detector.<name>'     -> logs/detectors.log (propagates to root)
  - Sub-logger 'memdfir.connector.<name>'    -> logs/connectors/<name>.log (propagates to root)

Each connector calls get_connector_logger(self.name) to obtain its isolated
logger so backend operations appear in their own file without polluting others.
"""
from __future__ import annotations

import logging
import logging.handlers
import sys
import warnings
from pathlib import Path
from typing import Optional


_DEFAULT_FMT = "%(asctime)s [%(levelname)s] %(name)s : %(message)s"
_DATEFMT     = "%Y-%m-%dT%H:%M:%S"

_ROOT_NAME = "memdfir"


def setup_logging(
    level: str = "INFO",
    log_dir: str = "logs",
    silence_urllib3: bool = False,
    extra_silence_modules: Optional[list[str]] = None,
) -> logging.Logger:
    """Initialise root logger and shared handlers.

    Creates:
      logs/memdfir.log            root logger (everything)
      logs/detectors.log        sub-logger memdfir.detector.*
      logs/connectors/          directory, populated by get_connector_logger()
    """
    log_dir_path = Path(log_dir)
    (log_dir_path / "connectors").mkdir(parents=True, exist_ok=True)

    root = logging.getLogger(_ROOT_NAME)
    root.setLevel(level)
    root.propagate = False

    # Avoid duplicate handlers on repeat calls
    if root.handlers:
        return root

    fmt = logging.Formatter(_DEFAULT_FMT, datefmt=_DATEFMT)

    # stdout (info+, plain format)
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(level)
    ch.setFormatter(logging.Formatter("%(message)s"))
    root.addHandler(ch)

    # root file handler
    rh = logging.handlers.RotatingFileHandler(
        log_dir_path / "memdfir.log", maxBytes=10 * 1024 * 1024, backupCount=3,
        encoding="utf-8",
    )
    rh.setLevel("DEBUG")
    rh.setFormatter(fmt)
    root.addHandler(rh)

    # detectors sub-logger file handler
    det_logger = logging.getLogger(f"{_ROOT_NAME}.detector")
    det_logger.propagate = True
    dh = logging.handlers.RotatingFileHandler(
        log_dir_path / "detectors.log", maxBytes=10 * 1024 * 1024, backupCount=3,
        encoding="utf-8",
    )
    dh.setLevel("DEBUG")
    dh.setFormatter(fmt)
    det_logger.addHandler(dh)

    # Silence warnings
    if silence_urllib3:
        warnings.filterwarnings("ignore", module=r"urllib3.*")
        try:
            from urllib3.exceptions import InsecureRequestWarning  # type: ignore
            warnings.filterwarnings("ignore", category=InsecureRequestWarning)
        except ImportError:
            pass

    for _mod in (extra_silence_modules or []):
        warnings.filterwarnings("ignore", module=rf"{_mod}.*")

    return root


def get_logger(name: str = _ROOT_NAME) -> logging.Logger:
    """Retrieve a logger inside the memdfir.* hierarchy."""
    return logging.getLogger(name)


def get_connector_logger(connector_name: str, log_dir: str = "logs") -> logging.Logger:
    """Retrieve (and create on first call) the dedicated logger for a connector.

    Logger name: 'memdfir.connector.<connector_name>'
    File: logs/connectors/<connector_name>.log (rotating, 10MB x 3 backups)
    Propagates to the root logger so messages also reach stdout and memdfir.log.
    """
    log_dir_path = Path(log_dir) / "connectors"
    log_dir_path.mkdir(parents=True, exist_ok=True)

    full_name = f"{_ROOT_NAME}.connector.{connector_name}"
    logger = logging.getLogger(full_name)
    logger.propagate = True

    if not any(getattr(h, "_memdfir_connector", None) == connector_name for h in logger.handlers):
        h = logging.handlers.RotatingFileHandler(
            log_dir_path / f"{connector_name}.log",
            maxBytes=10 * 1024 * 1024, backupCount=3, encoding="utf-8",
        )
        h.setLevel("DEBUG")
        h.setFormatter(logging.Formatter(_DEFAULT_FMT, datefmt=_DATEFMT))
        h._memdfir_connector = connector_name
        logger.addHandler(h)
    return logger


def get_detector_logger(detector_name: str) -> logging.Logger:
    """Dedicated detector logger (file is shared in detectors.log)."""
    return logging.getLogger(f"{_ROOT_NAME}.detector.{detector_name}")


def final_status(logger: logging.Logger, success: bool, errors_count: int = 0) -> None:
    """Print a short final status line on stderr when the command fails."""
    if not success:
        sys.stderr.write(f"\n*** memdfir : {errors_count} error(s). See logs/memdfir.log\n")
        sys.stderr.flush()
