"""Resolve settings from CLI options, a local .env file and defaults. Shell variables are ignored."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Optional


def load_env_file(path: Path | str) -> dict[str, str]:
    """Read key-value pairs, skipping blank lines and comments and stripping surrounding quotes."""
    result: dict[str, str] = {}
    p = Path(path)
    if not p.exists():
        return result
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            result[key] = value
    return result


def resolve(
    cli_value: Any,
    env_dict: dict[str, str],
    key: str,
    default: Any = None,
) -> Any:
    """Prefer explicit CLI values, including False and empty strings, over file values and defaults."""
    if cli_value is not None:
        return cli_value
    if key in env_dict:
        return env_dict[key]
    return default


def resolve_bool(
    cli_value: Optional[bool],
    env_dict: dict[str, str],
    key: str,
    default: bool = False,
) -> bool:
    if cli_value is not None:
        return cli_value
    if key in env_dict:
        value = env_dict[key].strip().lower()
        if value in ("1", "true", "yes", "on"):
            return True
        if value in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"{key} must be a boolean (true or false)")
    return default


def resolve_int(
    cli_value: Optional[int],
    env_dict: dict[str, str],
    key: str,
    default: int = 0,
) -> int:
    if cli_value is not None:
        return cli_value
    if key in env_dict:
        try:
            return int(env_dict[key])
        except (ValueError, TypeError):
            return default
    return default


def require(value: Any, label: str) -> Any:
    """Reject missing or empty required settings."""
    if value is None or value == "":
        raise ValueError(
            f"Missing configuration : {label}. "
            f"Set it on the command line or in the .env file."
        )
    return value
