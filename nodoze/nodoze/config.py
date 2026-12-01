from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs" / "example.yaml"


def load_config(path: str | Path = DEFAULT_CONFIG) -> dict[str, Any]:
    cfg_path = Path(path)
    data = yaml.safe_load(cfg_path.read_text()) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Config must be a mapping: {cfg_path}")
    data.setdefault("_config_path", str(cfg_path))
    return data


def cfg_get(config: dict[str, Any], dotted: str, default: Any = None) -> Any:
    current: Any = config
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return default
        current = current[part]
    return current


def cfg_int(config: dict[str, Any], dotted: str, default: int) -> int:
    return int(cfg_get(config, dotted, default))


def cfg_float(config: dict[str, Any], dotted: str, default: float) -> float:
    return float(cfg_get(config, dotted, default))


def cfg_list(config: dict[str, Any], dotted: str, default: list[Any] | None = None) -> list[Any]:
    value = cfg_get(config, dotted, default or [])
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"Expected list for {dotted}, got {type(value).__name__}")
    return value
