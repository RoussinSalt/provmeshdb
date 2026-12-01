from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_yaml(path: str | Path) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"YAML file must contain a mapping: {path}")
    return data


def resolve_path(path: str | Path, *, base_dir: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    primary = Path(base_dir) / candidate
    if primary.exists():
        return primary
    parent = Path(base_dir).parent / candidate
    if parent.exists():
        return parent
    return primary


class AppConfig:
    def __init__(self, raw: dict[str, Any], *, config_path: str | Path) -> None:
        self.raw = raw
        self.config_path = Path(config_path)
        self.base_dir = self.config_path.parent

    @classmethod
    def load(cls, path: str | Path) -> "AppConfig":
        return cls(load_yaml(path), config_path=path)

    def section(self, name: str) -> dict[str, Any]:
        value = self.raw.get(name, {})
        if not isinstance(value, dict):
            raise ValueError(f"Config section must be a mapping: {name}")
        return value

    def rules_path(self) -> Path | None:
        rules = self.section("rules")
        value = rules.get("ttp_rules")
        return resolve_path(str(value), base_dir=self.base_dir) if value else None

    def path_sets_path(self) -> Path | None:
        rules = self.section("rules")
        value = rules.get("path_sets")
        return resolve_path(str(value), base_dir=self.base_dir) if value else None


def parse_csv(raw: str | None) -> list[str]:
    if raw is None or not raw.strip():
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]
