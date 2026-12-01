from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any

from .config import load_yaml
from .defaults import DEFAULT_PATH_SETS, DEFAULT_RULES
from .flow import normalize_operation
from .models import TTPRule


def load_path_sets(path: str | Path | None = None) -> dict[str, Any]:
    return load_yaml(path) if path is not None else deepcopy(DEFAULT_PATH_SETS)


def load_ttp_rules(path: str | Path | None = None) -> list[TTPRule]:
    data = load_yaml(path) if path is not None else DEFAULT_RULES
    families = data.get("event_families", {})
    rules: list[TTPRule] = []
    for item in data.get("rules", []):
        family = str(item["event_family"])
        operations = tuple(normalize_operation(str(op)) for op in families.get(family, ()))
        rules.append(
            TTPRule(
                name=str(item["name"]),
                stage=str(item["stage"]),
                event_family=family,
                operations=operations,
                severity=str(item["severity"]),
                selectors=dict(item.get("selectors") or {}),
                prerequisites=tuple(str(stage) for stage in item.get("prerequisites", ())),
                enabled=bool(item.get("enabled", True)),
            )
        )
    return rules

