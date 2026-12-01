from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .models import PathScore


@dataclass(frozen=True)
class MergeConfig:
    tau_m: float
    max_selected_paths: int


def select_paths(path_scores: tuple[PathScore, ...], config: MergeConfig) -> tuple[str, ...]:
    if not path_scores:
        return ()
    selected = [path_scores[0].path_id]
    previous = path_scores[0]
    for score in path_scores[1:]:
        if len(selected) >= config.max_selected_paths:
            break
        gap = previous.normalized_score - score.normalized_score
        if gap > config.tau_m:
            break
        selected.append(score.path_id)
        previous = score
    return tuple(selected)


def merge_config_from_dict(config: dict[str, Any]) -> MergeConfig:
    merge = config.get("merge", {})
    return MergeConfig(
        tau_m=float(merge.get("tau_m", 0.05)),
        max_selected_paths=int(merge.get("max_selected_paths", 50)),
    )
