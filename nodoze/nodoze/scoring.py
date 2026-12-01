from __future__ import annotations

from dataclasses import dataclass
from math import prod
from typing import Any

from .models import DependencyGraph, DependencyPath, PathScore
from .node_scores import clamp


@dataclass(frozen=True)
class ScoringConfig:
    path_length_beta: float
    alert_top_k_paths: int


class PathScorer:
    def __init__(self, *, config: ScoringConfig) -> None:
        self.config = config

    def score_paths(self, graph: DependencyGraph, paths: tuple[DependencyPath, ...]) -> tuple[PathScore, ...]:
        scores = [self.score_path(graph, path, idx) for idx, path in enumerate(paths, start=1)]
        return tuple(
            sorted(
                scores,
                key=lambda score: (
                    -score.normalized_score,
                    -score.raw_score,
                    -score.max_edge_score,
                    score.length,
                    score.path_id,
                ),
            )
        )

    def score_path(self, graph: DependencyGraph, path: DependencyPath, ordinal: int) -> PathScore:
        edge_scores = [clamp(graph.events[event_id].edge_score) for event_id in path.event_ids]
        raw = noisy_or(edge_scores)
        length = max(1, len(edge_scores))
        normalized = raw / (length ** self.config.path_length_beta)
        return PathScore(
            path_id=f"p{ordinal:06d}",
            event_ids=path.event_ids,
            raw_score=raw,
            normalized_score=normalized,
            max_edge_score=max(edge_scores) if edge_scores else 0.0,
            mean_edge_score=sum(edge_scores) / length if edge_scores else 0.0,
            sum_edge_score=sum(edge_scores),
            length=length,
        )

    def alert_score(self, path_scores: tuple[PathScore, ...]) -> float:
        top_k = max(1, self.config.alert_top_k_paths)
        return noisy_or([score.normalized_score for score in path_scores[:top_k]])


def noisy_or(scores: list[float] | tuple[float, ...]) -> float:
    return 1.0 - prod(1.0 - clamp(score) for score in scores)


def scoring_config_from_dict(config: dict[str, Any]) -> ScoringConfig:
    score = config.get("score", {})
    return ScoringConfig(
        path_length_beta=float(score.get("path_length_beta", 0.25)),
        alert_top_k_paths=int(score.get("alert_top_k_paths", 5)),
    )
