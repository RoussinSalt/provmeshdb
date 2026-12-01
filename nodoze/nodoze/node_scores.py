from __future__ import annotations

from dataclasses import asdict
from typing import Any

from .config import cfg_float, cfg_get
from .models import ScoreStats


def clamp(value: float, lower: float = 0.0, upper: float = 1.0) -> float:
    return max(lower, min(upper, value))


class ScoreNormalizer:
    def __init__(
        self,
        *,
        score_min: float,
        score_max: float,
        missing_score: float = 0.0,
        edge_formula: str = "noisy_or",
        weighted_src: float = 1.0,
        weighted_dst: float = 1.0,
    ) -> None:
        if score_max <= score_min:
            raise ValueError("score_max must be greater than score_min")
        self.score_min = float(score_min)
        self.score_max = float(score_max)
        self.missing_score = float(missing_score)
        self.edge_formula = str(edge_formula)
        self.weighted_src = float(weighted_src)
        self.weighted_dst = float(weighted_dst)

    @classmethod
    def from_config_and_stats(cls, config: dict[str, Any], stats: ScoreStats) -> "ScoreNormalizer":
        return cls(
            score_min=stats.score_min,
            score_max=stats.score_max,
            missing_score=cfg_float(config, "score.missing_score", 0.0),
            edge_formula=str(cfg_get(config, "score.edge_formula", "noisy_or")),
            weighted_src=cfg_float(config, "score.weighted_src", 1.0),
            weighted_dst=cfg_float(config, "score.weighted_dst", 1.0),
        )

    def normalize(self, raw_score: float | int | str | None) -> float:
        if raw_score is None:
            return clamp(self.missing_score)
        try:
            value = float(raw_score)
        except (TypeError, ValueError):
            return clamp(self.missing_score)
        return clamp((value - self.score_min) / (self.score_max - self.score_min))

    def edge_score(self, src_score: float | None, dst_score: float | None) -> float:
        src = self.normalize(src_score)
        dst = self.normalize(dst_score)
        if self.edge_formula == "max":
            return max(src, dst)
        if self.edge_formula == "mean":
            return (src + dst) / 2.0
        if self.edge_formula == "weighted_noisy_or":
            src = clamp(src * self.weighted_src)
            dst = clamp(dst * self.weighted_dst)
            return 1.0 - ((1.0 - src) * (1.0 - dst))
        if self.edge_formula != "noisy_or":
            raise ValueError(f"Unknown edge score formula: {self.edge_formula}")
        return 1.0 - ((1.0 - src) * (1.0 - dst))

    def metadata(self) -> dict[str, Any]:
        return {
            "score_min": self.score_min,
            "score_max": self.score_max,
            "missing_score": self.missing_score,
            "edge_formula": self.edge_formula,
            "weighted_src": self.weighted_src,
            "weighted_dst": self.weighted_dst,
        }


def score_stats_from_config(config: dict[str, Any], neo4j_stats: dict[str, Any]) -> ScoreStats:
    normalization = str(cfg_get(config, "score.normalization", "quantile"))
    score_min = cfg_float(config, "score.score_min", 0.0)
    fixed_max = cfg_get(config, "score.fixed_score_max")
    if normalization == "fixed" and fixed_max is not None:
        score_max = float(fixed_max)
    elif normalization == "minmax":
        score_min = float(neo4j_stats.get("score_min") or score_min)
        score_max = float(neo4j_stats.get("score_max") or 1.0)
    elif normalization == "quantile":
        score_max = float(neo4j_stats.get("score_quantile") or neo4j_stats.get("score_max") or 1.0)
    else:
        raise ValueError(f"Unknown score normalization mode: {normalization}")
    if score_max <= score_min:
        score_max = score_min + 1.0
    return ScoreStats(
        scored_nodes=int(neo4j_stats.get("scored_nodes") or 0),
        score_min=score_min,
        score_max=score_max,
        raw_min=_optional_float(neo4j_stats.get("score_min")),
        raw_max=_optional_float(neo4j_stats.get("score_max")),
        quantile=_optional_float(neo4j_stats.get("quantile")),
        quantile_value=_optional_float(neo4j_stats.get("score_quantile")),
    )


def score_stats_to_dict(stats: ScoreStats) -> dict[str, Any]:
    return asdict(stats)


def _optional_float(value: Any) -> float | None:
    if value is None:
        return None
    return float(value)
