from __future__ import annotations

import math

from .clustering import (
    dot,
    kmeans_pp_2,
    lda_projection,
    minmax_normalize,
    orient_projection_to_small_cluster,
)
from .graph import WeightedGraph
from .models import DepImpactConfig, MergedEdge


def compute_dependency_weights(
    graph: WeightedGraph,
    *,
    poi_event_id: str,
    poi_ts: int,
    config: DepImpactConfig,
) -> dict[str, object]:
    if not graph.edges:
        return {"projection": [0.0, 0.0, 0.0], "cluster_counts": {}}

    poi_amount = _poi_raw_count(graph.edges, poi_event_id)
    raw_features: list[tuple[float, float, float]] = []
    for edge in graph.edges:
        f_s = 1.0 / (abs(edge.raw_count - poi_amount) + config.alpha)
        time_distance = max(abs(edge.end_ts - poi_ts), config.temporal_epsilon_ns)
        f_t = math.log(1.0 + 1.0 / time_distance)
        in_degree = max(graph.indegree(edge.causal_dst), 1)
        f_c = graph.outdegree(edge.causal_dst) / in_degree
        edge.features = {
            "data_flow_relevance_raw_count": f_s,
            "temporal_relevance": f_t,
            "concentration_ratio": f_c,
        }
        raw_features.append((f_s, f_t, f_c))

    normalized = minmax_normalize(raw_features)
    for edge, point in zip(graph.edges, normalized, strict=True):
        edge.normalized_features = point

    labels = kmeans_pp_2(
        normalized,
        n_init=config.kmeans_inits,
        max_iter=config.kmeans_max_iter,
        seed=config.random_seed,
    )
    projection = lda_projection(normalized, labels, config.lda_regularization)
    projection = orient_projection_to_small_cluster(projection, normalized, labels)

    projected = [dot(projection, point) for point in normalized]
    min_projected = min(projected)
    shifted = [value - min_projected + 1e-12 for value in projected]
    for edge, value in zip(graph.edges, shifted, strict=True):
        edge.unnormalized_weight = value

    for source, outgoing in graph.outgoing.items():
        del source
        total = sum(max(edge.unnormalized_weight, 0.0) for edge in outgoing)
        if total <= 1e-15:
            uniform = 1.0 / len(outgoing)
            for edge in outgoing:
                edge.weight = uniform
        else:
            for edge in outgoing:
                edge.weight = max(edge.unnormalized_weight, 0.0) / total

    return {
        "projection": list(projection),
        "cluster_counts": {0: labels.count(0), 1: labels.count(1)},
        "poi_raw_count": poi_amount,
    }


def _poi_raw_count(edges: list[MergedEdge], poi_event_id: str) -> int:
    for edge in edges:
        if poi_event_id in edge.raw_event_ids:
            return edge.raw_count
    return 1
