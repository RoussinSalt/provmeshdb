from __future__ import annotations

from collections import defaultdict

from .graph import WeightedGraph
from .models import DepImpactConfig, NodeInfo


SYSTEM_LIBRARY_PREFIXES = (
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/local/lib/",
)


def propagate_dependency_impact(
    graph: WeightedGraph,
    *,
    poi_nodes: set[int],
    config: DepImpactConfig,
) -> tuple[dict[int, float], dict[str, float | int]]:
    scores = {node: (1.0 if node in poi_nodes else 0.0) for node in graph.nodes}
    diff = float("inf")
    iteration = 0
    while diff > config.impact_delta and iteration < config.impact_max_iter:
        diff = 0.0
        next_scores = scores.copy()
        for node in graph.nodes:
            if node in poi_nodes:
                continue
            score = 0.0
            for edge in graph.outgoing.get(node, []):
                score += scores.get(edge.causal_dst, 0.0) * edge.weight
            diff += abs(scores.get(node, 0.0) - score)
            next_scores[node] = score
        scores = next_scores
        iteration += 1
    return scores, {"iterations": iteration, "diff": diff}


def classify_and_rank_entries(
    graph: WeightedGraph,
    scores: dict[int, float],
    node_info: dict[int, NodeInfo],
) -> dict[str, list[dict[str, object]]]:
    entries: dict[str, set[int]] = defaultdict(set)
    for node in graph.nodes:
        incoming = graph.incoming.get(node, [])
        info = node_info.get(node, NodeInfo(index_id=node))
        kind = info.kind()
        if not incoming:
            if kind == "network":
                entries["network"].add(node)
            elif kind == "process":
                entries["process"].add(node)
            elif kind == "file":
                if is_system_library(info):
                    for edge in graph.outgoing.get(node, []):
                        child_info = node_info.get(edge.causal_dst, NodeInfo(index_id=edge.causal_dst))
                        if child_info.kind() == "process":
                            entries["process"].add(edge.causal_dst)
                else:
                    entries["file"].add(node)
            else:
                entries["unknown"].add(node)
            continue
        if kind == "process" and all(is_system_library(node_info.get(edge.causal_src, NodeInfo(index_id=edge.causal_src))) for edge in incoming):
            entries["process"].add(node)

    ranked: dict[str, list[dict[str, object]]] = {}
    for category, nodes in entries.items():
        rows = []
        for node in nodes:
            info = node_info.get(node, NodeInfo(index_id=node))
            rows.append(
                {
                    "node": node,
                    "score": scores.get(node, 0.0),
                    "kind": info.kind(),
                    "info": info.as_dict(),
                }
            )
        rows.sort(key=lambda item: (-float(item["score"]), int(item["node"])))
        ranked[category] = rows
    return ranked


def is_system_library(info: NodeInfo) -> bool:
    if info.kind() != "file":
        return False
    path = info.path or ""
    return path.endswith(".so") or ".so." in path or path.startswith(SYSTEM_LIBRARY_PREFIXES)


def select_top_entries(
    ranked_entries: dict[str, list[dict[str, object]]],
    *,
    top_per_category: int,
) -> list[int]:
    selected: list[int] = []
    for category in ("network", "file", "process", "unknown"):
        for row in ranked_entries.get(category, [])[:top_per_category]:
            node = int(row["node"])
            if node not in selected:
                selected.append(node)
    return selected
