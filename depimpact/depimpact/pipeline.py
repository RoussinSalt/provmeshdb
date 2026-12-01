from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from time import perf_counter
from typing import Iterator
from typing import Protocol

from .expansion import TemporalExpander
from .features import compute_dependency_weights
from .graph import WeightedGraph
from .impact import classify_and_rank_entries, propagate_dependency_impact, select_top_entries
from .merge import merge_parallel_edges
from .models import CausalEvent, DepImpactConfig, NodeInfo
from .output import write_json, write_jsonl


class DepImpactAdapter(Protocol):
    def expand_backward(self, states, limit: int):
        ...

    def expand_forward(self, states, limit: int):
        ...

    def fetch_node_info(self, node_ids) -> dict[int, NodeInfo]:
        ...


def run_depimpact(
    *,
    adapter: DepImpactAdapter,
    poi_event: CausalEvent,
    window_start_ns: int,
    window_end_ns: int,
    output_dir: Path,
    config: DepImpactConfig,
) -> dict[str, object]:
    timings: dict[str, float] = {}
    total_start = perf_counter()

    @contextmanager
    def timed(stage: str) -> Iterator[None]:
        start = perf_counter()
        try:
            yield
        finally:
            timings[stage] = perf_counter() - start

    output_dir.mkdir(parents=True, exist_ok=True)
    expander = TemporalExpander(adapter, config)

    with timed("backward_expansion"):
        backward_events, backward_stats = expander.backward(
            poi_event,
            window_start_ns=window_start_ns,
        )
    with timed("merge_parallel_edges"):
        merged_edges = merge_parallel_edges(
            backward_events,
            threshold_ns=config.merge_threshold_ns,
        )
    with timed("build_weighted_graph"):
        graph = WeightedGraph(merged_edges)
    with timed("compute_dependency_weights"):
        weight_stats = compute_dependency_weights(
            graph,
            poi_event_id=poi_event.event_id,
            poi_ts=poi_event.timestamp_rec,
            config=config,
        )

    with timed("fetch_node_info"):
        node_info = adapter.fetch_node_info(graph.nodes)
    with timed("propagate_dependency_impact"):
        impact_scores, impact_stats = propagate_dependency_impact(
            graph,
            poi_nodes={poi_event.causal_src, poi_event.causal_dst},
            config=config,
        )
    with timed("classify_and_rank_entries"):
        ranked_entries = classify_and_rank_entries(graph, impact_scores, node_info)
    with timed("select_top_entries"):
        selected_entries = select_top_entries(ranked_entries, top_per_category=config.top_per_category)

    with timed("forward_expansion"):
        forward_events, forward_stats = expander.forward(
            selected_entries,
            window_start_ns=window_start_ns,
            window_end_ns=min(window_end_ns, poi_event.timestamp_rec),
            entry_low_ts=graph.entry_start_times(),
        )
    with timed("critical_component_overlap"):
        forward_ids = {event.event_id for event in forward_events}
        forward_ids.add(poi_event.event_id)
        critical_edges = [
            edge for edge in graph.edges if any(raw_id in forward_ids for raw_id in edge.raw_event_ids)
        ]

    with timed("prepare_output_payloads"):
        critical_nodes = sorted(
            {
                node
                for edge in critical_edges
                for node in (edge.causal_src, edge.causal_dst)
            }
        )
        selected_info = {node: node_info.get(node, NodeInfo(index_id=node)).as_dict() for node in selected_entries}
        critical_info = {node: node_info.get(node, NodeInfo(index_id=node)).as_dict() for node in critical_nodes}

    summary: dict[str, object] = {
        "config": asdict(config),
        "poi_event": poi_event.as_dict(),
        "window_start_ns": window_start_ns,
        "window_end_ns": window_end_ns,
        "backward": {
            "raw_events": len(backward_events),
            "merged_edges": len(graph.edges),
            "nodes": len(graph.nodes),
            "stats": backward_stats.as_dict(),
        },
        "weights": weight_stats,
        "impact": impact_stats,
        "entry_ranking_counts": {category: len(rows) for category, rows in ranked_entries.items()},
        "selected_entries": selected_entries,
        "forward": {
            "raw_events": len(forward_events),
            "stats": forward_stats.as_dict(),
        },
        "critical_component": {
            "merged_edges": len(critical_edges),
            "nodes": len(critical_nodes),
            "raw_event_ids": sum(len(edge.raw_event_ids) for edge in critical_edges),
        },
    }

    timings["total_before_output"] = perf_counter() - total_start
    summary["timings_sec"] = {stage: round(seconds, 6) for stage, seconds in timings.items()}

    with timed("write_outputs"):
        write_json(output_dir / "summary.json", summary)
        write_json(output_dir / "poi_event.json", poi_event.as_dict())
        write_json(output_dir / "entry_ranking.json", ranked_entries)
        write_json(output_dir / "selected_entry_nodes.json", selected_info)
        write_json(output_dir / "critical_nodes.json", critical_info)
        write_jsonl(output_dir / "critical_component_edges.jsonl", (edge.as_dict() for edge in critical_edges))
        if config.write_backward:
            write_jsonl(output_dir / "backward_raw_events.jsonl", (event.as_dict() for event in backward_events))
            write_jsonl(output_dir / "backward_merged_edges.jsonl", (edge.as_dict() for edge in graph.edges))
        if config.write_forward:
            write_jsonl(output_dir / "forward_raw_events.jsonl", (event.as_dict() for event in forward_events))
    timings["total"] = perf_counter() - total_start
    summary["timings_sec"] = {stage: round(seconds, 6) for stage, seconds in timings.items()}
    write_json(output_dir / "summary.json", summary)
    return summary
