from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .models import DependencyEvent, DependencyGraph, PathScore, RunResult


def result_to_dict(result: RunResult) -> dict[str, Any]:
    path_by_id = {score.path_id: score for score in result.path_scores}
    selected_scores = [path_by_id[path_id] for path_id in result.selected_path_ids if path_id in path_by_id]
    selected_event_ids = sorted({event_id for score in selected_scores for event_id in score.event_ids})
    selected_node_ids = sorted(
        {
            node_id
            for event_id in selected_event_ids
            for node_id in _event_node_ids(result.graph.events[event_id])
            if node_id in result.graph.entities
        }
    )
    return {
        "metadata": result.metadata,
        "alert_score": result.alert_score,
        "score_stats": asdict(result.score_stats),
        "alert_event": _event_to_dict(result.alert_event),
        "graph_summary": {
            "nodes": len(result.graph.entities),
            "events": len(result.graph.events),
            "hop_count": result.graph.hop_count,
            "truncated": result.graph.truncated,
            "skipped_events": result.graph.skipped_events,
            "duplicate_events": result.graph.duplicate_events,
            "per_hop": result.graph.per_hop,
            "metadata": result.graph.metadata,
        },
        "paths": [asdict(score) for score in result.path_scores],
        "selected_path_ids": list(result.selected_path_ids),
        "selected_graph": {
            "nodes": [asdict(result.graph.entities[node_id]) for node_id in selected_node_ids],
            "edges": [_event_to_dict(result.graph.events[event_id]) for event_id in selected_event_ids],
        },
    }


def write_result(result: RunResult, out_dir: str | Path, *, run_id: str) -> Path:
    target_dir = Path(out_dir) / run_id
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / "result.json"
    path.write_text(json.dumps(result_to_dict(result), indent=2, ensure_ascii=False))
    return path


def _event_to_dict(event: DependencyEvent) -> dict[str, Any]:
    data = asdict(event)
    data["stored_src"] = asdict(event.stored_src)
    data["stored_dst"] = asdict(event.stored_dst)
    return data


def _event_node_ids(event: DependencyEvent) -> tuple[str, str]:
    return event.flow_src_id, event.flow_dst_id
