from __future__ import annotations

from collections import defaultdict

from .models import CausalEvent, MergedEdge


def merge_parallel_edges(
    events: list[CausalEvent],
    *,
    threshold_ns: int,
) -> list[MergedEdge]:
    groups: dict[tuple[int, int, str], list[CausalEvent]] = defaultdict(list)
    for event in events:
        groups[(event.causal_src, event.causal_dst, event.operation)].append(event)

    merged: list[MergedEdge] = []
    edge_index = 0
    for (causal_src, causal_dst, operation), items in sorted(groups.items()):
        items.sort(key=lambda event: (event.timestamp_rec, event.event_id))
        current: list[CausalEvent] = []
        last_ts: int | None = None
        for item in items:
            if current and last_ts is not None and item.timestamp_rec - last_ts > threshold_ns:
                merged.append(_make_merged_edge(edge_index, causal_src, causal_dst, operation, current))
                edge_index += 1
                current = []
            current.append(item)
            last_ts = item.timestamp_rec
        if current:
            merged.append(_make_merged_edge(edge_index, causal_src, causal_dst, operation, current))
            edge_index += 1
    return merged


def _make_merged_edge(
    edge_index: int,
    causal_src: int,
    causal_dst: int,
    operation: str,
    events: list[CausalEvent],
) -> MergedEdge:
    return MergedEdge(
        edge_id=f"m{edge_index}",
        causal_src=causal_src,
        causal_dst=causal_dst,
        operation=operation,
        start_ts=min(event.timestamp_rec for event in events),
        end_ts=max(event.timestamp_rec for event in events),
        raw_event_ids=[event.event_id for event in events],
        raw_count=len(events),
    )
