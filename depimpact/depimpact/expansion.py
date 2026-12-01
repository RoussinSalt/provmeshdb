from __future__ import annotations

from collections import deque
from typing import Protocol

from .models import CausalEvent, DepImpactConfig, ExpansionState, ExpansionStats


class TemporalExpansionAdapter(Protocol):
    def expand_backward(self, states: list[ExpansionState], limit: int) -> list[CausalEvent]:
        ...

    def expand_forward(self, states: list[ExpansionState], limit: int) -> list[CausalEvent]:
        ...


class TemporalExpander:
    def __init__(self, adapter: TemporalExpansionAdapter, config: DepImpactConfig) -> None:
        self.adapter = adapter
        self.config = config

    def backward(
        self,
        poi_event: CausalEvent,
        *,
        window_start_ns: int,
    ) -> tuple[list[CausalEvent], ExpansionStats]:
        stats = ExpansionStats(direction="backward")
        events: list[CausalEvent] = [poi_event]
        seen = {poi_event.event_id}
        seen_nodes = {poi_event.causal_src, poi_event.causal_dst}
        expanded_high: dict[int, int] = {}
        queue: deque[tuple[int, int, int]] = deque([(poi_event.causal_src, poi_event.timestamp_rec, 0)])

        while queue:
            stats.max_queue = max(stats.max_queue, len(queue))
            raw_batch = self._pop_many(queue, self.config.batch_size)
            states: list[ExpansionState] = []
            for node, high_ts, depth in raw_batch:
                if depth >= self.config.max_depth:
                    continue
                old_high = expanded_high.get(node, window_start_ns)
                if high_ts <= old_high:
                    continue
                states.append(ExpansionState(node=node, low_ts=old_high, high_ts=high_ts, depth=depth))
                expanded_high[node] = high_ts
            for edge in self._query_safely(states, "backward", stats):
                if edge.event_id in seen:
                    stats.deduped_edges += 1
                    continue
                seen.add(edge.event_id)
                events.append(edge)
                seen_nodes.add(edge.causal_src)
                seen_nodes.add(edge.causal_dst)
                if len(seen_nodes) >= self.config.max_nodes:
                    stats.stopped_reason = f"max_nodes={self.config.max_nodes}"
                    return events, stats
                queue.append((edge.causal_src, edge.timestamp_rec, self._next_depth(states, edge.causal_dst)))
        return events, stats

    def forward(
        self,
        entry_nodes: list[int],
        *,
        window_start_ns: int,
        window_end_ns: int,
        entry_low_ts: dict[int, int] | None = None,
    ) -> tuple[list[CausalEvent], ExpansionStats]:
        stats = ExpansionStats(direction="forward")
        entry_low_ts = entry_low_ts or {}
        events: list[CausalEvent] = []
        seen: set[str] = set()
        seen_nodes = {int(node) for node in entry_nodes}
        expanded_low: dict[int, int] = {}
        queue: deque[tuple[int, int, int]] = deque(
            (node, min(entry_low_ts.get(node, window_start_ns), window_end_ns), 0)
            for node in entry_nodes
        )

        while queue:
            stats.max_queue = max(stats.max_queue, len(queue))
            raw_batch = self._pop_many(queue, self.config.batch_size)
            states: list[ExpansionState] = []
            for node, low_ts, depth in raw_batch:
                if depth >= self.config.max_depth:
                    continue
                old_low = expanded_low.get(node, window_end_ns)
                if low_ts >= old_low:
                    continue
                states.append(ExpansionState(node=node, low_ts=low_ts, high_ts=old_low, depth=depth))
                expanded_low[node] = low_ts
            for edge in self._query_safely(states, "forward", stats):
                if edge.event_id in seen:
                    stats.deduped_edges += 1
                    continue
                seen.add(edge.event_id)
                events.append(edge)
                seen_nodes.add(edge.causal_src)
                seen_nodes.add(edge.causal_dst)
                if len(seen_nodes) >= self.config.max_nodes:
                    stats.stopped_reason = f"max_nodes={self.config.max_nodes}"
                    return events, stats
                queue.append((edge.causal_dst, edge.timestamp_rec, self._next_depth(states, edge.causal_src)))
        return events, stats

    def _query_safely(
        self,
        states: list[ExpansionState],
        direction: str,
        stats: ExpansionStats,
    ) -> list[CausalEvent]:
        if not states:
            return []
        pending: deque[list[ExpansionState]] = deque([states])
        output: list[CausalEvent] = []
        while pending:
            batch = pending.popleft()
            rows = self._query(batch, direction, stats)
            if len(rows) < self.config.query_limit:
                output.extend(rows)
                continue
            if len(batch) > 1:
                mid = len(batch) // 2
                pending.append(batch[:mid])
                pending.append(batch[mid:])
                stats.split_batches += 1
                continue
            state = batch[0]
            if state.high_ts - state.low_ts <= self.config.min_split_ns:
                output.extend(rows)
                stats.truncated_ranges += 1
                continue
            mid_ts = state.low_ts + (state.high_ts - state.low_ts) // 2
            if direction == "backward":
                pending.append([ExpansionState(state.node, mid_ts, state.high_ts, state.depth)])
                pending.append([ExpansionState(state.node, state.low_ts, mid_ts, state.depth)])
            else:
                pending.append([ExpansionState(state.node, state.low_ts, mid_ts, state.depth)])
                pending.append([ExpansionState(state.node, mid_ts, state.high_ts, state.depth)])
            stats.split_time_ranges += 1
        return output

    def _query(
        self,
        states: list[ExpansionState],
        direction: str,
        stats: ExpansionStats,
    ) -> list[CausalEvent]:
        stats.queries += 1
        if direction == "backward":
            rows = self.adapter.expand_backward(states, self.config.query_limit)
        else:
            rows = self.adapter.expand_forward(states, self.config.query_limit)
        stats.rows += len(rows)
        return rows

    @staticmethod
    def _pop_many(queue: deque[tuple[int, int, int]], count: int) -> list[tuple[int, int, int]]:
        batch: list[tuple[int, int, int]] = []
        for _ in range(min(count, len(queue))):
            batch.append(queue.popleft())
        return batch

    @staticmethod
    def _next_depth(states: list[ExpansionState], node: int) -> int:
        for state in states:
            if state.node == node:
                return state.depth + 1
        return 1
