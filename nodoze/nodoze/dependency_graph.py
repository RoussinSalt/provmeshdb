from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .models import DependencyEvent, DependencyGraph
from .neo4j_client import NoDozeNeo4jClient
from .node_scores import ScoreNormalizer
from .normalize import normalize_event


@dataclass(frozen=True)
class ExpansionConfig:
    max_hops: int
    lookback_ns: int
    lookahead_ns: int
    max_events_per_hop: int
    max_total_events: int
    max_nodes: int
    batch_size: int
    include_ops: tuple[str, ...] = ()
    mode: str = "directed"


class DependencyGraphBuilder:
    def __init__(
        self,
        *,
        client: NoDozeNeo4jClient,
        normalizer: ScoreNormalizer,
        config: ExpansionConfig,
    ) -> None:
        self.client = client
        self.normalizer = normalizer
        self.config = config

    def build(self, alert_event: DependencyEvent) -> DependencyGraph:
        graph = DependencyGraph(alert_event_id=alert_event.event_id)
        graph.add_event(alert_event)

        start_ns = alert_event.timestamp_rec - self.config.lookback_ns
        end_ns = alert_event.timestamp_rec + self.config.lookahead_ns
        seen_events = {alert_event.event_id}

        if self.config.mode == "undirected":
            self._expand_undirected(
                graph=graph,
                start_frontier={alert_event.flow_src_id, alert_event.flow_dst_id},
                start_ns=start_ns,
                end_ns=end_ns,
                seen_events=seen_events,
            )
            return graph

        self._expand_direction(
            graph=graph,
            direction="backward",
            start_frontier={alert_event.flow_src_id},
            blocked_entities={alert_event.flow_dst_id},
            start_ns=start_ns,
            end_ns=end_ns,
            seen_events=seen_events,
        )
        if not graph.truncated:
            self._expand_direction(
                graph=graph,
                direction="forward",
                start_frontier={alert_event.flow_dst_id},
                blocked_entities={alert_event.flow_src_id},
                start_ns=start_ns,
                end_ns=end_ns,
                seen_events=seen_events,
            )
        return graph

    def _expand_direction(
        self,
        *,
        graph: DependencyGraph,
        direction: str,
        start_frontier: set[str],
        blocked_entities: set[str],
        start_ns: int,
        end_ns: int,
        seen_events: set[str],
    ) -> None:
        frontier = set(start_frontier)
        visited_entities = set(start_frontier) | set(blocked_entities)

        for hop in range(1, self.config.max_hops + 1):
            if not frontier:
                break
            rows_seen = 0
            added = 0
            skipped = 0
            duplicates = 0
            next_frontier: set[str] = set()

            for batch in _batches(sorted(frontier), self.config.batch_size):
                rows = self.client.iter_causal_events(
                    frontier=batch,
                    direction=direction,
                    start_ns=start_ns,
                    end_ns=end_ns,
                    include_ops=self.config.include_ops or None,
                    limit=self.config.max_events_per_hop,
                )
                for row in rows:
                    rows_seen += 1
                    event = normalize_event(row, self.normalizer)
                    if event is None:
                        skipped += 1
                        graph.skipped_events += 1
                        continue
                    neighbor = directional_neighbor(event, frontier, direction)
                    if neighbor is None:
                        skipped += 1
                        continue
                    if event.event_id in seen_events:
                        duplicates += 1
                        graph.duplicate_events += 1
                        continue
                    seen_events.add(event.event_id)
                    graph.add_event(event)
                    added += 1
                    if neighbor not in visited_entities:
                        next_frontier.add(neighbor)
                    if self.config.max_nodes > 0 and len(graph.entities) >= self.config.max_nodes:
                        graph.truncated = True
                        break
                    if len(graph.events) >= self.config.max_total_events:
                        graph.truncated = True
                        break
                    if rows_seen >= self.config.max_events_per_hop:
                        graph.truncated = True
                        break
                if graph.truncated:
                    break

            graph.hop_count = hop
            graph.per_hop.append(
                {
                    "phase": "directed_expand",
                    "direction": direction,
                    "hop": hop,
                    "frontier_in": len(frontier),
                    "rows_seen": rows_seen,
                    "events_added": added,
                    "skipped": skipped,
                    "duplicates": duplicates,
                    "frontier_out": len(next_frontier),
                }
            )
            visited_entities.update(next_frontier)
            frontier = next_frontier
            if graph.truncated:
                break

    def _expand_undirected(
        self,
        *,
        graph: DependencyGraph,
        start_frontier: set[str],
        start_ns: int,
        end_ns: int,
        seen_events: set[str],
    ) -> None:
        frontier = set(start_frontier)
        visited_entities = set(start_frontier)

        for hop in range(1, self.config.max_hops + 1):
            if not frontier:
                break
            rows_seen = 0
            added = 0
            skipped = 0
            duplicates = 0
            next_frontier: set[str] = set()

            for batch in _batches(sorted(frontier), self.config.batch_size):
                rows = self.client.iter_incident_events(
                    frontier=batch,
                    start_ns=start_ns,
                    end_ns=end_ns,
                    include_ops=self.config.include_ops or None,
                    limit=self.config.max_events_per_hop,
                )
                for row in rows:
                    rows_seen += 1
                    event = normalize_event(row, self.normalizer)
                    if event is None:
                        skipped += 1
                        graph.skipped_events += 1
                        continue
                    if not _touches_frontier(event, frontier):
                        skipped += 1
                        continue
                    if event.event_id in seen_events:
                        duplicates += 1
                        graph.duplicate_events += 1
                        continue
                    seen_events.add(event.event_id)
                    graph.add_event(event)
                    added += 1
                    for neighbor in _causal_neighbors(event, frontier):
                        if neighbor not in visited_entities:
                            next_frontier.add(neighbor)
                    if self.config.max_nodes > 0 and len(graph.entities) >= self.config.max_nodes:
                        graph.truncated = True
                        break
                    if len(graph.events) >= self.config.max_total_events:
                        graph.truncated = True
                        break
                    if rows_seen >= self.config.max_events_per_hop:
                        graph.truncated = True
                        break
                if graph.truncated:
                    break

            graph.hop_count = hop
            graph.per_hop.append(
                {
                    "phase": "undirected_expand",
                    "hop": hop,
                    "frontier_in": len(frontier),
                    "rows_seen": rows_seen,
                    "events_added": added,
                    "skipped": skipped,
                    "duplicates": duplicates,
                    "frontier_out": len(next_frontier),
                }
            )
            visited_entities.update(next_frontier)
            frontier = next_frontier
            if graph.truncated:
                break


def expansion_config_from_dict(config: dict[str, Any]) -> ExpansionConfig:
    expansion = config.get("expansion", {})
    return ExpansionConfig(
        max_hops=int(expansion.get("max_hops", 4)),
        lookback_ns=int(expansion.get("lookback_ns", 30 * 60 * 1_000_000_000)),
        lookahead_ns=int(expansion.get("lookahead_ns", 10 * 60 * 1_000_000_000)),
        max_events_per_hop=int(expansion.get("max_events_per_hop", 5000)),
        max_total_events=int(expansion.get("max_total_events", 50000)),
        max_nodes=int(expansion.get("max_nodes", 0)),
        batch_size=int(expansion.get("batch_size", 250)),
        include_ops=tuple(str(op) for op in expansion.get("include_ops", []) or ()),
        mode=str(expansion.get("mode", "directed")),
    )


def _batches(items: list[str], batch_size: int) -> Iterable[list[str]]:
    size = max(1, int(batch_size))
    for idx in range(0, len(items), size):
        yield items[idx : idx + size]


def _touches_frontier(event: DependencyEvent, frontier: set[str]) -> bool:
    return event.flow_src_id in frontier or event.flow_dst_id in frontier


def _causal_neighbors(event: DependencyEvent, frontier: set[str]) -> set[str]:
    out: set[str] = set()
    if event.flow_src_id in frontier:
        out.add(event.flow_dst_id)
    if event.flow_dst_id in frontier:
        out.add(event.flow_src_id)
    return out


def directional_neighbor(event: DependencyEvent, frontier: set[str], direction: str) -> str | None:
    if direction == "backward":
        if event.flow_dst_id in frontier:
            return event.flow_src_id
        return None
    if direction == "forward":
        if event.flow_src_id in frontier:
            return event.flow_dst_id
        return None
    raise ValueError(f"Unknown expansion direction: {direction!r}")
