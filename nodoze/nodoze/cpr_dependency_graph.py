from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .cpr_neo4j_client import CprNodeInfo, NoDozeCprSplitNeo4jClient
from .dependency_graph import ExpansionConfig, _batches, directional_neighbor
from .models import DependencyEvent, DependencyGraph
from .node_scores import ScoreNormalizer
from .normalize import normalize_event


@dataclass(frozen=True)
class CprFrontierState:
    key: str
    node_id: str
    direction: str
    mode: str
    path_ids: tuple[str, ...]
    remaining_hops: int
    risk_bucket: int = -1
    anomaly_score: float = -1.0

    def as_query_param(self) -> dict[str, Any]:
        return {"key": self.key, "id": self.node_id, "direction": self.direction, "mode": self.mode}


@dataclass
class CprExpansionStats:
    use_heat_first: bool = True
    seed_mode: dict[str, str] = field(default_factory=dict)
    heat_frontier_in: int = 0
    normal_frontier_in: int = 0
    heat_queries: int = 0
    normal_queries: int = 0
    heat_empty_fallbacks: int = 0
    heat_boundary_fallbacks: int = 0
    fallback_frontier_nodes: list[str] = field(default_factory=list)
    switched_to_heat: int = 0
    switched_to_normal: int = 0
    row_limit_hits: int = 0
    heatmap_nodes: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CprSupplementStats:
    enabled: bool = True
    attempted: bool = False
    reason: str = ""
    seed_count: int = 0
    frontier_in: int = 0
    normal_queries: int = 0
    heat_queries: int = 0
    row_limit_hits: int = 0
    events_added: int = 0
    duplicates: int = 0
    skipped: int = 0
    heatmap_nodes: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class HeatFirstCprDependencyGraphBuilder:
    """Build NoDoze dependency graphs from CPR split/compress relationships.

    The first pass uses a per-frontier heat-first state machine. If the runner
    later decides the alert was not detected, `supplement_from_heatmap` can add
    a second pass from recorded heatmap boundary nodes without heat-first
    priority.
    """

    def __init__(
        self,
        *,
        client: NoDozeCprSplitNeo4jClient,
        normalizer: ScoreNormalizer,
        config: ExpansionConfig,
        use_heat_first: bool = True,
    ) -> None:
        self.client = client
        self.normalizer = normalizer
        self.config = config
        self.use_heat_first = bool(use_heat_first)

    def build(self, alert_event: DependencyEvent) -> DependencyGraph:
        graph = DependencyGraph(alert_event_id=alert_event.event_id)
        graph.add_event(alert_event)

        start_ns = alert_event.timestamp_rec - self.config.lookback_ns
        end_ns = alert_event.timestamp_rec + self.config.lookahead_ns
        frontier = self._initial_frontier(alert_event)
        seen_frontier_modes = {(state.node_id, state.direction, state.mode) for state in frontier}
        seen_events = set(graph.events)
        stats = CprExpansionStats(
            use_heat_first=self.use_heat_first,
            seed_mode={f"{state.direction}:{state.node_id}": state.mode for state in frontier},
        )
        heatmap_best_remaining: dict[tuple[str, str], int] = {}
        for state in frontier:
            if state.mode == "heat":
                self._record_heatmap_node(
                    stats.heatmap_nodes,
                    heatmap_best_remaining,
                    node_id=state.node_id,
                    discovered_hop=0,
                    remaining_hops=self.config.max_hops,
                    via_event_id=alert_event.event_id,
                    source="seed",
                    direction=state.direction,
                    risk_bucket=state.risk_bucket,
                    anomaly_score=state.anomaly_score,
                )

        for hop in range(1, self.config.max_hops + 1):
            if not frontier:
                break
            frontier = sorted(frontier, key=self._frontier_sort_key)
            state_by_key = {state.key: state for state in frontier}
            rows: list[dict[str, Any]] = []
            row_source: dict[int, str] = {}

            if self.use_heat_first:
                heat_frontier = [state for state in frontier if state.mode == "heat"]
                normal_frontier = [state for state in frontier if state.mode == "normal"]
                stats.heat_frontier_in += len(heat_frontier)
                stats.normal_frontier_in += len(normal_frontier)

                heat_rows = self._query_frontier(
                    heat_frontier,
                    relation_mode="heat",
                    start_ns=start_ns,
                    end_ns=end_ns,
                    stats=stats,
                )
                for row in heat_rows:
                    row_source[id(row)] = "heat"
                rows.extend(heat_rows)
                heat_keys_with_rows = {str(row.get("frontier_key")) for row in heat_rows}
                heat_boundary = [state for state in heat_frontier if state.key not in heat_keys_with_rows]
                if heat_boundary:
                    stats.heat_empty_fallbacks += len(heat_boundary)
                    stats.heat_boundary_fallbacks += len(heat_boundary)
                    stats.fallback_frontier_nodes.extend(state.node_id for state in heat_boundary)
                    fallback_rows = self._query_frontier(
                        heat_boundary,
                        relation_mode="normal",
                        start_ns=start_ns,
                        end_ns=end_ns,
                        stats=stats,
                    )
                    for row in fallback_rows:
                        row_source[id(row)] = "normal_fallback"
                    rows.extend(fallback_rows)

                normal_rows = self._query_frontier(
                    normal_frontier,
                    relation_mode="normal",
                    start_ns=start_ns,
                    end_ns=end_ns,
                    stats=stats,
                )
                for row in normal_rows:
                    row_source[id(row)] = "normal"
                rows.extend(normal_rows)
            else:
                stats.heat_frontier_in += len(frontier)
                stats.normal_frontier_in += len(frontier)
                for relation_mode in ("normal", "heat"):
                    mode_rows = self._query_frontier(
                        frontier,
                        relation_mode=relation_mode,
                        start_ns=start_ns,
                        end_ns=end_ns,
                        stats=stats,
                    )
                    for row in mode_rows:
                        row_source[id(row)] = relation_mode
                    rows.extend(mode_rows)

            counters = self._consume_rows(
                graph=graph,
                rows=rows,
                row_source=row_source,
                state_by_key=state_by_key,
                seen_events=seen_events,
                seen_frontier_modes=seen_frontier_modes,
                stats=stats,
                heatmap_best_remaining=heatmap_best_remaining,
                hop=hop,
            )
            graph.hop_count = hop
            graph.per_hop.append(
                {
                    "phase": "cpr_heat_first",
                    "hop": hop,
                    "frontier_in": len(frontier),
                    "rows_seen": len(rows),
                    "events_added": counters["added"],
                    "skipped": counters["skipped"],
                    "duplicates": counters["duplicates"],
                    "frontier_out": len(counters["next_frontier"]),
                    "heat_frontier_in": len([state for state in frontier if state.mode == "heat"]),
                    "normal_frontier_in": len([state for state in frontier if state.mode == "normal"]),
                    "backward_frontier_in": len([state for state in frontier if state.direction == "backward"]),
                    "forward_frontier_in": len([state for state in frontier if state.direction == "forward"]),
                }
            )
            frontier = counters["next_frontier"]
            if graph.truncated:
                break

        graph.metadata["cpr_heat_first"] = stats.to_dict()
        return graph

    def supplement_from_heatmap(self, graph: DependencyGraph, alert_event: DependencyEvent) -> DependencyGraph:
        stats = CprSupplementStats()
        heatmap_nodes = (graph.metadata.get("cpr_heat_first") or {}).get("heatmap_nodes") or []
        seeds_by_node: dict[tuple[str, str], dict[str, Any]] = {}
        for item in heatmap_nodes:
            remaining_hops = int(item.get("remaining_hops") or 0)
            if remaining_hops <= 0:
                continue
            node_id = str(item.get("node_id"))
            direction = str(item.get("direction") or "forward")
            key = (node_id, direction)
            existing = seeds_by_node.get(key)
            if existing is None or remaining_hops > int(existing.get("remaining_hops") or 0):
                seeds_by_node[key] = dict(item)

        if not seeds_by_node:
            stats.enabled = True
            stats.attempted = False
            stats.reason = "no_heatmap_nodes_with_remaining_hops"
            graph.metadata["cpr_heatmap_supplement"] = stats.to_dict()
            return graph

        stats.attempted = True
        stats.seed_count = len(seeds_by_node)
        start_ns = alert_event.timestamp_rec - self.config.lookback_ns
        end_ns = alert_event.timestamp_rec + self.config.lookahead_ns
        node_info = self.client.lookup_cpr_nodes(node_id for node_id, _direction in seeds_by_node)
        frontier = [
            CprFrontierState(
                key=f"supplement:seed:{idx}:{direction}:{node_id}",
                node_id=node_id,
                direction=direction,
                mode="both",
                path_ids=(node_id,),
                remaining_hops=int(item.get("remaining_hops") or 0),
                risk_bucket=node_info.get(node_id, CprNodeInfo(node_id, False, -1, -1.0)).risk_bucket,
                anomaly_score=node_info.get(node_id, CprNodeInfo(node_id, False, -1, -1.0)).anomaly_score,
            )
            for idx, ((node_id, direction), item) in enumerate(seeds_by_node.items())
        ]
        seen_events = set(graph.events)
        seen_best_remaining = {(state.node_id, state.direction): state.remaining_hops for state in frontier}
        heatmap_best_remaining = {
            (str(item["node_id"]), str(item.get("direction") or "forward")): int(item.get("remaining_hops") or 0)
            for item in stats.heatmap_nodes
            if item.get("node_id") is not None
        }

        depth = 0
        while frontier:
            depth += 1
            active = [state for state in frontier if state.remaining_hops > 0]
            if not active:
                break
            state_by_key = {state.key: state for state in active}
            rows: list[dict[str, Any]] = []
            row_source: dict[int, str] = {}
            stats.frontier_in += len(active)
            for relation_mode in ("normal", "heat"):
                for batch in _batches(active, self.config.batch_size):
                    if relation_mode == "heat":
                        stats.heat_queries += 1
                    else:
                        stats.normal_queries += 1
                    batch_rows = self.client.iter_cpr_frontier_events(
                        frontier=[state.as_query_param() for state in batch],
                        relation_mode=relation_mode,
                        start_ns=start_ns,
                        end_ns=end_ns,
                        include_ops=self.config.include_ops or None,
                        row_limit=self.config.max_events_per_hop,
                    )
                    if len(batch_rows) >= self.config.max_events_per_hop:
                        stats.row_limit_hits += 1
                    for row in batch_rows:
                        row_source[id(row)] = f"supplement_{relation_mode}"
                    rows.extend(batch_rows)

            next_frontier: list[CprFrontierState] = []
            depth_added = 0
            depth_duplicates = 0
            depth_skipped = 0
            for row in rows:
                parent = state_by_key.get(str(row.get("frontier_key")))
                if parent is None:
                    stats.skipped += 1
                    depth_skipped += 1
                    continue
                event = normalize_event(row, self.normalizer)
                if event is None:
                    stats.skipped += 1
                    depth_skipped += 1
                    graph.skipped_events += 1
                    continue
                next_node_id = directional_neighbor(event, {parent.node_id}, parent.direction)
                if next_node_id is None:
                    stats.skipped += 1
                    depth_skipped += 1
                    continue
                if str(row.get("next_node_id")) != next_node_id:
                    stats.skipped += 1
                    depth_skipped += 1
                    continue
                if next_node_id in parent.path_ids:
                    stats.skipped += 1
                    depth_skipped += 1
                    continue
                if event.event_id in seen_events:
                    stats.duplicates += 1
                    depth_duplicates += 1
                    graph.duplicate_events += 1
                else:
                    seen_events.add(event.event_id)
                    graph.add_event(event)
                    stats.events_added += 1
                    depth_added += 1

                next_remaining = parent.remaining_hops - 1
                if self.config.max_nodes > 0 and len(graph.entities) >= self.config.max_nodes:
                    graph.truncated = True
                    break
                if bool(row.get("next_node_in_heat")):
                    self._record_heatmap_node(
                        stats.heatmap_nodes,
                        heatmap_best_remaining,
                        node_id=next_node_id,
                        discovered_hop=depth,
                        remaining_hops=next_remaining,
                        via_event_id=event.event_id,
                        source=str(row_source.get(id(row), "supplement")),
                        direction=parent.direction,
                        risk_bucket=int(row.get("next_risk_bucket") or -1),
                        anomaly_score=float(row.get("next_anomaly_score") or -1.0),
                    )
                seen_key = (next_node_id, parent.direction)
                if next_remaining > 0 and next_remaining > seen_best_remaining.get(seen_key, -1):
                    seen_best_remaining[seen_key] = next_remaining
                    next_frontier.append(
                        CprFrontierState(
                            key=f"supplement:{depth}:{parent.direction}:{parent.key}:{next_node_id}:{event.event_id}",
                            node_id=next_node_id,
                            direction=parent.direction,
                            mode="both",
                            path_ids=(*parent.path_ids, next_node_id),
                            remaining_hops=next_remaining,
                            risk_bucket=int(row.get("next_risk_bucket") or -1),
                            anomaly_score=float(row.get("next_anomaly_score") or -1.0),
                        )
                    )
                if len(graph.events) >= self.config.max_total_events:
                    graph.truncated = True
                    break
            graph.per_hop.append(
                {
                    "phase": "cpr_heatmap_supplement",
                    "hop": depth,
                    "frontier_in": len(active),
                    "rows_seen": len(rows),
                    "events_added": depth_added,
                    "skipped": depth_skipped,
                    "duplicates": depth_duplicates,
                    "frontier_out": len(next_frontier),
                }
            )
            frontier = next_frontier
            if graph.truncated:
                break

        graph.metadata["cpr_heatmap_supplement"] = stats.to_dict()
        return graph

    def _initial_frontier(self, alert_event: DependencyEvent) -> list[CprFrontierState]:
        seeds = (
            ("backward", alert_event.flow_src_id),
            ("forward", alert_event.flow_dst_id),
        )
        seed_ids = tuple(dict.fromkeys(node_id for _direction, node_id in seeds))
        node_info = self.client.lookup_cpr_nodes(seed_ids)
        states: list[CprFrontierState] = []
        for index, (direction, node_id) in enumerate(seeds):
            info = node_info.get(node_id)
            mode = "heat" if self.use_heat_first and info and info.in_heat else "normal"
            states.append(
                CprFrontierState(
                    key=f"seed:{direction}:{index}:{node_id}",
                    node_id=node_id,
                    direction=direction,
                    mode=mode,
                    path_ids=(node_id,),
                    remaining_hops=self.config.max_hops,
                    risk_bucket=info.risk_bucket if info else -1,
                    anomaly_score=info.anomaly_score if info else -1.0,
                )
            )
        return states

    def _query_frontier(
        self,
        frontier: list[CprFrontierState],
        *,
        relation_mode: str,
        start_ns: int,
        end_ns: int,
        stats: CprExpansionStats,
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for batch in _batches(frontier, self.config.batch_size):
            if relation_mode == "heat":
                stats.heat_queries += 1
            else:
                stats.normal_queries += 1
            batch_rows = self.client.iter_cpr_frontier_events(
                frontier=[state.as_query_param() for state in batch],
                relation_mode=relation_mode,
                start_ns=start_ns,
                end_ns=end_ns,
                include_ops=self.config.include_ops or None,
                row_limit=self.config.max_events_per_hop,
            )
            if len(batch_rows) >= self.config.max_events_per_hop:
                stats.row_limit_hits += 1
            rows.extend(batch_rows)
        return rows

    def _consume_rows(
        self,
        *,
        graph: DependencyGraph,
        rows: list[dict[str, Any]],
        row_source: dict[int, str],
        state_by_key: dict[str, CprFrontierState],
        seen_events: set[str],
        seen_frontier_modes: set[tuple[str, str, str]],
        stats: CprExpansionStats,
        heatmap_best_remaining: dict[str, int],
        hop: int,
    ) -> dict[str, Any]:
        added = 0
        skipped = 0
        duplicates = 0
        next_frontier: list[CprFrontierState] = []
        for row in rows:
            parent = state_by_key.get(str(row.get("frontier_key")))
            if parent is None:
                skipped += 1
                continue
            event = normalize_event(row, self.normalizer)
            if event is None:
                skipped += 1
                graph.skipped_events += 1
                continue
            next_node_id = directional_neighbor(event, {parent.node_id}, parent.direction)
            if next_node_id is None:
                skipped += 1
                continue
            if str(row.get("next_node_id")) != next_node_id:
                skipped += 1
                continue
            if next_node_id in parent.path_ids:
                skipped += 1
                continue
            if event.event_id in seen_events:
                duplicates += 1
                graph.duplicate_events += 1
                continue
            seen_events.add(event.event_id)
            graph.add_event(event)
            added += 1

            remaining_hops = self.config.max_hops - hop
            if self.config.max_nodes > 0 and len(graph.entities) >= self.config.max_nodes:
                graph.truncated = True
                break
            node_in_heat = bool(row.get("next_node_in_heat"))
            if node_in_heat:
                self._record_heatmap_node(
                    stats.heatmap_nodes,
                    heatmap_best_remaining,
                    node_id=next_node_id,
                    discovered_hop=hop,
                    remaining_hops=remaining_hops,
                    via_event_id=event.event_id,
                    source=str(row_source.get(id(row), "unknown")),
                    direction=parent.direction,
                    risk_bucket=int(row.get("next_risk_bucket") or -1),
                    anomaly_score=float(row.get("next_anomaly_score") or -1.0),
                )

            next_mode = self._next_mode(parent.mode, node_in_heat, stats)
            state_key = (next_node_id, parent.direction, next_mode)
            if remaining_hops > 0 and state_key not in seen_frontier_modes:
                seen_frontier_modes.add(state_key)
                next_frontier.append(
                    CprFrontierState(
                        key=f"{hop}:{parent.direction}:{parent.key}:{next_node_id}:{event.event_id}",
                        node_id=next_node_id,
                        direction=parent.direction,
                        mode=next_mode,
                        path_ids=(*parent.path_ids, next_node_id),
                        remaining_hops=remaining_hops,
                        risk_bucket=int(row.get("next_risk_bucket") or -1),
                        anomaly_score=float(row.get("next_anomaly_score") or -1.0),
                    )
                )
            if len(graph.events) >= self.config.max_total_events:
                graph.truncated = True
                break
            if added + duplicates + skipped >= self.config.max_events_per_hop:
                graph.truncated = True
                break
        return {
            "added": added,
            "skipped": skipped,
            "duplicates": duplicates,
            "next_frontier": next_frontier,
        }

    def _next_mode(self, parent_mode: str, node_in_heat: bool, stats: CprExpansionStats) -> str:
        if not self.use_heat_first:
            return "normal"
        if parent_mode == "normal" and node_in_heat:
            stats.switched_to_heat += 1
            return "heat"
        if parent_mode == "heat" and not node_in_heat:
            stats.switched_to_normal += 1
            return "normal"
        return parent_mode

    @staticmethod
    def _record_heatmap_node(
        records: list[dict[str, Any]],
        best_remaining: dict[tuple[str, str], int],
        *,
        node_id: str,
        discovered_hop: int,
        remaining_hops: int,
        via_event_id: str,
        source: str,
        direction: str,
        risk_bucket: int,
        anomaly_score: float,
    ) -> None:
        node_id = str(node_id)
        direction = str(direction)
        remaining_hops = int(remaining_hops)
        key = (node_id, direction)
        if remaining_hops < best_remaining.get(key, -1):
            return
        best_remaining[key] = remaining_hops
        records.append(
            {
                "node_id": node_id,
                "discovered_hop": int(discovered_hop),
                "remaining_hops": remaining_hops,
                "via_event_id": str(via_event_id),
                "source": str(source),
                "direction": str(direction),
                "risk_bucket": int(risk_bucket),
                "anomaly_score": float(anomaly_score),
            }
        )

    @staticmethod
    def _frontier_sort_key(state: CprFrontierState) -> tuple[int, int, float, int, str]:
        mode_rank = 0 if state.mode == "heat" else 1
        return (mode_rank, -state.risk_bucket, -state.anomaly_score, -state.remaining_hops, state.node_id)
