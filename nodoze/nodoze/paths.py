from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .models import DependencyEvent, DependencyGraph, DependencyPath


@dataclass(frozen=True)
class PathConfig:
    max_path_length: int
    max_backward_paths: int
    max_forward_paths: int
    max_combined_paths: int
    avoid_repeated_entities: bool = True


class PathEnumerator:
    def __init__(self, *, config: PathConfig) -> None:
        self.config = config

    def enumerate(self, graph: DependencyGraph, alert_event: DependencyEvent) -> tuple[DependencyPath, ...]:
        max_side_depth = max(0, self.config.max_path_length - 1)
        seen_entities = {alert_event.flow_src_id, alert_event.flow_dst_id}
        backward = self._dfs_backward(
            graph,
            alert_event.flow_src_id,
            max_side_depth,
            seen_events={alert_event.event_id},
            seen_entities=set(seen_entities),
            cap=self.config.max_backward_paths,
        )
        forward = self._dfs_forward(
            graph,
            alert_event.flow_dst_id,
            max_side_depth,
            seen_events={alert_event.event_id},
            seen_entities=set(seen_entities),
            cap=self.config.max_forward_paths,
        )

        paths: list[DependencyPath] = []
        for left in backward:
            for right in forward:
                event_ids = left + (alert_event.event_id,) + right
                if len(event_ids) > self.config.max_path_length:
                    continue
                if len(set(event_ids)) != len(event_ids):
                    continue
                paths.append(DependencyPath(event_ids=event_ids))
                if len(paths) >= self.config.max_combined_paths:
                    return tuple(paths)
        return tuple(paths)

    def _dfs_backward(
        self,
        graph: DependencyGraph,
        node_id: str,
        remaining: int,
        *,
        seen_events: set[str],
        seen_entities: set[str],
        cap: int,
    ) -> list[tuple[str, ...]]:
        results: list[tuple[str, ...]] = [()]
        if remaining <= 0 or len(results) >= cap:
            return results
        for event_id in self._candidate_events(graph, graph.incoming.get(node_id, ())):
            if event_id in seen_events:
                continue
            event = graph.events[event_id]
            prev_node = event.flow_src_id
            if self.config.avoid_repeated_entities and prev_node in seen_entities:
                continue
            suffixes = self._dfs_backward(
                graph,
                prev_node,
                remaining - 1,
                seen_events=seen_events | {event_id},
                seen_entities=seen_entities | {prev_node},
                cap=cap,
            )
            for suffix in suffixes:
                results.append(suffix + (event_id,))
                if len(results) >= cap:
                    return results
        return results

    def _dfs_forward(
        self,
        graph: DependencyGraph,
        node_id: str,
        remaining: int,
        *,
        seen_events: set[str],
        seen_entities: set[str],
        cap: int,
    ) -> list[tuple[str, ...]]:
        results: list[tuple[str, ...]] = [()]
        if remaining <= 0 or len(results) >= cap:
            return results
        for event_id in self._candidate_events(graph, graph.outgoing.get(node_id, ())):
            if event_id in seen_events:
                continue
            event = graph.events[event_id]
            next_node = event.flow_dst_id
            if self.config.avoid_repeated_entities and next_node in seen_entities:
                continue
            suffixes = self._dfs_forward(
                graph,
                next_node,
                remaining - 1,
                seen_events=seen_events | {event_id},
                seen_entities=seen_entities | {next_node},
                cap=cap,
            )
            for suffix in suffixes:
                results.append((event_id,) + suffix)
                if len(results) >= cap:
                    return results
        return results

    @staticmethod
    def _candidate_events(graph: DependencyGraph, event_ids: tuple[str, ...] | list[str]) -> list[str]:
        return sorted(
            (event_id for event_id in event_ids if event_id in graph.events),
            key=lambda event_id: (
                -graph.events[event_id].edge_score,
                graph.events[event_id].timestamp_rec,
                graph.events[event_id].event_id,
            ),
        )


def path_config_from_dict(config: dict[str, Any]) -> PathConfig:
    paths = config.get("paths", {})
    return PathConfig(
        max_path_length=int(paths.get("max_path_length", 5)),
        max_backward_paths=int(paths.get("max_backward_paths", 2000)),
        max_forward_paths=int(paths.get("max_forward_paths", 2000)),
        max_combined_paths=int(paths.get("max_combined_paths", 5000)),
        avoid_repeated_entities=bool(paths.get("avoid_repeated_entities", True)),
    )
