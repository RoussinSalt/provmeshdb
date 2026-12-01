from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Iterable

from .flow import flow_edges
from .models import Candidate, EventRecord
from .neo4j_client import Neo4jClient
from .selectors import SelectorEngine, first_endpoint_by_type


ProgressCallback = Callable[[str], None]


@dataclass(frozen=True)
class LocalExpansion:
    candidate: Candidate
    events: tuple[EventRecord, ...]
    visited_entity_ids: tuple[str, ...]
    hop_count: int
    truncated: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "candidate": self.candidate.as_dict(),
            "event_count": len(self.events),
            "visited_entity_count": len(self.visited_entity_ids),
            "visited_entity_ids": list(self.visited_entity_ids),
            "hop_count": self.hop_count,
            "truncated": self.truncated,
        }


class CandidateExtractor:
    def __init__(self, *, client: Neo4jClient, path_sets: dict[str, Any]) -> None:
        self.client = client
        self.selectors = SelectorEngine(path_sets)

    def extract(
        self,
        *,
        kinds: Iterable[str],
        start_ns: int,
        end_ns: int,
        limit_per_kind: int,
        max_candidates: int,
    ) -> tuple[Candidate, ...]:
        output: list[Candidate] = []
        seen: set[tuple[str, str]] = set()
        for kind in kinds:
            for event in self.client.fetch_candidate_events(
                kind=kind,
                start_ns=start_ns,
                end_ns=end_ns,
                limit=limit_per_kind,
            ):
                candidate = self._candidate_from_event(kind, event)
                if candidate is None:
                    continue
                key = (candidate.kind, candidate.event.event_id)
                if key in seen:
                    continue
                seen.add(key)
                output.append(candidate)
                if len(output) >= max_candidates:
                    return tuple(output)
        output.sort(key=lambda item: (item.event.timestamp_rec, item.kind, item.event.event_id))
        return tuple(output)

    def _candidate_from_event(self, kind: str, event: EventRecord) -> Candidate | None:
        if kind == "external_receive":
            netflow = first_endpoint_by_type(event, "netflow")
            if not self.selectors.net_trust_matches(netflow, "untrusted"):
                return None
            return self._make_candidate(kind, event, "untrusted network receive")

        if kind == "outbound_external":
            netflow = first_endpoint_by_type(event, "netflow")
            if not self.selectors.net_trust_matches(netflow, "untrusted"):
                return None
            return self._make_candidate(kind, event, "outbound communication to untrusted network")

        if kind == "untrusted_exec":
            if not any(self.selectors.node_in_path_set(node, "untrusted_file_locations") for node in event.endpoints()):
                return None
            return self._make_candidate(kind, event, "execution involving untrusted path")

        if kind == "sensitive_read":
            file_node = first_endpoint_by_type(event, "file")
            if not self.selectors.node_in_path_set(file_node, "sensitive_files"):
                return None
            return self._make_candidate(kind, event, "read involving sensitive file")

        if kind == "cleanup_delete":
            file_node = first_endpoint_by_type(event, "file")
            if not (
                self.selectors.node_in_path_set(file_node, "log_files")
                or self.selectors.node_in_path_set(file_node, "temp_or_sensitive_files")
            ):
                return None
            return self._make_candidate(kind, event, "delete or rename involving cleanup path")

        raise ValueError(f"Unknown candidate kind: {kind}")

    @staticmethod
    def _make_candidate(kind: str, event: EventRecord, reason: str) -> Candidate:
        seed_ids = tuple(dict.fromkeys((event.src.index_id, event.dst.index_id)))
        return Candidate(
            candidate_id=f"{kind}_{event.event_id}",
            kind=kind,
            event=event,
            seed_entity_ids=seed_ids,
            reason=reason,
        )


class LocalExpander:
    def __init__(self, *, client: Neo4jClient) -> None:
        self.client = client

    def expand(
        self,
        candidate: Candidate,
        *,
        lookback_minutes: int,
        lookahead_minutes: int,
        max_hops: int,
        max_events_per_hop: int,
        max_total_events: int,
        max_nodes: int,
        direction: str,
        operations: Iterable[str] = (),
        progress: ProgressCallback | None = None,
    ) -> LocalExpansion:
        start_ns = candidate.event.timestamp_rec - int(lookback_minutes) * 60 * 1_000_000_000
        end_ns = candidate.event.timestamp_rec + int(lookahead_minutes) * 60 * 1_000_000_000
        return self.expand_absolute(
            candidate,
            start_ns=start_ns,
            end_ns=end_ns,
            max_hops=max_hops,
            max_events_per_hop=max_events_per_hop,
            max_total_events=max_total_events,
            max_nodes=max_nodes,
            direction=direction,
            operations=operations,
            progress=progress,
        )

    def expand_absolute(
        self,
        candidate: Candidate,
        *,
        start_ns: int,
        end_ns: int,
        max_hops: int,
        max_events_per_hop: int,
        max_total_events: int,
        max_nodes: int,
        direction: str,
        operations: Iterable[str] = (),
        progress: ProgressCallback | None = None,
    ) -> LocalExpansion:
        expansion_start = time.perf_counter()
        node_heatmap = {
            candidate.event.src.index_id: bool(candidate.event.src.heatmap),
            candidate.event.dst.index_id: bool(candidate.event.dst.heatmap),
        }
        use_heatmap_priority = self._use_heatmap_priority()
        frontier = self._frontier_order(candidate.seed_entity_ids, node_heatmap, use_heatmap_priority)
        visited = set(candidate.seed_entity_ids)
        events_by_id: dict[str, EventRecord] = {candidate.event.event_id: candidate.event}
        truncated = False
        hop_count = 0
        _emit_progress(
            progress,
            "expand_start "
            f"candidate={candidate.candidate_id} window={start_ns}..{end_ns} "
            f"max_hops={max_hops} query_limit={max_events_per_hop} "
            f"max_nodes={max_nodes} max_total_events={max_total_events} direction={direction}",
        )

        for hop in range(max_hops):
            if not frontier:
                _emit_progress(progress, f"expand_stop reason=empty_frontier hop={hop}")
                break
            hop_count = hop + 1
            frontier_set = set(frontier)
            heatmap_frontier = sum(1 for entity_id in frontier if node_heatmap.get(entity_id, False))
            _emit_progress(
                progress,
                f"hop={hop_count} query_start frontier={len(frontier)} "
                f"heatmap_frontier={heatmap_frontier} visited={len(visited)} events={len(events_by_id)}",
            )
            query_start = time.perf_counter()
            rows = self.client.fetch_incident_events(
                frontier_ids=frontier,
                start_ns=start_ns,
                end_ns=end_ns,
                limit=max_events_per_hop,
                operations=operations,
            )
            query_sec = time.perf_counter() - query_start
            _emit_progress(
                progress,
                f"hop={hop_count} query_done rows={len(rows)} sec={query_sec:.3f} "
                f"hit_query_limit={len(rows) >= max_events_per_hop}",
            )
            if len(rows) >= max_events_per_hop:
                truncated = True
            next_frontier: set[str] = set()
            discovered_nodes: set[str] = set()
            accepted_before = len(events_by_id)
            visited_before = len(visited)
            process_start = time.perf_counter()
            for event in rows:
                node_heatmap[event.src.index_id] = bool(event.src.heatmap)
                node_heatmap[event.dst.index_id] = bool(event.dst.heatmap)
                flows = flow_edges(event)
                if not flows:
                    continue
                if not self._event_reaches_frontier(flows, frontier_set, next_frontier, direction):
                    continue
                events_by_id.setdefault(event.event_id, event)
                discovered_nodes.add(event.src.index_id)
                discovered_nodes.add(event.dst.index_id)
                if len(events_by_id) >= max_total_events:
                    visited.update(discovered_nodes)
                    truncated = True
                    _emit_progress(
                        progress,
                        f"hop={hop_count} truncated reason=max_total_events "
                        f"events={len(events_by_id)} visited={len(visited)}",
                    )
                    return self._result(candidate, events_by_id, visited, hop_count, truncated)
                if len(visited | discovered_nodes | next_frontier) >= max_nodes:
                    visited.update(discovered_nodes)
                    visited.update(next_frontier)
                    truncated = True
                    _emit_progress(
                        progress,
                        f"hop={hop_count} truncated reason=max_nodes "
                        f"events={len(events_by_id)} visited={len(visited)}",
                    )
                    return self._result(candidate, events_by_id, visited, hop_count, truncated)
            next_frontier.difference_update(visited)
            visited.update(discovered_nodes)
            visited.update(next_frontier)
            process_sec = time.perf_counter() - process_start
            _emit_progress(
                progress,
                f"hop={hop_count} process_done accepted={len(events_by_id) - accepted_before} "
                f"new_visited={len(visited) - visited_before} next_frontier={len(next_frontier)} "
                f"visited={len(visited)} events={len(events_by_id)} sec={process_sec:.3f}",
            )
            if len(visited) >= max_nodes:
                truncated = True
                _emit_progress(progress, f"hop={hop_count} truncated reason=max_nodes visited={len(visited)}")
                break
            frontier = self._frontier_order(next_frontier, node_heatmap, use_heatmap_priority)
        _emit_progress(
            progress,
            f"expand_done hops={hop_count} events={len(events_by_id)} "
            f"visited={len(visited)} truncated={truncated} sec={time.perf_counter() - expansion_start:.3f}",
        )
        return self._result(candidate, events_by_id, visited, hop_count, truncated)

    @staticmethod
    def _event_reaches_frontier(
        flows: tuple,
        frontier: set[str],
        next_frontier: set[str],
        direction: str,
    ) -> bool:
        matched = False
        for flow in flows:
            if direction in {"forward", "both"} and flow.src_id in frontier:
                next_frontier.add(flow.dst_id)
                matched = True
            if direction in {"backward", "both"} and flow.dst_id in frontier:
                next_frontier.add(flow.src_id)
                matched = True
        return matched

    @staticmethod
    def _result(
        candidate: Candidate,
        events_by_id: dict[str, EventRecord],
        visited: set[str],
        hop_count: int,
        truncated: bool,
    ) -> LocalExpansion:
        events = tuple(sorted(events_by_id.values(), key=lambda item: (item.timestamp_rec, item.event_id)))
        return LocalExpansion(
            candidate=candidate,
            events=events,
            visited_entity_ids=tuple(sorted(visited)),
            hop_count=hop_count,
            truncated=truncated,
        )

    @staticmethod
    def _prioritized_frontier(entity_ids: Iterable[str], node_heatmap: dict[str, bool]) -> list[str]:
        unique = list(dict.fromkeys(str(item) for item in entity_ids))
        return sorted(unique, key=lambda item: (not node_heatmap.get(item, False), _index_sort_key(item)))

    @staticmethod
    def _plain_frontier(entity_ids: Iterable[str]) -> list[str]:
        unique = list(dict.fromkeys(str(item) for item in entity_ids))
        return sorted(unique, key=_index_sort_key)

    @staticmethod
    def _frontier_order(entity_ids: Iterable[str], node_heatmap: dict[str, bool], use_heatmap_priority: bool) -> list[str]:
        if use_heatmap_priority:
            return LocalExpander._prioritized_frontier(entity_ids, node_heatmap)
        return LocalExpander._plain_frontier(entity_ids)

    def _use_heatmap_priority(self) -> bool:
        checker = getattr(self.client, "heatmap_priority_enabled", None)
        if checker is None:
            return False
        return bool(checker())


def _index_sort_key(value: str) -> tuple[int, int | str]:
    try:
        return (0, int(value))
    except ValueError:
        return (1, value)


def _emit_progress(progress: ProgressCallback | None, message: str) -> None:
    if progress is not None:
        progress(message)
