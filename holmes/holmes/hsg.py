from __future__ import annotations

from collections import defaultdict, deque

from .models import HSG, HSGEdge, TTPMatch


class HSGBuilder:
    def __init__(self, hsg_id: str) -> None:
        self.hsg = HSG(hsg_id=hsg_id)

    def add_match(self, match: TTPMatch) -> None:
        self.hsg.add_match(match)
        for evidence in match.prerequisite_evidence:
            self.hsg.add_edge(
                HSGEdge(
                    src_match_id=evidence.match_id,
                    dst_match_id=match.match_id,
                    reason=f"prerequisite:{evidence.stage}",
                    path_factor=evidence.path_factor,
                )
            )


def connected_components(hsg: HSG) -> list[tuple[tuple[str, ...], tuple[HSGEdge, ...]]]:
    if not hsg.matches:
        return []
    adjacency: dict[str, set[str]] = defaultdict(set)
    edges_by_match: dict[str, list[HSGEdge]] = defaultdict(list)
    for edge in hsg.edges:
        adjacency[edge.src_match_id].add(edge.dst_match_id)
        adjacency[edge.dst_match_id].add(edge.src_match_id)
        edges_by_match[edge.src_match_id].append(edge)
        edges_by_match[edge.dst_match_id].append(edge)
    for match_id in hsg.matches:
        adjacency.setdefault(match_id, set())

    seen: set[str] = set()
    components: list[tuple[tuple[str, ...], tuple[HSGEdge, ...]]] = []
    for start in sorted(hsg.matches):
        if start in seen:
            continue
        queue = deque([start])
        seen.add(start)
        match_ids: set[str] = set()
        while queue:
            current = queue.popleft()
            match_ids.add(current)
            for nxt in adjacency[current]:
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        edge_set = {
            (edge.src_match_id, edge.dst_match_id, edge.reason, edge.path_factor): edge
            for match_id in match_ids
            for edge in edges_by_match.get(match_id, ())
            if edge.src_match_id in match_ids and edge.dst_match_id in match_ids
        }
        components.append((tuple(sorted(match_ids)), tuple(edge_set.values())))
    components.sort(key=lambda item: (-len(item[0]), item[0]))
    return components

