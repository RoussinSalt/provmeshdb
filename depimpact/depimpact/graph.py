from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .models import MergedEdge


@dataclass
class WeightedGraph:
    edges: list[MergedEdge]
    nodes: set[int] = field(init=False)
    outgoing: dict[int, list[MergedEdge]] = field(init=False)
    incoming: dict[int, list[MergedEdge]] = field(init=False)

    def __post_init__(self) -> None:
        nodes: set[int] = set()
        outgoing: dict[int, list[MergedEdge]] = defaultdict(list)
        incoming: dict[int, list[MergedEdge]] = defaultdict(list)
        for edge in self.edges:
            nodes.add(edge.causal_src)
            nodes.add(edge.causal_dst)
            outgoing[edge.causal_src].append(edge)
            incoming[edge.causal_dst].append(edge)
        self.nodes = nodes
        self.outgoing = dict(outgoing)
        self.incoming = dict(incoming)

    def indegree(self, node: int) -> int:
        return len(self.incoming.get(node, []))

    def outdegree(self, node: int) -> int:
        return len(self.outgoing.get(node, []))

    def raw_event_ids(self) -> set[str]:
        output: set[str] = set()
        for edge in self.edges:
            output.update(edge.raw_event_ids)
        return output

    def entry_start_times(self) -> dict[int, int]:
        start_times: dict[int, int] = {}
        for edge in self.edges:
            old = start_times.get(edge.causal_src)
            if old is None or edge.start_ts < old:
                start_times[edge.causal_src] = edge.start_ts - 1
        return start_times
