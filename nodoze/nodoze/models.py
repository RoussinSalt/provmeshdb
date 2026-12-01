from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Entity:
    index_id: str
    node_type: str
    path: str | None = None
    cmd: str | None = None
    src_addr: str | None = None
    src_port: str | int | None = None
    dst_addr: str | None = None
    dst_port: str | int | None = None
    anomaly_score: float | None = None
    predicted_anomalous: bool | None = None
    ground_truth_malicious: bool | None = None
    node_uuid: str | None = None
    hash_id: str | None = None

    @property
    def type_key(self) -> str:
        return (self.node_type or "").lower()

    @property
    def display(self) -> str:
        if self.cmd:
            return self.cmd
        if self.path:
            return self.path
        if self.src_addr or self.dst_addr:
            return f"{self.src_addr}:{self.src_port}->{self.dst_addr}:{self.dst_port}"
        return self.node_uuid or self.hash_id or self.index_id


@dataclass(frozen=True)
class DependencyEvent:
    event_id: str
    event_uuid: str | None
    timestamp_rec: int
    operation: str
    rel: str
    actor_id: str
    object_id: str
    flow_src_id: str
    flow_dst_id: str
    stored_src_id: str
    stored_dst_id: str
    actor_key: str
    object_key: str
    flow_src_key: str
    flow_dst_key: str
    src_anomaly_score: float | None
    dst_anomaly_score: float | None
    edge_score: float
    stored_src: Entity
    stored_dst: Entity

    @property
    def endpoints(self) -> tuple[str, str]:
        return self.flow_src_id, self.flow_dst_id


@dataclass
class DependencyGraph:
    alert_event_id: str
    entities: dict[str, Entity] = field(default_factory=dict)
    events: dict[str, DependencyEvent] = field(default_factory=dict)
    outgoing: dict[str, list[str]] = field(default_factory=dict)
    incoming: dict[str, list[str]] = field(default_factory=dict)
    skipped_events: int = 0
    duplicate_events: int = 0
    truncated: bool = False
    hop_count: int = 0
    per_hop: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add_event(self, event: DependencyEvent) -> bool:
        self.entities[event.stored_src.index_id] = event.stored_src
        self.entities[event.stored_dst.index_id] = event.stored_dst
        if event.event_id in self.events:
            self.duplicate_events += 1
            return False
        self.events[event.event_id] = event
        self.outgoing.setdefault(event.flow_src_id, []).append(event.event_id)
        self.incoming.setdefault(event.flow_dst_id, []).append(event.event_id)
        self.outgoing.setdefault(event.flow_dst_id, self.outgoing.get(event.flow_dst_id, []))
        self.incoming.setdefault(event.flow_src_id, self.incoming.get(event.flow_src_id, []))
        return True


@dataclass(frozen=True)
class DependencyPath:
    event_ids: tuple[str, ...]


@dataclass(frozen=True)
class PathScore:
    path_id: str
    event_ids: tuple[str, ...]
    raw_score: float
    normalized_score: float
    max_edge_score: float
    mean_edge_score: float
    sum_edge_score: float
    length: int


@dataclass(frozen=True)
class ScoreStats:
    scored_nodes: int
    score_min: float
    score_max: float
    raw_min: float | None = None
    raw_max: float | None = None
    quantile: float | None = None
    quantile_value: float | None = None


@dataclass(frozen=True)
class RunResult:
    alert_event: DependencyEvent
    score_stats: ScoreStats
    graph: DependencyGraph
    path_scores: tuple[PathScore, ...]
    selected_path_ids: tuple[str, ...]
    alert_score: float
    metadata: dict[str, Any]
