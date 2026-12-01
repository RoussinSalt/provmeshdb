from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


STAGE_ORDER = (
    "Initial Compromise",
    "Establish Foothold",
    "Privilege Escalation",
    "Internal Recon",
    "Move Laterally",
    "Complete Mission",
    "Cleanup Tracks",
)

SEVERITY_VALUE = {
    "L": 2.0,
    "M": 6.0,
    "H": 8.0,
    "C": 10.0,
}

STAGE_WEIGHTS = {stage: (10.0 + idx) / 10.0 for idx, stage in enumerate(STAGE_ORDER, start=1)}


@dataclass(frozen=True)
class NodeRecord:
    index_id: str
    node_type: str
    labels: tuple[str, ...] = ()
    path: str | None = None
    cmd: str | None = None
    src_addr: str | None = None
    src_port: str | int | None = None
    dst_addr: str | None = None
    dst_port: str | int | None = None
    hash_id: str | None = None
    node_uuid: str | None = None
    heatmap: bool | None = None
    risk_bucket: str | int | None = None

    @property
    def normalized_type(self) -> str:
        raw = (self.node_type or "").lower()
        if "subject" in raw or "process" in raw:
            return "subject"
        if "file" in raw:
            return "file"
        if "netflow" in raw or "network" in raw or "socket" in raw:
            return "netflow"
        labels = {label.lower() for label in self.labels}
        if "subject" in labels:
            return "subject"
        if "file" in labels:
            return "file"
        if "netflow" in labels:
            return "netflow"
        return raw or "unknown"

    @property
    def label(self) -> str:
        return self.path or self.cmd or self.dst_addr or self.src_addr or self.node_uuid or self.index_id

    def as_dict(self) -> dict[str, Any]:
        return {
            "index_id": self.index_id,
            "node_type": self.node_type,
            "labels": list(self.labels),
            "path": self.path,
            "cmd": self.cmd,
            "src_addr": self.src_addr,
            "src_port": self.src_port,
            "dst_addr": self.dst_addr,
            "dst_port": self.dst_port,
            "hash_id": self.hash_id,
            "node_uuid": self.node_uuid,
            "heatmap": self.heatmap,
            "risk_bucket": self.risk_bucket,
            "normalized_type": self.normalized_type,
            "label": self.label,
        }


@dataclass(frozen=True)
class EventRecord:
    event_id: str
    operation: str
    timestamp_rec: int
    src: NodeRecord
    dst: NodeRecord
    event_uuid: str | None = None
    rel_type: str = "EVENT"
    cpr_count: int | None = None
    mints: int | None = None
    maxts: int | None = None
    is_heatmap_edge: bool = False

    def endpoints(self) -> tuple[NodeRecord, NodeRecord]:
        return self.src, self.dst

    def as_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_uuid": self.event_uuid,
            "operation": self.operation,
            "timestamp_rec": self.timestamp_rec,
            "rel_type": self.rel_type,
            "cpr_count": self.cpr_count,
            "mints": self.mints,
            "maxts": self.maxts,
            "is_heatmap_edge": self.is_heatmap_edge,
            "src": self.src.as_dict(),
            "dst": self.dst.as_dict(),
        }


@dataclass(frozen=True)
class FlowEdge:
    src_id: str
    dst_id: str
    operation: str
    reason: str


@dataclass(frozen=True)
class TTPRule:
    name: str
    stage: str
    event_family: str
    operations: tuple[str, ...]
    severity: str
    selectors: dict[str, Any] = field(default_factory=dict)
    prerequisites: tuple[str, ...] = ()
    enabled: bool = True


@dataclass(frozen=True)
class PrerequisiteEvidence:
    match_id: str
    stage: str
    path_factor: int
    entity_id: str
    last_event_id: str
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "match_id": self.match_id,
            "stage": self.stage,
            "path_factor": self.path_factor,
            "entity_id": self.entity_id,
            "last_event_id": self.last_event_id,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class TTPMatch:
    match_id: str
    rule_name: str
    stage: str
    severity: str
    event: EventRecord
    entities: dict[str, str]
    prerequisite_evidence: tuple[PrerequisiteEvidence, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "match_id": self.match_id,
            "rule_name": self.rule_name,
            "stage": self.stage,
            "severity": self.severity,
            "event_id": self.event.event_id,
            "timestamp_rec": self.event.timestamp_rec,
            "operation": self.event.operation,
            "entities": dict(self.entities),
            "prerequisite_evidence": [item.as_dict() for item in self.prerequisite_evidence],
        }


@dataclass(frozen=True)
class HSGEdge:
    src_match_id: str
    dst_match_id: str
    reason: str
    path_factor: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "src_match_id": self.src_match_id,
            "dst_match_id": self.dst_match_id,
            "reason": self.reason,
            "path_factor": self.path_factor,
        }


@dataclass
class HSG:
    hsg_id: str
    matches: dict[str, TTPMatch] = field(default_factory=dict)
    edges: list[HSGEdge] = field(default_factory=list)

    def add_match(self, match: TTPMatch) -> None:
        self.matches[match.match_id] = match

    def add_edge(self, edge: HSGEdge) -> None:
        self.edges.append(edge)

    def as_dict(self) -> dict[str, Any]:
        return {
            "hsg_id": self.hsg_id,
            "matches": [match.as_dict() for match in self.matches.values()],
            "edges": [edge.as_dict() for edge in self.edges],
        }


@dataclass(frozen=True)
class Alert:
    hsg_id: str
    component_id: str
    score: float
    threshold: float
    threat_tuple: tuple[float, ...]
    match_ids: tuple[str, ...]
    edge_count: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "hsg_id": self.hsg_id,
            "component_id": self.component_id,
            "score": self.score,
            "threshold": self.threshold,
            "threat_tuple": list(self.threat_tuple),
            "match_ids": list(self.match_ids),
            "edge_count": self.edge_count,
        }


@dataclass(frozen=True)
class Candidate:
    candidate_id: str
    kind: str
    event: EventRecord
    seed_entity_ids: tuple[str, ...]
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "kind": self.kind,
            "event_id": self.event.event_id,
            "timestamp_rec": self.event.timestamp_rec,
            "seed_entity_ids": list(self.seed_entity_ids),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class DetectionResult:
    hsg: HSG
    alerts: tuple[Alert, ...]
    event_count: int
    match_count: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "hsg": self.hsg.as_dict(),
            "alerts": [alert.as_dict() for alert in self.alerts],
            "event_count": self.event_count,
            "match_count": self.match_count,
        }
