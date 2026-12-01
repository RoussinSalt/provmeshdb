from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ExpansionState:
    node: int
    low_ts: int
    high_ts: int
    depth: int = 0


@dataclass(frozen=True)
class CausalEvent:
    event_id: str
    raw_src: int
    raw_dst: int
    causal_src: int
    causal_dst: int
    operation: str
    timestamp_rec: int
    event_uuid: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_uuid": self.event_uuid,
            "raw_src": self.raw_src,
            "raw_dst": self.raw_dst,
            "causal_src": self.causal_src,
            "causal_dst": self.causal_dst,
            "operation": self.operation,
            "timestamp_rec": self.timestamp_rec,
        }


@dataclass
class MergedEdge:
    edge_id: str
    causal_src: int
    causal_dst: int
    operation: str
    start_ts: int
    end_ts: int
    raw_event_ids: list[str]
    raw_count: int
    features: dict[str, float] = field(default_factory=dict)
    normalized_features: tuple[float, float, float] | None = None
    unnormalized_weight: float = 0.0
    weight: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "edge_id": self.edge_id,
            "causal_src": self.causal_src,
            "causal_dst": self.causal_dst,
            "operation": self.operation,
            "start_ts": self.start_ts,
            "end_ts": self.end_ts,
            "raw_count": self.raw_count,
            "raw_event_ids": self.raw_event_ids,
            "features": self.features,
            "normalized_features": list(self.normalized_features or ()),
            "unnormalized_weight": self.unnormalized_weight,
            "weight": self.weight,
        }


@dataclass
class NodeInfo:
    index_id: int
    labels: list[str] = field(default_factory=list)
    node_type: str | None = None
    path: str | None = None
    cmd: str | None = None
    src_addr: str | None = None
    src_port: int | None = None
    dst_addr: str | None = None
    dst_port: int | None = None
    anomaly_score: float | None = None
    predicted_anomalous: bool | None = None

    def kind(self) -> str:
        labels = set(self.labels)
        node_type = (self.node_type or "").lower()
        if "Netflow" in labels or "netflow" in node_type:
            return "network"
        if "Subject" in labels or "subject" in node_type or "process" in node_type:
            return "process"
        if "File" in labels or "file" in node_type:
            return "file"
        return "unknown"

    def as_dict(self) -> dict[str, Any]:
        return {
            "index_id": self.index_id,
            "labels": self.labels,
            "node_type": self.node_type,
            "path": self.path,
            "cmd": self.cmd,
            "src_addr": self.src_addr,
            "src_port": self.src_port,
            "dst_addr": self.dst_addr,
            "dst_port": self.dst_port,
            "anomaly_score": self.anomaly_score,
            "predicted_anomalous": self.predicted_anomalous,
            "kind": self.kind(),
        }


@dataclass
class DepImpactConfig:
    database: str = "theia-e5-with-score"
    node_label: str = "TheiaNode"
    rel_type: str = "EVENT"
    batch_size: int = 200
    query_limit: int = 100_000
    max_nodes: int = 100_000
    max_depth: int = 200
    min_split_ns: int = 1_000_000
    merge_threshold_ns: int = 10_000_000_000
    alpha: float = 1e-4
    temporal_epsilon_ns: int = 1
    lda_regularization: float = 1e-6
    kmeans_inits: int = 20
    kmeans_max_iter: int = 100
    random_seed: int = 1337
    impact_delta: float = 1e-13
    impact_max_iter: int = 10_000
    top_per_category: int = 3
    write_backward: bool = False
    write_forward: bool = False


@dataclass
class ExpansionStats:
    direction: str
    queries: int = 0
    rows: int = 0
    split_batches: int = 0
    split_time_ranges: int = 0
    truncated_ranges: int = 0
    deduped_edges: int = 0
    max_queue: int = 0
    stopped_reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "direction": self.direction,
            "queries": self.queries,
            "rows": self.rows,
            "split_batches": self.split_batches,
            "split_time_ranges": self.split_time_ranges,
            "truncated_ranges": self.truncated_ranges,
            "deduped_edges": self.deduped_edges,
            "max_queue": self.max_queue,
            "stopped_reason": self.stopped_reason,
        }
