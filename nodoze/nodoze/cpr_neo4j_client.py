from __future__ import annotations

import re
from dataclasses import dataclass
from math import ceil
from time import perf_counter
from typing import Any, Iterable

from .neo4j_client import NoDozeNeo4jClient


DEFAULT_CPR_BASES = (
    "READ",
    "WRITE",
    "OPEN",
    "RECVFROM",
    "RECVMSG",
    "SENDTO",
    "SENDMSG",
    "EXECUTE",
    "CLONE",
    "FORK",
    "MMAP_LOAD",
    "CONNECT",
    "ACCEPT",
    "CREATE_OBJECT",
    "RENAME",
    "LINK",
    "UNLINK",
    "TRUNCATE",
    "MODIFY_FILE_ATTRIBUTES",
    "CHANGE_PRINCIPAL",
    "MODIFY_PROCESS",
    "SIGNAL",
)

_SAFE_BASE = re.compile(r"^[A-Z][A-Z0-9_]*$")


@dataclass(frozen=True)
class CprNodeInfo:
    index_id: str
    in_heat: bool
    risk_bucket: int
    anomaly_score: float


class NoDozeCprSplitNeo4jClient(NoDozeNeo4jClient):
    """Neo4j accessors for the CPR split/compress optimized provenance graph."""

    def __init__(
        self,
        *args: Any,
        cpr_bases: Iterable[str] = DEFAULT_CPR_BASES,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.cpr_bases = tuple(dict.fromkeys(self._normalize_base(base) for base in cpr_bases))
        self._available_relationship_types: frozenset[str] | None = None
        self._available_cpr_relationship_types: frozenset[str] | None = None

    def refresh_cpr_relationship_types(self) -> tuple[str, ...]:
        cypher = """
        CALL db.relationshipTypes() YIELD relationshipType
        RETURN relationshipType
        ORDER BY relationshipType
        """
        started = perf_counter()
        with self.session() as session:
            rels = frozenset(str(row["relationshipType"]) for row in session.run(cypher))
        self._available_relationship_types = rels
        self._available_cpr_relationship_types = frozenset(rel for rel in rels if rel.endswith("_CPR"))
        self._record_timing("refresh_cpr_relationship_types", started, len(rels))
        return tuple(sorted(self._available_cpr_relationship_types))

    def lookup_cpr_nodes(self, entity_ids: Iterable[str | int]) -> dict[str, CprNodeInfo]:
        ids = [str(item) for item in dict.fromkeys(entity_ids)]
        if not ids:
            return {}
        cypher = f"""
        MATCH (n:`{self.node_label}`)
        WHERE n.index_id IN $entity_ids
        RETURN n.index_id AS index_id,
               'RiskHeatmapNode' IN labels(n) AS in_heat,
               coalesce(toInteger(n.riskBucket), -1) AS risk_bucket,
               coalesce(toFloat(n.anomaly_score), -1.0) AS anomaly_score
        """
        started = perf_counter()
        out: dict[str, CprNodeInfo] = {}
        with self.session() as session:
            for row in session.run(cypher, {"entity_ids": ids}):
                item = dict(row)
                node_id = str(item["index_id"])
                out[node_id] = CprNodeInfo(
                    index_id=node_id,
                    in_heat=bool(item["in_heat"]),
                    risk_bucket=int(item["risk_bucket"]),
                    anomaly_score=float(item["anomaly_score"]),
                )
        self._record_timing("lookup_cpr_nodes", started, len(out), extra={"frontier_size": len(ids)})
        return out

    def get_event_by_id(self, event_id: str | int) -> dict[str, Any] | None:
        candidate_values = self._event_id_candidates(event_id)
        for rel_type in self._lookup_relationship_types():
            for candidate_value in candidate_values:
                row = self._get_cpr_event_by_rel_type(
                    rel_type=rel_type,
                    where_clause="r._id = $event_id",
                    params={"event_id": candidate_value},
                    timing_name="get_cpr_event_by_id",
                )
                if row is not None:
                    return row
        return None

    def get_event_by_id_and_rel_type(self, event_id: str | int, rel_type: str) -> dict[str, Any] | None:
        rel_type = self._normalize_cpr_rel_type(rel_type)
        if self._available_cpr_relationship_types is not None and rel_type not in self._available_cpr_relationship_types:
            return None
        for candidate_value in self._event_id_candidates(event_id):
            row = self._get_cpr_event_by_rel_type(
                rel_type=rel_type,
                where_clause="r._id = $event_id",
                params={"event_id": candidate_value},
                timing_name="get_cpr_event_by_id_rel_type",
            )
            if row is not None:
                return row
        return None

    def get_event_by_id_and_operation(self, event_id: str | int, operation: str) -> dict[str, Any] | None:
        base = self._normalize_base(operation)
        for rel_type in (f"{base}_CPR", f"HM_{base}_CPR"):
            if self._available_cpr_relationship_types is not None and rel_type not in self._available_cpr_relationship_types:
                continue
            row = self.get_event_by_id_and_rel_type(event_id, rel_type)
            if row is not None:
                return row
        return None

    def get_event_by_uuid(self, event_uuid: str) -> dict[str, Any] | None:
        for rel_type in self._lookup_relationship_types():
            row = self._get_cpr_event_by_rel_type(
                rel_type=rel_type,
                where_clause="r.event_uuid = $event_uuid",
                params={"event_uuid": str(event_uuid)},
                timing_name="get_cpr_event_by_uuid",
            )
            if row is not None:
                return row
        return None

    def iter_cpr_frontier_events(
        self,
        *,
        frontier: list[dict[str, Any]],
        relation_mode: str,
        start_ns: int,
        end_ns: int,
        include_ops: Iterable[str] | None = None,
        row_limit: int = 5000,
    ) -> list[dict[str, Any]]:
        if not frontier:
            return []
        rel_pattern = self._relationship_pattern(include_ops=include_ops, heat=relation_mode == "heat")
        if rel_pattern is None:
            self._record_timing(
                "iter_cpr_frontier_events",
                perf_counter(),
                0,
                extra={"relation_mode": relation_mode, "frontier_size": len(frontier), "limit": int(row_limit)},
            )
            return []

        per_frontier_limit = max(1, ceil(max(1, int(row_limit)) / max(1, len(frontier))))
        cypher = f"""
        UNWIND $frontier AS f
        MATCH (cur:`{self.node_label}` {{index_id: f.id}})
        CALL (f, cur) {{
          MATCH (cur)-[r:{rel_pattern}]-(other:`{self.node_label}`)
          WITH f, cur, other, r, startNode(r) AS src, endNode(r) AS dst,
               replace(replace(type(r), 'HM_', ''), '_CPR', '') AS op,
               coalesce(r.mints, r.timestamp_rec, r.tsBucketStartNs) AS edge_min_ts,
               coalesce(r.maxts, r.timestamp_rec, r.tsBucketEndNs) AS edge_max_ts
          WHERE edge_max_ts >= $start_ns
            AND edge_min_ts <= $end_ns
          WITH f, other, r, src, dst, op, edge_min_ts, edge_max_ts,
               coalesce(toInteger(other.riskBucket), -1) AS next_risk_bucket,
               coalesce(toFloat(other.anomaly_score), -1.0) AS next_anomaly_score
          RETURN f.key AS frontier_key,
                 other.index_id AS next_node_id,
                 'RiskHeatmapNode' IN labels(other) AS next_node_in_heat,
                 next_risk_bucket,
                 next_anomaly_score,
                 type(r) AS rel_type,
                 edge_min_ts,
                 edge_max_ts,
                 {self._cpr_event_projection()}
          ORDER BY next_risk_bucket DESC,
                   next_anomaly_score DESC,
                   edge_min_ts ASC,
                   next_node_id ASC,
                   event_id ASC
          LIMIT $per_frontier_limit
        }}
        RETURN *
        ORDER BY frontier_key,
                 next_risk_bucket DESC,
                 next_anomaly_score DESC,
                 edge_min_ts ASC,
                 next_node_id ASC,
                 event_id ASC
        """
        params = {
            "frontier": frontier,
            "start_ns": int(start_ns),
            "end_ns": int(end_ns),
            "per_frontier_limit": int(per_frontier_limit),
        }
        started = perf_counter()
        with self.session() as session:
            rows = [dict(row) for row in session.run(cypher, params)]
        self._record_timing(
            "iter_cpr_frontier_events",
            started,
            len(rows),
            extra={
                "relation_mode": relation_mode,
                "frontier_size": len(frontier),
                "limit": int(row_limit),
                "per_frontier_limit": int(per_frontier_limit),
            },
        )
        return rows

    def _get_cpr_event_by_rel_type(
        self,
        *,
        rel_type: str,
        where_clause: str,
        params: dict[str, Any],
        timing_name: str,
    ) -> dict[str, Any] | None:
        rel_pattern = f"`{rel_type}`"
        cypher = f"""
        MATCH (src:`{self.node_label}`)-[r:{rel_pattern}]->(dst:`{self.node_label}`)
        WHERE {where_clause}
        WITH r, src, dst,
             replace(replace(type(r), 'HM_', ''), '_CPR', '') AS op,
             coalesce(r.mints, r.timestamp_rec, r.tsBucketStartNs) AS edge_min_ts,
             coalesce(r.maxts, r.timestamp_rec, r.tsBucketEndNs) AS edge_max_ts
        RETURN {self._cpr_event_projection()}
        ORDER BY timestamp_rec ASC, event_id ASC
        LIMIT 1
        """
        started = perf_counter()
        with self.session() as session:
            row = session.run(cypher, params).single()
        self._record_timing(timing_name, started, 1 if row else 0, extra={"rel_type": rel_type})
        return dict(row) if row else None

    def _lookup_relationship_types(self) -> tuple[str, ...]:
        normal = self.cpr_relationship_types(include_ops=None, heat=False)
        heat = self.cpr_relationship_types(include_ops=None, heat=True)
        return (*normal, *heat)

    def _relationship_pattern(
        self,
        *,
        include_ops: Iterable[str] | None,
        heat: bool,
    ) -> str | None:
        rels = self.cpr_relationship_types(include_ops=include_ops, heat=heat)
        if not rels:
            return None
        return "|".join(f"`{rel}`" for rel in rels)

    def cpr_relationship_types(
        self,
        *,
        include_ops: Iterable[str] | None,
        heat: bool,
    ) -> tuple[str, ...]:
        bases = self._operation_bases(include_ops)
        prefix = "HM_" if heat else ""
        rels = tuple(f"{prefix}{base}_CPR" for base in bases)
        if self._available_cpr_relationship_types is None:
            return rels
        return tuple(rel for rel in rels if rel in self._available_cpr_relationship_types)

    def _operation_bases(self, include_ops: Iterable[str] | None) -> tuple[str, ...]:
        if include_ops is None:
            return self.cpr_bases
        selected: list[str] = []
        allowed = set(self.cpr_bases)
        for op in include_ops:
            base = self._normalize_base(str(op))
            if base in allowed:
                selected.append(base)
        return tuple(dict.fromkeys(selected))

    @staticmethod
    def _normalize_base(value: str) -> str:
        base = value.upper()
        if base.startswith("EVENT_"):
            base = base.removeprefix("EVENT_")
        if base.startswith("HM_"):
            base = base.removeprefix("HM_")
        if base.endswith("_CPR"):
            base = base.removesuffix("_CPR")
        if base == "EXEC":
            base = "EXECUTE"
        if base == "CHMOD":
            base = "MODIFY_FILE_ATTRIBUTES"
        if not _SAFE_BASE.match(base):
            raise ValueError(f"Unsafe CPR operation base: {value!r}")
        return base

    @classmethod
    def _normalize_cpr_rel_type(cls, value: str) -> str:
        text = str(value).upper()
        heat = text.startswith("HM_")
        base = cls._normalize_base(text)
        return f"HM_{base}_CPR" if heat else f"{base}_CPR"

    @staticmethod
    def _event_id_candidates(event_id: str | int) -> tuple[str | int, ...]:
        text = str(event_id)
        try:
            parsed = int(event_id)
        except (TypeError, ValueError):
            return (text,)
        if str(parsed) == text:
            return (parsed, text)
        return (text, parsed)

    @staticmethod
    def _cpr_event_projection() -> str:
        return """
               toString(coalesce(r._id, elementId(r))) AS event_id,
               r.event_uuid AS event_uuid,
               op AS operation,
               coalesce(r.timestamp_rec, edge_min_ts) AS timestamp_rec,
               src.index_id AS src_id,
               dst.index_id AS dst_id,
               src.node_type AS src_type,
               dst.node_type AS dst_type,
               src.path AS src_path,
               dst.path AS dst_path,
               src.cmd AS src_cmd,
               dst.cmd AS dst_cmd,
               src.src_addr AS src_src_addr,
               src.src_port AS src_src_port,
               src.dst_addr AS src_dst_addr,
               src.dst_port AS src_dst_port,
               dst.src_addr AS dst_src_addr,
               dst.src_port AS dst_src_port,
               dst.dst_addr AS dst_dst_addr,
               dst.dst_port AS dst_dst_port,
               src.anomaly_score AS src_anomaly_score,
               dst.anomaly_score AS dst_anomaly_score,
               src.predicted_anomalous AS src_predicted_anomalous,
               dst.predicted_anomalous AS dst_predicted_anomalous,
               src.ground_truth_malicious AS src_ground_truth_malicious,
               dst.ground_truth_malicious AS dst_ground_truth_malicious,
               src.node_uuid AS src_node_uuid,
               dst.node_uuid AS dst_node_uuid,
               src.hash_id AS src_hash_id,
               dst.hash_id AS dst_hash_id
        """
