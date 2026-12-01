from __future__ import annotations

from collections.abc import Iterable as IterableABC
from dataclasses import dataclass
import logging
import re
from typing import Any, Iterable, Iterator

from neo4j import GraphDatabase

from .flow import normalize_operation, operation_from_relationship_type
from .models import EventRecord, NodeRecord


logging.getLogger("neo4j.notifications").setLevel(logging.ERROR)

_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
DEFAULT_CPR_REL_BASES = (
    "ACCEPT",
    "CHANGE_PRINCIPAL",
    "CLONE",
    "CONNECT",
    "CREATE_OBJECT",
    "EXECUTE",
    "FORK",
    "LINK",
    "MMAP_LOAD",
    "MODIFY_FILE_ATTRIBUTES",
    "MODIFY_PROCESS",
    "OPEN",
    "READ",
    "RECVFROM",
    "RECVMSG",
    "RENAME",
    "SENDMSG",
    "SENDTO",
    "SIGNAL",
    "TRUNCATE",
    "UNLINK",
    "WRITE",
)


@dataclass(frozen=True)
class Neo4jConfig:
    uri: str
    user: str
    password: str
    auth: bool
    database: str
    node_label: str = "TraceNode"
    rel_type: str = "EVENT"
    index_id_type: str = "int"
    relationship_mode: str = "event"
    relationship_types: tuple[str, ...] = ()
    prefer_heatmap: bool = True
    prioritize_heatmap: bool = True
    order_incident_events: bool = True

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> "Neo4jConfig":
        relationship_mode = str(data.get("relationship_mode", data.get("rel_mode", "event")))
        return cls(
            uri=str(data.get("uri", "bolt://127.0.0.1:7687")),
            user=str(data.get("user", "neo4j")),
            password=str(data.get("password", "password")),
            auth=bool(data.get("auth", True)),
            database=str(data.get("database", "neo4j")),
            node_label=str(data.get("node_label", "TraceNode")),
            rel_type=str(data.get("rel_type", "EVENT")),
            index_id_type=str(data.get("index_id_type", "int")),
            relationship_mode=relationship_mode,
            relationship_types=tuple(
                _safe_token(str(item), "relationship type")
                for item in _as_sequence(data.get("relationship_types") or data.get("rel_types") or ())
            ),
            prefer_heatmap=_as_bool(data.get("prefer_heatmap", True)),
            prioritize_heatmap=_as_bool(data.get("prioritize_heatmap", relationship_mode.lower() not in {"cpr_only", "flat_cpr"})),
            order_incident_events=_as_bool(data.get("order_incident_events", True)),
        )


class Neo4jClient:
    def __init__(self, config: Neo4jConfig) -> None:
        self.config = config
        auth = (config.user, config.password) if config.auth else None
        self.driver = GraphDatabase.driver(config.uri, auth=auth)

    def close(self) -> None:
        self.driver.close()

    def __enter__(self) -> "Neo4jClient":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def inspect_schema(self) -> dict[str, Any]:
        label = self._node_label()
        if self._typed_cpr_mode():
            operations = self.run_query(
                f"""
                MATCH ()-[r]->()
                WHERE type(r) IN $rel_types
                RETURN type(r) AS relationship_type,
                       count(*) AS count
                ORDER BY count DESC
                LIMIT 100
                """,
                {"rel_types": list(self._all_cpr_relationship_types())},
            )
        else:
            rel = self._rel_type()
            operations = self.run_query(
                f"""
                MATCH ()-[r:`{rel}`]->()
                RETURN r.operation AS operation, count(*) AS count
                ORDER BY count DESC
                LIMIT 100
                """,
                {},
            )
        node_types = self.run_query(
            f"""
            MATCH (n:`{label}`)
            RETURN labels(n) AS labels,
                   n.node_type AS node_type,
                   (coalesce(properties(n)['heatmap'] = true, false) OR n:RiskHeatmapNode) AS heatmap,
                   properties(n)['riskBucket'] AS risk_bucket,
                   count(*) AS count
            ORDER BY count DESC
            LIMIT 100
            """,
            {},
        )
        if self._typed_cpr_mode():
            endpoint_shapes = self.run_query(
                f"""
                MATCH (src:`{label}`)-[r]->(dst:`{label}`)
                WHERE type(r) IN $rel_types
                RETURN type(r) AS relationship_type,
                       src.node_type AS src_type,
                       dst.node_type AS dst_type,
                       (coalesce(properties(src)['heatmap'] = true, false) OR src:RiskHeatmapNode) AS src_heatmap,
                       (coalesce(properties(dst)['heatmap'] = true, false) OR dst:RiskHeatmapNode) AS dst_heatmap,
                       count(*) AS count
                ORDER BY count DESC
                LIMIT 100
                """,
                {"rel_types": list(self._all_cpr_relationship_types())},
            )
        else:
            rel = self._rel_type()
            endpoint_shapes = self.run_query(
                f"""
                MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
                RETURN r.operation AS operation,
                       src.node_type AS src_type,
                       dst.node_type AS dst_type,
                       count(*) AS count
                ORDER BY count DESC
                LIMIT 100
                """,
                {},
            )
        return {
            "operations": operations,
            "node_types": node_types,
            "endpoint_shapes": endpoint_shapes,
        }

    def stream_events(
        self,
        *,
        start_ns: int,
        end_ns: int,
        batch_size: int,
        operations: Iterable[str] = (),
    ) -> Iterator[EventRecord]:
        last_ts = int(start_ns) - 1
        last_event_key = ""
        normalized_ops = _normalize_operations(operations)
        event_ops = self._event_operations_for_query(normalized_ops)
        rel_types = self._rel_types_for_operations(normalized_ops)
        while True:
            rows = self.run_query(
                self._window_events_cypher(event_ops),
                {
                    "start_ns": int(start_ns),
                    "end_ns": int(end_ns),
                    "last_ts": int(last_ts),
                    "last_event_key": str(last_event_key),
                    "limit": int(batch_size),
                    "operations": event_ops,
                    "rel_types": rel_types,
                },
            )
            if not rows:
                break
            for row in rows:
                event = self._row_to_event(row)
                yield event
                last_ts = event.timestamp_rec
                last_event_key = str(row["event_key"])
            if len(rows) < batch_size:
                break

    def fetch_candidate_events(
        self,
        *,
        kind: str,
        start_ns: int,
        end_ns: int,
        limit: int,
    ) -> list[EventRecord]:
        operations = candidate_operations(kind)
        normalized_ops = _normalize_operations(operations)
        event_ops = self._event_operations_for_query(normalized_ops)
        rows = self.run_query(
            self._candidate_events_cypher(kind, event_ops),
            {
                "start_ns": int(start_ns),
                "end_ns": int(end_ns),
                "operations": event_ops,
                "rel_types": self._rel_types_for_operations(normalized_ops),
                "limit": int(limit),
            },
        )
        return [self._row_to_event(row) for row in rows]

    def fetch_event_by_id(self, event_id: str | int, operations: Iterable[str] = ()) -> EventRecord:
        normalized_ops = _normalize_operations(operations)
        event_ops = self._event_operations_for_query(normalized_ops)
        rel_types = self._rel_types_for_operations(normalized_ops)
        numeric_id = _maybe_int(event_id)
        if isinstance(numeric_id, int):
            cypher = self._event_by_numeric_id_cypher(event_ops, rel_types)
            params = {"event_id": numeric_id, "operations": event_ops, "rel_types": rel_types}
        else:
            cypher = self._event_by_uuid_cypher(event_ops, rel_types)
            params = {"event_uuid": str(event_id), "operations": event_ops, "rel_types": rel_types}
        rows = self.run_query(
            cypher,
            params,
        )
        rows = _dedupe_rows_by_event_key(rows)
        if not rows:
            raise LookupError(f"POI event not found: {event_id!r}")
        if len(rows) > 1:
            raise LookupError(f"POI event matched multiple relationships: {event_id!r}")
        return self._row_to_event(rows[0])

    def fetch_incident_events(
        self,
        *,
        frontier_ids: Iterable[str],
        start_ns: int,
        end_ns: int,
        limit: int,
        operations: Iterable[str] = (),
    ) -> list[EventRecord]:
        frontier = list(dict.fromkeys(str(item) for item in frontier_ids))
        if not frontier or limit <= 0:
            return []
        normalized_ops = _normalize_operations(operations)
        event_ops = self._event_operations_for_query(normalized_ops)
        rows_by_id: dict[str, dict[str, Any]] = {}
        if self._typed_cpr_mode():
            if self._prioritize_heatmap():
                rel_type_groups = self._rel_type_phases_for_operations(normalized_ops)
            else:
                rel_type_groups = ((0, self._rel_types_for_operations(normalized_ops)),)
            for rel_rank, rel_types in rel_type_groups:
                if not rel_types:
                    continue
                cypher = self._typed_incident_events_for_node_cypher(
                    rel_types,
                    rel_rank=rel_rank,
                    prioritize_heatmap=self._prioritize_heatmap(),
                )
                for node_id in frontier:
                    remaining = int(limit) - len(rows_by_id)
                    if remaining <= 0:
                        break
                    rows = self.run_query(
                        cypher,
                        {
                            "frontier": self._index_param(node_id),
                            "start_ns": int(start_ns),
                            "end_ns": int(end_ns),
                            "limit": remaining,
                        },
                    )
                    for row in rows:
                        rows_by_id.setdefault(str(row["event_key"]), row)
                if len(rows_by_id) >= int(limit):
                    break
            return [
                self._row_to_event(row)
                for row in self._ordered_incident_rows(rows_by_id)
            ]

        for node_id in frontier:
            remaining = int(limit) - len(rows_by_id)
            if remaining <= 0:
                break
            rows = self.run_query(
                self._incident_events_for_node_cypher(event_ops),
                {
                    "frontier": self._index_param(node_id),
                    "start_ns": int(start_ns),
                    "end_ns": int(end_ns),
                    "limit": remaining,
                    "operations": event_ops,
                },
            )
            for row in rows:
                rows_by_id.setdefault(str(row["event_key"]), row)
        return [
            self._row_to_event(row)
            for row in self._ordered_incident_rows(rows_by_id)
        ]

    def run_query(self, cypher: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        with self.driver.session(database=self.config.database) as session:
            return [dict(record) for record in session.run(cypher, params)]

    def _window_events_cypher(self, operations: Iterable[str] = ()) -> str:
        label = self._node_label()
        if self._typed_cpr_mode():
            return f"""
            MATCH (src:`{label}`)-[r]->(dst:`{label}`)
            WHERE type(r) IN $rel_types
              AND r.timestamp_rec >= $start_ns
              AND r.timestamp_rec < $end_ns
            WITH src, r, dst,
                 r.timestamp_rec AS ts,
                 toString(coalesce(r._id, elementId(r))) AS event_key,
                 {self._typed_rel_rank_expression()} AS rel_rank,
                 {self._typed_node_rank_expression("src", "dst")} AS node_rank
            WHERE ts > $last_ts OR (ts = $last_ts AND event_key > $last_event_key)
            RETURN {self._event_return_clause()}
            ORDER BY ts, event_key
            LIMIT $limit
            """
        if self._event_cpr_ops_mode():
            return self._event_op_in_window_events_cypher(operations)
        rel = self._rel_type()
        return f"""
        MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
        WHERE r.timestamp_rec >= $start_ns
          AND r.timestamp_rec < $end_ns
          AND {self._event_operation_predicate(optional=True)}
        WITH src, r, dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        WHERE ts > $last_ts OR (ts = $last_ts AND event_key > $last_event_key)
        RETURN {self._event_return_clause()}
        ORDER BY ts, event_key
        LIMIT $limit
        """

    def _candidate_events_cypher(self, kind: str, operations: Iterable[str] = ()) -> str:
        label = self._node_label()
        type_predicate = ""
        if kind in {"external_receive", "outbound_external"}:
            type_predicate = "AND (src.node_type =~ '(?i).*netflow.*' OR dst.node_type =~ '(?i).*netflow.*')"
        elif kind in {"untrusted_exec", "sensitive_command"}:
            type_predicate = "AND (src.node_type =~ '(?i).*(file|subject).*' OR dst.node_type =~ '(?i).*(file|subject).*')"
        elif kind in {"sensitive_read", "cleanup_delete"}:
            type_predicate = "AND (src.node_type =~ '(?i).*file.*' OR dst.node_type =~ '(?i).*file.*')"
        if self._typed_cpr_mode():
            return f"""
            MATCH (src:`{label}`)-[r]->(dst:`{label}`)
            WHERE type(r) IN $rel_types
              AND r.timestamp_rec >= $start_ns
              AND r.timestamp_rec < $end_ns
              {type_predicate}
            WITH src, r, dst,
                 r.timestamp_rec AS ts,
                 toString(coalesce(r._id, elementId(r))) AS event_key,
                 {self._typed_rel_rank_expression()} AS rel_rank,
                 {self._typed_node_rank_expression("src", "dst")} AS node_rank
            RETURN {self._event_return_clause()}
            ORDER BY {self._typed_priority_order("ts", "event_key")}
            LIMIT $limit
            """
        if self._event_cpr_ops_mode():
            return self._event_op_in_candidate_events_cypher(type_predicate, operations)
        rel = self._rel_type()
        return f"""
        MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
        WHERE r.timestamp_rec >= $start_ns
          AND r.timestamp_rec < $end_ns
          AND {self._event_operation_predicate(optional=False)}
          {type_predicate}
        WITH src, r, dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        RETURN {self._event_return_clause()}
        ORDER BY ts, event_key
        LIMIT $limit
        """

    def _event_by_numeric_id_cypher(self, operations: Iterable[str] = (), rel_types: Iterable[str] = ()) -> str:
        label = self._node_label()
        if self._typed_cpr_mode():
            return self._typed_event_by_id_cypher("r._id = $event_id", rel_types)
        rel = self._rel_type()
        operation_predicate = self._event_by_id_operation_predicate(operations)
        return f"""
        MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
        WHERE r._id = $event_id
          {operation_predicate}
        WITH src, r, dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        RETURN {self._event_return_clause()}
        LIMIT 2
        """

    def _event_by_uuid_cypher(self, operations: Iterable[str] = (), rel_types: Iterable[str] = ()) -> str:
        label = self._node_label()
        if self._typed_cpr_mode():
            return self._typed_event_by_id_cypher("r.event_uuid = $event_uuid", rel_types)
        rel = self._rel_type()
        operation_predicate = self._event_by_id_operation_predicate(operations)
        return f"""
        MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
        WHERE r.event_uuid = $event_uuid
          {operation_predicate}
        WITH src, r, dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        RETURN {self._event_return_clause()}
        LIMIT 2
        """

    def _incident_events_for_node_cypher(self, operations: Iterable[str] = ()) -> str:
        if self._event_cpr_ops_mode():
            return self._event_op_in_incident_events_for_node_cypher(operations)
        label = self._node_label()
        rel = self._rel_type()
        order_clause = "ORDER BY ts, event_key" if self.config.order_incident_events else ""
        return f"""
        MATCH (n:`{label}` {{index_id: $frontier}})-[r:`{rel}`]-(m:`{label}`)
        WHERE r.timestamp_rec >= $start_ns
          AND r.timestamp_rec <= $end_ns
          AND {self._event_operation_predicate(optional=True)}
        WITH r, startNode(r) AS src, endNode(r) AS dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        RETURN {self._event_return_clause()}
        {order_clause}
        LIMIT $limit
        """

    def _event_op_in_window_events_cypher(self, operations: Iterable[str]) -> str:
        label = self._node_label()
        rel = self._rel_type()
        return f"""
        MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
        WHERE r.operation IN {self._event_operation_in_list(operations)}
          AND r.timestamp_rec >= $start_ns
          AND r.timestamp_rec < $end_ns
        WITH src, r, dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        WHERE ts > $last_ts OR (ts = $last_ts AND event_key > $last_event_key)
        RETURN {self._event_return_clause()}
        ORDER BY ts, event_key
        LIMIT $limit
        """

    def _event_op_in_candidate_events_cypher(self, type_predicate: str, operations: Iterable[str]) -> str:
        label = self._node_label()
        rel = self._rel_type()
        return f"""
        MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
        WHERE r.operation IN {self._event_operation_in_list(operations)}
          AND r.timestamp_rec >= $start_ns
          AND r.timestamp_rec < $end_ns
          {type_predicate}
        WITH src, r, dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        RETURN {self._event_return_clause()}
        ORDER BY ts, event_key
        LIMIT $limit
        """

    def _event_op_in_incident_events_for_node_cypher(self, operations: Iterable[str]) -> str:
        label = self._node_label()
        rel = self._rel_type()
        order_clause = "ORDER BY ts, event_key" if self.config.order_incident_events else ""
        return f"""
        MATCH (n:`{label}` {{index_id: $frontier}})-[r:`{rel}`]-(m:`{label}`)
        WHERE r.operation IN {self._event_operation_in_list(operations)}
          AND r.timestamp_rec >= $start_ns
          AND r.timestamp_rec <= $end_ns
        WITH r, startNode(r) AS src, endNode(r) AS dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        RETURN {self._event_return_clause()}
        {order_clause}
        LIMIT $limit
        """

    def _empty_directed_event_match_cypher(self) -> str:
        label = self._node_label()
        rel = self._rel_type()
        return f"""
        MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
        WHERE false
        WITH src, r, dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        RETURN {self._event_return_clause()}
        LIMIT 0
        """

    def _empty_incident_event_match_cypher(self) -> str:
        label = self._node_label()
        rel = self._rel_type()
        return f"""
        MATCH (n:`{label}` {{index_id: $frontier}})-[r:`{rel}`]-(m:`{label}`)
        WHERE false
        WITH r, startNode(r) AS src, endNode(r) AS dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        RETURN {self._event_return_clause()}
        LIMIT 0
        """

    def _typed_incident_events_for_node_cypher(
        self,
        rel_types: Iterable[str],
        *,
        rel_rank: int,
        prioritize_heatmap: bool = True,
    ) -> str:
        label = self._node_label()
        rel_pattern = _relationship_type_pattern(rel_types)
        node_rank = "CASE WHEN (coalesce(properties(m)['heatmap'] = true, false) OR m:RiskHeatmapNode) THEN 0 ELSE 1 END" if prioritize_heatmap else "1"
        order = "node_rank, timestamp_rec, event_key" if prioritize_heatmap else "timestamp_rec, event_key"
        order_clause = f"ORDER BY {order}" if self.config.order_incident_events else ""
        return f"""
        MATCH (n:`{label}` {{index_id: $frontier}})-[r{rel_pattern}]-(m:`{label}`)
        WHERE r.timestamp_rec >= $start_ns
          AND r.timestamp_rec <= $end_ns
        WITH r, m, startNode(r) AS src, endNode(r) AS dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             {int(rel_rank)} AS rel_rank,
             {node_rank} AS node_rank
        RETURN {self._event_return_clause()}
        {order_clause}
        LIMIT $limit
        """

    def _typed_event_by_id_cypher(self, predicate: str, rel_types: Iterable[str] = ()) -> str:
        label = self._node_label()
        parts = []
        for rel_type in rel_types or self._all_cpr_relationship_types():
            rel = _safe_token(rel_type, "relationship type")
            parts.append(
                f"""
                MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
                WHERE {predicate}
                WITH src, r, dst,
                     r.timestamp_rec AS ts,
                     toString(coalesce(r._id, elementId(r))) AS event_key,
                     {self._typed_rel_rank_expression()} AS rel_rank,
                     {self._typed_node_rank_expression("src", "dst")} AS node_rank
                RETURN {self._event_return_clause()}
                """
            )
        return f"""
        CALL () {{
        {' UNION ALL '.join(parts)}
        }}
        RETURN *
        ORDER BY {self._typed_priority_order("timestamp_rec", "event_key")}, rel_type
        LIMIT 4
        """

    def _event_by_id_operation_predicate(self, operations: Iterable[str]) -> str:
        values = self._event_operation_match_values(operations)
        if not values:
            return ""
        return f"AND r.operation IN {self._event_operation_in_list(operations)}"

    def _incident_events_cypher(self) -> str:
        label = self._node_label()
        rel = self._rel_type()
        return f"""
        MATCH (n:`{label}`)-[r:`{rel}`]-(m:`{label}`)
        WHERE n.index_id IN $frontier
          AND r.timestamp_rec >= $start_ns
          AND r.timestamp_rec <= $end_ns
          AND {self._event_operation_predicate(optional=True)}
        WITH DISTINCT r, startNode(r) AS src, endNode(r) AS dst,
             r.timestamp_rec AS ts,
             toString(coalesce(r._id, elementId(r))) AS event_key,
             0 AS rel_rank,
             1 AS node_rank
        RETURN {self._event_return_clause()}
        ORDER BY ts, event_key
        LIMIT $limit
        """

    @staticmethod
    def _event_return_clause() -> str:
        return """
             coalesce(r._id, elementId(r)) AS event_id,
             event_key AS event_key,
             rel_rank AS rel_rank,
             node_rank AS node_rank,
             type(r) AS rel_type,
             properties(r)['event_uuid'] AS event_uuid,
             coalesce(properties(r)['operation'], type(r)) AS operation,
             ts AS timestamp_rec,
             coalesce(properties(r)['count'], properties(r)['edge_count'], properties(r)['cpr_count'], properties(r)['group_count']) AS cpr_count,
             properties(r)['mints'] AS mints,
             properties(r)['maxts'] AS maxts,
             type(r) STARTS WITH 'HM_' AS is_heatmap_edge,
             coalesce(src.index_id, src.neo4j_id, elementId(src)) AS src_index_id,
             labels(src) AS src_labels,
             src.node_type AS src_node_type,
             src.path AS src_path,
             src.cmd AS src_cmd,
             src.src_addr AS src_addr,
             src.src_port AS src_port,
             src.dst_addr AS src_dst_addr,
             src.dst_port AS src_dst_port,
             src.hash_id AS src_hash_id,
             src.node_uuid AS src_node_uuid,
             (coalesce(properties(src)['heatmap'] = true, false) OR src:RiskHeatmapNode) AS src_heatmap,
             properties(src)['riskBucket'] AS src_risk_bucket,
             coalesce(dst.index_id, dst.neo4j_id, elementId(dst)) AS dst_index_id,
             labels(dst) AS dst_labels,
             dst.node_type AS dst_node_type,
             dst.path AS dst_path,
             dst.cmd AS dst_cmd,
             dst.src_addr AS dst_src_addr,
             dst.src_port AS dst_src_port,
             dst.dst_addr AS dst_addr,
             dst.dst_port AS dst_port,
             dst.hash_id AS dst_hash_id,
             dst.node_uuid AS dst_node_uuid,
             (coalesce(properties(dst)['heatmap'] = true, false) OR dst:RiskHeatmapNode) AS dst_heatmap,
             properties(dst)['riskBucket'] AS dst_risk_bucket
        """

    def _row_to_event(self, row: dict[str, Any]) -> EventRecord:
        src = NodeRecord(
            index_id=str(row["src_index_id"]),
            labels=tuple(str(label) for label in row.get("src_labels") or ()),
            node_type=str(row.get("src_node_type") or ""),
            path=_none_or_str(row.get("src_path")),
            cmd=_none_or_str(row.get("src_cmd")),
            src_addr=_none_or_str(row.get("src_addr")),
            src_port=row.get("src_port"),
            dst_addr=_none_or_str(row.get("src_dst_addr")),
            dst_port=row.get("src_dst_port"),
            hash_id=_none_or_str(row.get("src_hash_id")),
            node_uuid=_none_or_str(row.get("src_node_uuid")),
            heatmap=_none_or_bool(row.get("src_heatmap")),
            risk_bucket=row.get("src_risk_bucket"),
        )
        dst = NodeRecord(
            index_id=str(row["dst_index_id"]),
            labels=tuple(str(label) for label in row.get("dst_labels") or ()),
            node_type=str(row.get("dst_node_type") or ""),
            path=_none_or_str(row.get("dst_path")),
            cmd=_none_or_str(row.get("dst_cmd")),
            src_addr=_none_or_str(row.get("dst_src_addr")),
            src_port=row.get("dst_src_port"),
            dst_addr=_none_or_str(row.get("dst_addr")),
            dst_port=row.get("dst_port"),
            hash_id=_none_or_str(row.get("dst_hash_id")),
            node_uuid=_none_or_str(row.get("dst_node_uuid")),
            heatmap=_none_or_bool(row.get("dst_heatmap")),
            risk_bucket=row.get("dst_risk_bucket"),
        )
        rel_type = str(row.get("rel_type") or self.config.rel_type)
        return EventRecord(
            event_id=str(row["event_id"]),
            event_uuid=_none_or_str(row.get("event_uuid")),
            operation=self._row_operation(row, rel_type),
            timestamp_rec=int(row["timestamp_rec"]),
            src=src,
            dst=dst,
            rel_type=rel_type,
            cpr_count=_none_or_int(row.get("cpr_count")),
            mints=_none_or_int(row.get("mints")),
            maxts=_none_or_int(row.get("maxts")),
            is_heatmap_edge=bool(row.get("is_heatmap_edge") or False),
        )

    def _index_param(self, value: str) -> str | int:
        if self.config.index_id_type.lower() == "int":
            try:
                return int(value)
            except ValueError:
                return value
        return value

    def _row_operation(self, row: dict[str, Any], rel_type: str) -> str:
        if self._typed_cpr_mode():
            return operation_from_relationship_type(rel_type)
        return normalize_operation(_none_or_str(row.get("operation")))

    def _typed_cpr_mode(self) -> bool:
        return self.config.relationship_mode.lower() in {"typed_cpr", "cpr", "provmesh", "cpr_only", "flat_cpr"}

    def _event_cpr_ops_mode(self) -> bool:
        return self.config.relationship_mode.lower() in {
            "event_cpr_ops",
            "event_cpr_only_ops",
            "baseline_cpr_ops",
        }

    def _event_operations_for_query(self, operations: Iterable[str]) -> list[str]:
        normalized = _normalize_operations(operations)
        if not self._event_cpr_ops_mode():
            return normalized
        cpr_ops = self._cpr_event_operations()
        if not normalized:
            return cpr_ops
        requested = set(normalized)
        return [op for op in cpr_ops if op in requested]

    def _cpr_event_operations(self) -> list[str]:
        return sorted({operation_from_relationship_type(rel_type) for rel_type in self._all_cpr_relationship_types()})

    def _event_operation_match_values(self, operations: Iterable[str]) -> list[str]:
        output: list[str] = []
        for op in _normalize_operations(operations):
            base = _operation_rel_base(op)
            for value in (op, base):
                if value not in output:
                    output.append(value)
        return output

    def _event_operation_in_list(self, operations: Iterable[str]) -> str:
        values = self._event_operation_match_values(operations)
        return "[" + ", ".join(_cypher_string_literal(value) for value in values) + "]"

    def _event_operation_predicate(self, *, optional: bool) -> str:
        operation_match = (
            "toUpper(coalesce(r.operation, 'EVENT_UNKNOWN')) IN $operations OR\n"
            "               ('EVENT_' + toUpper(coalesce(r.operation, 'UNKNOWN'))) IN $operations"
        )
        if optional and not self._event_cpr_ops_mode():
            return f"($operations = [] OR\n               {operation_match})"
        return f"({operation_match})"

    def _prioritize_heatmap(self) -> bool:
        return self._typed_cpr_mode() and self.config.prioritize_heatmap

    def _all_cpr_relationship_types(self) -> tuple[str, ...]:
        if self.config.relationship_types:
            return self.config.relationship_types
        heatmap = tuple(f"HM_{base}_CPR" for base in DEFAULT_CPR_REL_BASES)
        normal = tuple(f"{base}_CPR" for base in DEFAULT_CPR_REL_BASES)
        if self._prioritize_heatmap() and self.config.prefer_heatmap:
            return heatmap + normal
        if not self._prioritize_heatmap():
            return normal + heatmap
        return normal + heatmap

    def _rel_types_for_operations(self, operations: Iterable[str]) -> list[str]:
        if not self._typed_cpr_mode():
            return []
        normalized = _normalize_operations(operations)
        if not normalized:
            return list(self._all_cpr_relationship_types())
        allowed = set(self._all_cpr_relationship_types())
        output: list[str] = []
        for op in normalized:
            base = _operation_rel_base(op)
            if self._prioritize_heatmap() and self.config.prefer_heatmap:
                candidates = (f"HM_{base}_CPR", f"{base}_CPR")
            else:
                candidates = (f"{base}_CPR", f"HM_{base}_CPR")
            for rel_type in candidates:
                _safe_token(rel_type, "relationship type")
                if rel_type in allowed and rel_type not in output:
                    output.append(rel_type)
        return output

    def _rel_type_phases_for_operations(self, operations: Iterable[str]) -> tuple[tuple[int, list[str]], ...]:
        rel_types = self._rel_types_for_operations(operations)
        heatmap = [rel_type for rel_type in rel_types if rel_type.startswith("HM_")]
        normal = [rel_type for rel_type in rel_types if not rel_type.startswith("HM_")]
        if self.config.prefer_heatmap:
            return ((0, heatmap), (1, normal))
        return ((0, normal), (1, heatmap))

    def heatmap_priority_enabled(self) -> bool:
        return self._prioritize_heatmap()

    def _ordered_incident_rows(self, rows_by_id: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        rows = list(rows_by_id.values())
        if self.config.order_incident_events:
            return sorted(rows, key=_row_priority_key)
        return rows

    def _typed_rel_rank_expression(self) -> str:
        if self._prioritize_heatmap():
            return "CASE WHEN type(r) STARTS WITH 'HM_' THEN 0 ELSE 1 END"
        return "0"

    def _typed_node_rank_expression(self, src_name: str, dst_name: str) -> str:
        if not self._prioritize_heatmap():
            return "1"
        return (
            f"CASE WHEN (coalesce(properties({src_name})['heatmap'] = true, false) OR {src_name}:RiskHeatmapNode "
            f"OR coalesce(properties({dst_name})['heatmap'] = true, false) OR {dst_name}:RiskHeatmapNode) THEN 0 ELSE 1 END"
        )

    def _typed_priority_order(self, ts_name: str, event_key_name: str) -> str:
        if self._prioritize_heatmap():
            return f"rel_rank, node_rank, {ts_name}, {event_key_name}"
        return f"{ts_name}, {event_key_name}"

    def _node_label(self) -> str:
        return _safe_token(self.config.node_label, "node label")

    def _rel_type(self) -> str:
        return _safe_token(self.config.rel_type, "relationship type")


def candidate_operations(kind: str) -> set[str]:
    if kind == "external_receive":
        return {"EVENT_RECVFROM", "EVENT_RECVMSG", "EVENT_RECV", "EVENT_ACCEPT"}
    if kind == "outbound_external":
        return {"EVENT_SENDTO", "EVENT_SENDMSG", "EVENT_SEND", "EVENT_CONNECT"}
    if kind in {"untrusted_exec", "sensitive_command"}:
        return {"EVENT_EXECUTE"}
    if kind == "sensitive_read":
        return {"EVENT_READ", "EVENT_OPEN"}
    if kind == "cleanup_delete":
        return {"EVENT_UNLINK", "EVENT_RENAME", "EVENT_LINK"}
    raise ValueError(f"Unknown candidate kind: {kind}")


def _normalize_operations(operations: Iterable[str]) -> list[str]:
    return sorted({normalize_operation(op) for op in operations if str(op).strip()})


def _operation_rel_base(operation: str) -> str:
    normalized = normalize_operation(operation)
    if normalized.startswith("EVENT_"):
        return normalized[6:]
    return normalized


def _safe_token(value: str, description: str) -> str:
    if not _TOKEN_RE.fullmatch(value):
        raise ValueError(f"Unsupported {description}: {value!r}")
    return value


def _relationship_type_pattern(rel_types: Iterable[str]) -> str:
    tokens = [_safe_token(str(rel_type), "relationship type") for rel_type in rel_types]
    if not tokens:
        raise ValueError("At least one relationship type is required")
    return ":" + "|".join(tokens)


def _cypher_string_literal(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def _as_sequence(raw: Any) -> tuple[Any, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return tuple(item.strip() for item in raw.split(",") if item.strip())
    if isinstance(raw, IterableABC):
        return tuple(raw)
    return (raw,)


def _as_bool(raw: Any) -> bool:
    if isinstance(raw, bool):
        return raw
    if raw is None:
        return False
    return str(raw).strip().lower() in {"1", "true", "yes", "y", "on"}


def _none_or_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


def _none_or_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _none_or_bool(value: Any) -> bool | None:
    if value is None:
        return None
    return _as_bool(value)


def _maybe_int(value: str | int) -> str | int:
    try:
        return int(str(value))
    except ValueError:
        return str(value)


def _index_sort_key(value: str) -> tuple[int, int | str]:
    try:
        return (0, int(value))
    except ValueError:
        return (1, value)


def _row_priority_key(row: dict[str, Any]) -> tuple[int, int, int, str]:
    return (
        int(row.get("rel_rank", 1) or 1),
        int(row.get("node_rank", 1) or 1),
        int(row.get("timestamp_rec", 0) or 0),
        str(row.get("event_key", row.get("event_id", ""))),
    )


def _dedupe_rows_by_event_key(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output: dict[str, dict[str, Any]] = {}
    for row in sorted(rows, key=_row_priority_key):
        output.setdefault(str(row.get("event_key", row.get("event_id"))), row)
    return list(output.values())
