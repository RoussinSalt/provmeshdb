from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import re
from typing import Any

from neo4j import GraphDatabase

from .causal import DEFAULT_REVERSE_OPS, make_causal_event, normalize_operation
from .models import CausalEvent, ExpansionState, NodeInfo


@dataclass
class Neo4jConnectionConfig:
    uri: str = "bolt://localhost:7687"
    user: str = "neo4j"
    password: str = "password"
    database: str = "theia-e5-with-score"
    node_label: str = "TheiaNode"
    rel_type: str = "EVENT"


DEFAULT_CPR_BASE_TYPES = (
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
DEFAULT_CPR_REL_TYPES = tuple(f"{operation}_CPR" for operation in DEFAULT_CPR_BASE_TYPES)
DEFAULT_HM_CPR_REL_TYPES = tuple(f"HM_{operation}_CPR" for operation in DEFAULT_CPR_BASE_TYPES)
_REL_TYPE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _normalize_rel_types(rel_types: Iterable[str]) -> tuple[str, ...]:
    output: list[str] = []
    seen: set[str] = set()
    for raw_name in rel_types:
        name = raw_name.strip().upper()
        if not name:
            continue
        if not _REL_TYPE_RE.fullmatch(name):
            raise ValueError(f"Unsupported Neo4j relationship type name: {raw_name!r}")
        if name not in seen:
            seen.add(name)
            output.append(name)
    return tuple(output)


def _cpr_operation_from_rel_type(rel_type: str) -> str:
    operation = rel_type
    if operation.startswith("HM_"):
        operation = operation[3:]
    if operation.endswith("_CPR"):
        operation = operation[:-4]
    return operation


def _discoverable_cpr_rel_types(relationship_types: Iterable[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    normal: list[str] = []
    hm: list[str] = []
    for rel_type in _normalize_rel_types(relationship_types):
        if not rel_type.endswith("_CPR"):
            continue
        if rel_type.startswith("HM_"):
            hm.append(rel_type)
        else:
            normal.append(rel_type)
    return tuple(normal), tuple(hm)


def _filter_nonzero_rel_types(rel_types: Iterable[str], counts: dict[str, int]) -> tuple[str, ...]:
    return tuple(rel_type for rel_type in _normalize_rel_types(rel_types) if counts.get(rel_type, 0) > 0)


class Neo4jDepImpactAdapter:
    def __init__(
        self,
        config: Neo4jConnectionConfig,
        reverse_ops: set[str] | None = None,
    ) -> None:
        self.config = config
        self.reverse_ops = set() if reverse_ops is None else reverse_ops
        self.driver = GraphDatabase.driver(
            config.uri,
            auth=(config.user, config.password),
        )

    def close(self) -> None:
        self.driver.close()

    def __enter__(self) -> "Neo4jDepImpactAdapter":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def run_query(self, cypher: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        with self.driver.session(database=self.config.database) as session:
            result = session.run(cypher, params)
            return [dict(record) for record in result]

    def fetch_poi_event(
        self,
        *,
        event_id: str | int | None = None,
        event_uuid: str | None = None,
    ) -> CausalEvent:
        if event_id is None and event_uuid is None:
            raise ValueError("Either event_id or event_uuid is required.")
        label = self.config.node_label
        rel = self.config.rel_type
        if event_uuid is not None:
            where = "r.event_uuid = $event_uuid"
            params: dict[str, Any] = {"event_uuid": str(event_uuid)}
        else:
            try:
                event_id_value: int | str = int(str(event_id))
                where = "r._id = $event_id"
            except ValueError:
                event_id_value = str(event_id)
                where = "toString(r._id) = $event_id"
            params = {"event_id": event_id_value}
        cypher = f"""
        MATCH (src:`{label}`)-[r:`{rel}`]->(dst:`{label}`)
        WHERE {where}
        RETURN coalesce(r._id, elementId(r)) AS event_id,
               r.event_uuid AS event_uuid,
               coalesce(r.src_index_id, src.index_id) AS raw_src,
               coalesce(r.dst_index_id, dst.index_id) AS raw_dst,
               r.operation AS operation,
               r.timestamp_rec AS timestamp_rec
        LIMIT 2
        """
        rows = self.run_query(cypher, params)
        if not rows:
            raise LookupError(f"POI event not found: event_id={event_id!r}, event_uuid={event_uuid!r}")
        if len(rows) > 1:
            raise LookupError(f"POI lookup matched multiple events: event_id={event_id!r}, event_uuid={event_uuid!r}")
        row = rows[0]
        return make_causal_event(
            event_id=row["event_id"],
            event_uuid=row.get("event_uuid"),
            raw_src=row["raw_src"],
            raw_dst=row["raw_dst"],
            operation=row["operation"],
            timestamp_rec=row["timestamp_rec"],
            reverse_ops=self.reverse_ops,
        )

    def expand_backward(self, states: list[ExpansionState], limit: int) -> list[CausalEvent]:
        return self._expand(states, limit, direction="backward")

    def expand_forward(self, states: list[ExpansionState], limit: int) -> list[CausalEvent]:
        return self._expand(states, limit, direction="forward")

    def _expand(self, states: list[ExpansionState], limit: int, direction: str) -> list[CausalEvent]:
        if not states:
            return []
        rel = self.config.rel_type
        reverse_ops = sorted(self.reverse_ops)
        if direction == "backward":
            direct_index_property = "r.dst_index_id"
            reverse_index_property = "r.src_index_id"
            direct_time_predicate = "r.timestamp_rec >= f.low_ts AND r.timestamp_rec < f.high_ts"
            order = "ts DESC"
        elif direction == "forward":
            direct_index_property = "r.src_index_id"
            reverse_index_property = "r.dst_index_id"
            direct_time_predicate = "r.timestamp_rec > f.low_ts AND r.timestamp_rec <= f.high_ts"
            order = "ts ASC"
        else:
            raise ValueError(f"Unknown expansion direction: {direction}")

        if reverse_ops:
            cypher = self._mixed_direction_expand_cypher(
                rel=rel,
                direct_index_property=direct_index_property,
                reverse_index_property=reverse_index_property,
                time_predicate=direct_time_predicate,
                order=order,
            )
        else:
            cypher = self._raw_causal_expand_cypher(
                rel=rel,
                index_property=direct_index_property,
                time_predicate=direct_time_predicate,
                order=order,
            )
        params = {
            "states": [
                {
                    "node": str(int(state.node)),
                    "low_ts": int(state.low_ts),
                    "high_ts": int(state.high_ts),
                }
                for state in states
            ],
            "reverse_ops": reverse_ops,
            "limit": int(limit),
        }
        rows = self.run_query(cypher, params)
        events: list[CausalEvent] = []
        for row in rows:
            events.append(
                make_causal_event(
                    event_id=row["event_id"],
                    event_uuid=row.get("event_uuid"),
                    raw_src=row["raw_src"],
                    raw_dst=row["raw_dst"],
                    operation=row["operation"],
                    timestamp_rec=row["timestamp_rec"],
                    reverse_ops=self.reverse_ops,
                )
            )
        return events

    @staticmethod
    def _raw_causal_expand_cypher(
        *,
        rel: str,
        index_property: str,
        time_predicate: str,
        order: str,
    ) -> str:
        return f"""
        UNWIND $states AS f
        MATCH ()-[r:`{rel}`]->()
        WHERE {index_property} = f.node
          AND {time_predicate}
        WITH r,
             r.src_index_id AS raw_src,
             r.dst_index_id AS raw_dst,
             r.operation AS raw_op,
             r.timestamp_rec AS ts
        WITH r, raw_src, raw_dst, ts,
             CASE
               WHEN raw_op IS NULL THEN 'EVENT_UNKNOWN'
               WHEN toUpper(raw_op) STARTS WITH 'EVENT_' THEN toUpper(raw_op)
               ELSE 'EVENT_' + toUpper(raw_op)
             END AS op
        RETURN coalesce(r._id, elementId(r)) AS event_id,
               r.event_uuid AS event_uuid,
               raw_src, raw_dst,
               raw_src AS causal_src,
               raw_dst AS causal_dst,
               op AS operation,
               ts AS timestamp_rec
        ORDER BY {order}, event_id
        LIMIT $limit
        """

    @staticmethod
    def _mixed_direction_expand_cypher(
        *,
        rel: str,
        direct_index_property: str,
        reverse_index_property: str,
        time_predicate: str,
        order: str,
    ) -> str:
        final_order = order.replace("ts", "timestamp_rec")
        return f"""
        UNWIND $states AS f
        CALL (f) {{
          MATCH ()-[r:`{rel}`]->()
          WHERE {direct_index_property} = f.node
            AND {time_predicate}
          WITH r,
               r.src_index_id AS raw_src,
               r.dst_index_id AS raw_dst,
               r.operation AS raw_op,
               r.timestamp_rec AS ts
          WITH r, raw_src, raw_dst, ts,
               CASE
                 WHEN raw_op IS NULL THEN 'EVENT_UNKNOWN'
                 WHEN toUpper(raw_op) STARTS WITH 'EVENT_' THEN toUpper(raw_op)
                 ELSE 'EVENT_' + toUpper(raw_op)
               END AS op
          WHERE NOT (op IN $reverse_ops)
          RETURN coalesce(r._id, elementId(r)) AS event_id,
                 r.event_uuid AS event_uuid,
                 raw_src, raw_dst,
                 raw_src AS causal_src,
                 raw_dst AS causal_dst,
                 op AS operation,
                 ts AS timestamp_rec
          UNION ALL
          MATCH ()-[r:`{rel}`]->()
          WHERE {reverse_index_property} = f.node
            AND {time_predicate}
          WITH r,
               r.src_index_id AS raw_src,
               r.dst_index_id AS raw_dst,
               r.operation AS raw_op,
               r.timestamp_rec AS ts
          WITH r, raw_src, raw_dst, ts,
               CASE
                 WHEN raw_op IS NULL THEN 'EVENT_UNKNOWN'
                 WHEN toUpper(raw_op) STARTS WITH 'EVENT_' THEN toUpper(raw_op)
                 ELSE 'EVENT_' + toUpper(raw_op)
               END AS op
          WHERE op IN $reverse_ops
          RETURN coalesce(r._id, elementId(r)) AS event_id,
                 r.event_uuid AS event_uuid,
                 raw_src, raw_dst,
                 raw_dst AS causal_src,
                 raw_src AS causal_dst,
                 op AS operation,
                 ts AS timestamp_rec
        }}
        RETURN event_id, event_uuid, raw_src, raw_dst, causal_src, causal_dst, operation, timestamp_rec
        ORDER BY {final_order}, event_id
        LIMIT $limit
        """

    def fetch_node_info(self, node_ids: Iterable[int], chunk_size: int = 5000) -> dict[int, NodeInfo]:
        ids = sorted({int(node_id) for node_id in node_ids})
        label = self.config.node_label
        output: dict[int, NodeInfo] = {}
        cypher = f"""
        UNWIND $ids AS node_id
        MATCH (n:`{label}` {{index_id: node_id}})
        RETURN n.index_id AS index_id,
               labels(n) AS labels,
               n.node_type AS node_type,
               n.path AS path,
               n.cmd AS cmd,
               n.src_addr AS src_addr,
               n.src_port AS src_port,
               n.dst_addr AS dst_addr,
               n.dst_port AS dst_port,
               coalesce(n.anomaly_score, n.test_anomaly_score, n.val_anomaly_score, n.train_anomaly_score) AS anomaly_score,
               n.predicted_anomalous AS predicted_anomalous
        """
        for start in range(0, len(ids), chunk_size):
            rows = self.run_query(cypher, {"ids": [str(node_id) for node_id in ids[start : start + chunk_size]]})
            for row in rows:
                output[int(row["index_id"])] = NodeInfo(
                    index_id=int(row["index_id"]),
                    labels=list(row.get("labels") or []),
                    node_type=row.get("node_type"),
                    path=row.get("path"),
                    cmd=row.get("cmd"),
                    src_addr=row.get("src_addr"),
                    src_port=row.get("src_port"),
                    dst_addr=row.get("dst_addr"),
                    dst_port=row.get("dst_port"),
                    anomaly_score=row.get("anomaly_score"),
                    predicted_anomalous=row.get("predicted_anomalous"),
                )
        for node_id in ids:
            output.setdefault(node_id, NodeInfo(index_id=node_id))
        return output


class Neo4jCprDepImpactAdapter(Neo4jDepImpactAdapter):
    """Adapter for the CPR/HM_CPR relationship-type Neo4j layout."""

    def __init__(
        self,
        config: Neo4jConnectionConfig,
        rel_types: Iterable[str] | None = None,
        hm_rel_types: Iterable[str] | None = None,
        reverse_ops: set[str] | None = None,
    ) -> None:
        super().__init__(config, reverse_ops=reverse_ops)
        discovered_hm_rel_types: tuple[str, ...] = ()
        auto_discovered = rel_types is None and hm_rel_types is None
        discovered_any = False
        if auto_discovered:
            discovered_rel_types, discovered_hm_rel_types = self.discover_cpr_rel_types()
            discovered_any = bool(discovered_rel_types or discovered_hm_rel_types)
            raw_rel_types = discovered_rel_types if discovered_any else DEFAULT_CPR_REL_TYPES
        else:
            raw_rel_types = DEFAULT_CPR_REL_TYPES if rel_types is None else rel_types
        configured = _normalize_rel_types(raw_rel_types)
        normal_rel_types = tuple(rel_type for rel_type in configured if not rel_type.startswith("HM_"))
        hm_from_configured = tuple(rel_type for rel_type in configured if rel_type.startswith("HM_"))
        if hm_rel_types is None:
            if auto_discovered and discovered_any:
                default_hm_rel_types = discovered_hm_rel_types
            else:
                default_hm_rel_types = DEFAULT_HM_CPR_REL_TYPES if rel_types is None else tuple(
                    f"HM_{rel_type}" for rel_type in normal_rel_types
                )
            hm_rel_types = (*hm_from_configured, *default_hm_rel_types)
        else:
            hm_rel_types = (*hm_from_configured, *hm_rel_types)
        self.normal_rel_types = _normalize_rel_types(normal_rel_types)
        self.hm_rel_types = _normalize_rel_types(hm_rel_types)
        self.backward_rel_types = _normalize_rel_types((*self.normal_rel_types, *self.hm_rel_types))
        self.forward_rel_types = _normalize_rel_types((*self.hm_rel_types, *self.normal_rel_types))
        if not self.backward_rel_types:
            raise ValueError("At least one CPR relationship type is required.")

    def __enter__(self) -> "Neo4jCprDepImpactAdapter":
        return self

    def discover_cpr_rel_types(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        rows = self.run_query(
            """
            CALL db.relationshipTypes() YIELD relationshipType
            RETURN relationshipType
            ORDER BY relationshipType
            """,
            {},
        )
        normal, hm = _discoverable_cpr_rel_types(row["relationshipType"] for row in rows)
        counts = self._relationship_type_counts((*normal, *hm))
        return _filter_nonzero_rel_types(normal, counts), _filter_nonzero_rel_types(hm, counts)

    def _relationship_type_counts(self, rel_types: Iterable[str]) -> dict[str, int]:
        normalized = _normalize_rel_types(rel_types)
        if not normalized:
            return {}
        stats_counts = self._relationship_type_counts_from_stats(normalized)
        if stats_counts is not None:
            return stats_counts
        return self._relationship_type_counts_by_match(normalized)

    def _relationship_type_counts_from_stats(self, rel_types: tuple[str, ...]) -> dict[str, int] | None:
        try:
            rows = self.run_query(
                """
                CALL db.stats.retrieve('GRAPH COUNTS') YIELD data
                RETURN data
                """,
                {},
            )
        except Exception:
            return None
        if not rows:
            return None
        relationships = rows[0].get("data", {}).get("relationships", [])
        counts: dict[str, int] = {rel_type: 0 for rel_type in rel_types}
        wanted = set(rel_types)
        for entry in relationships:
            rel_type = entry.get("relationshipType")
            if rel_type not in wanted:
                continue
            if "startLabel" in entry or "endLabel" in entry:
                continue
            counts[rel_type] = int(entry.get("count") or 0)
        return counts

    def _relationship_type_counts_by_match(self, rel_types: tuple[str, ...]) -> dict[str, int]:
        branches = [
            f"MATCH ()-[r:`{rel_type}`]->() RETURN '{rel_type}' AS relationshipType, count(r) AS rel_count"
            for rel_type in rel_types
        ]
        rows = self.run_query(
            """
            CALL () {
            """
            + "\n            UNION ALL\n            ".join(branches)
            + """
            }
            RETURN relationshipType, rel_count
            """,
            {},
        )
        return {row["relationshipType"]: int(row["rel_count"]) for row in rows}

    def fetch_poi_event(
        self,
        *,
        event_id: str | int | None = None,
        event_uuid: str | None = None,
    ) -> CausalEvent:
        if event_id is None and event_uuid is None:
            raise ValueError("Either event_id or event_uuid is required.")
        prefixed_rel_type: str | None = None
        raw_event_id = event_id
        if event_id is not None:
            prefixed_rel_type, raw_event_id = self._split_prefixed_event_id(str(event_id))
        rel_types = (prefixed_rel_type,) if prefixed_rel_type is not None else self.forward_rel_types
        if event_uuid is not None:
            where = "r.event_uuid = $event_uuid"
            params: dict[str, Any] = {"event_uuid": str(event_uuid)}
        else:
            try:
                event_id_value: int | str = int(str(raw_event_id))
                where = "r._id = $event_id"
            except ValueError:
                event_id_value = str(raw_event_id)
                where = "toString(r._id) = $event_id"
            params = {"event_id": event_id_value}
        cypher = self._cpr_poi_cypher(rel_types, where=where, node_label=self.config.node_label)
        rows = self.run_query(cypher, params)
        if not rows:
            raise LookupError(f"POI event not found: event_id={event_id!r}, event_uuid={event_uuid!r}")
        row = rows[0]
        return make_causal_event(
            event_id=row["event_id"],
            event_uuid=row.get("event_uuid"),
            raw_src=row["raw_src"],
            raw_dst=row["raw_dst"],
            operation=row["operation"],
            timestamp_rec=row["timestamp_rec"],
            reverse_ops=self.reverse_ops,
        )

    def expand_backward(self, states: list[ExpansionState], limit: int) -> list[CausalEvent]:
        return self._expand_cpr(states, limit, direction="backward")

    def expand_forward(self, states: list[ExpansionState], limit: int) -> list[CausalEvent]:
        return self._expand_cpr(states, limit, direction="forward")

    def _expand_cpr(self, states: list[ExpansionState], limit: int, direction: str) -> list[CausalEvent]:
        if not states:
            return []
        if direction == "backward":
            rel_types = self.backward_rel_types
            time_predicate = "r.timestamp_rec >= f.low_ts AND r.timestamp_rec < f.high_ts"
            order = "timestamp_rec DESC, hm_priority DESC, event_id"
        elif direction == "forward":
            rel_types = self.forward_rel_types
            time_predicate = "r.timestamp_rec > f.low_ts AND r.timestamp_rec <= f.high_ts"
            order = "hm_priority DESC, timestamp_rec ASC, event_id"
        else:
            raise ValueError(f"Unknown expansion direction: {direction}")
        cypher = self._cpr_expand_cypher(
            rel_types,
            direction=direction,
            reverse_ops=self.reverse_ops,
            time_predicate=time_predicate,
            order=order,
        )
        params = {
            "states": [
                {
                    "node": str(int(state.node)),
                    "low_ts": int(state.low_ts),
                    "high_ts": int(state.high_ts),
                }
                for state in states
            ],
            "limit": int(limit),
        }
        rows = self.run_query(cypher, params)
        events: list[CausalEvent] = []
        for row in rows:
            events.append(
                make_causal_event(
                    event_id=row["event_id"],
                    event_uuid=row.get("event_uuid"),
                    raw_src=row["raw_src"],
                    raw_dst=row["raw_dst"],
                    operation=row["operation"],
                    timestamp_rec=row["timestamp_rec"],
                    reverse_ops=self.reverse_ops,
                )
            )
        return events

    @staticmethod
    def _split_prefixed_event_id(event_id: str) -> tuple[str | None, str]:
        if ":" not in event_id:
            return None, event_id
        rel_type, raw_event_id = event_id.split(":", 1)
        rel_type = _normalize_rel_types([rel_type])[0]
        return rel_type, raw_event_id

    @staticmethod
    def _cpr_poi_cypher(rel_types: Iterable[str], *, where: str, node_label: str) -> str:
        branches = [
            Neo4jCprDepImpactAdapter._cpr_poi_branch(rel_type, where=where, node_label=node_label)
            for rel_type in rel_types
        ]
        return """
        CALL () {
        """ + "\n        UNION ALL\n".join(branches) + """
        }
        RETURN event_id, event_uuid, raw_src, raw_dst, operation, timestamp_rec, hm_priority
        ORDER BY hm_priority DESC, timestamp_rec ASC, event_id
        LIMIT 2
        """

    @staticmethod
    def _cpr_poi_branch(rel_type: str, *, where: str, node_label: str) -> str:
        hm_priority = 1 if rel_type.startswith("HM_") else 0
        operation = _cpr_operation_from_rel_type(rel_type)
        return f"""
          MATCH (src:`{node_label}`)-[r:`{rel_type}`]->(dst:`{node_label}`)
          WHERE {where}
          RETURN '{rel_type}:' + toString(coalesce(r._id, elementId(r))) AS event_id,
                 r.event_uuid AS event_uuid,
                 coalesce(r.src_index_id, src.index_id) AS raw_src,
                 coalesce(r.dst_index_id, dst.index_id) AS raw_dst,
                 '{operation}' AS operation,
                 r.timestamp_rec AS timestamp_rec,
                 {hm_priority} AS hm_priority
        """

    @staticmethod
    def _cpr_expand_cypher(
        rel_types: Iterable[str],
        *,
        direction: str,
        reverse_ops: set[str],
        time_predicate: str,
        order: str,
    ) -> str:
        branches = [
            Neo4jCprDepImpactAdapter._cpr_expand_branch(
                rel_type,
                index_property=Neo4jCprDepImpactAdapter._cpr_index_property(
                    rel_type,
                    direction=direction,
                    reverse_ops=reverse_ops,
                ),
                reverse=normalize_operation(_cpr_operation_from_rel_type(rel_type)) in reverse_ops,
                time_predicate=time_predicate,
            )
            for rel_type in rel_types
        ]
        return """
        UNWIND $states AS f
        CALL (f) {
        """ + "\n        UNION ALL\n".join(branches) + f"""
        }}
        RETURN event_id, event_uuid, raw_src, raw_dst, causal_src, causal_dst, operation, timestamp_rec, hm_priority
        ORDER BY {order}
        LIMIT $limit
        """

    @staticmethod
    def _cpr_expand_branch(
        rel_type: str,
        *,
        index_property: str,
        reverse: bool,
        time_predicate: str,
    ) -> str:
        hm_priority = 1 if rel_type.startswith("HM_") else 0
        operation = _cpr_operation_from_rel_type(rel_type)
        causal_src = "r.dst_index_id" if reverse else "r.src_index_id"
        causal_dst = "r.src_index_id" if reverse else "r.dst_index_id"
        return f"""
          MATCH ()-[r:`{rel_type}`]->()
          WHERE {index_property} = f.node
            AND {time_predicate}
          RETURN '{rel_type}:' + toString(coalesce(r._id, elementId(r))) AS event_id,
                 r.event_uuid AS event_uuid,
                 r.src_index_id AS raw_src,
                 r.dst_index_id AS raw_dst,
                 {causal_src} AS causal_src,
                 {causal_dst} AS causal_dst,
                 '{operation}' AS operation,
                 r.timestamp_rec AS timestamp_rec,
                 {hm_priority} AS hm_priority
        """

    @staticmethod
    def _cpr_index_property(rel_type: str, *, direction: str, reverse_ops: set[str]) -> str:
        reverse = normalize_operation(_cpr_operation_from_rel_type(rel_type)) in reverse_ops
        if direction == "backward":
            return "r.src_index_id" if reverse else "r.dst_index_id"
        if direction == "forward":
            return "r.dst_index_id" if reverse else "r.src_index_id"
        raise ValueError(f"Unknown expansion direction: {direction}")


def recommended_index_cypher(rel_type: str = "EVENT", node_label: str = "TheiaNode") -> list[str]:
    return [
        f"CREATE RANGE INDEX depimpact_node_index_id IF NOT EXISTS FOR (n:`{node_label}`) ON (n.index_id);",
        f"CREATE RANGE INDEX depimpact_event_timestamp IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r.timestamp_rec);",
        f"CREATE RANGE INDEX depimpact_event_src_ts IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r.src_index_id, r.timestamp_rec);",
        f"CREATE RANGE INDEX depimpact_event_dst_ts IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r.dst_index_id, r.timestamp_rec);",
        f"CREATE RANGE INDEX depimpact_event_id IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r._id);",
        f"CREATE RANGE INDEX depimpact_event_uuid IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r.event_uuid);",
    ]


def recommended_cpr_index_cypher(
    rel_types: Iterable[str] | None = None,
    hm_rel_types: Iterable[str] | None = None,
    node_label: str = "TheiaNode",
) -> list[str]:
    configured = _normalize_rel_types(DEFAULT_CPR_REL_TYPES if rel_types is None else rel_types)
    normal = tuple(rel_type for rel_type in configured if not rel_type.startswith("HM_"))
    hm_from_configured = tuple(rel_type for rel_type in configured if rel_type.startswith("HM_"))
    if hm_rel_types is None:
        default_hm_rel_types = DEFAULT_HM_CPR_REL_TYPES if rel_types is None else tuple(
            f"HM_{rel_type}" for rel_type in normal
        )
        hm_rel_types = (*hm_from_configured, *default_hm_rel_types)
    else:
        hm_rel_types = (*hm_from_configured, *hm_rel_types)
    normal = _normalize_rel_types(normal)
    hm = _normalize_rel_types(hm_rel_types)
    statements = [
        f"CREATE RANGE INDEX depimpact_node_index_id IF NOT EXISTS FOR (n:`{node_label}`) ON (n.index_id);"
    ]
    for rel_type in _normalize_rel_types((*normal, *hm)):
        suffix = rel_type.lower()
        statements.extend(
            [
                f"CREATE RANGE INDEX depimpact_{suffix}_timestamp IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r.timestamp_rec);",
                f"CREATE RANGE INDEX depimpact_{suffix}_src_ts IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r.src_index_id, r.timestamp_rec);",
                f"CREATE RANGE INDEX depimpact_{suffix}_dst_ts IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r.dst_index_id, r.timestamp_rec);",
                f"CREATE RANGE INDEX depimpact_{suffix}_id IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r._id);",
                f"CREATE RANGE INDEX depimpact_{suffix}_uuid IF NOT EXISTS FOR ()-[r:`{rel_type}`]-() ON (r.event_uuid);",
            ]
        )
    return statements
