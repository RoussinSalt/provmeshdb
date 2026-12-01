from __future__ import annotations

from collections.abc import Iterable, Iterator
from time import perf_counter
from typing import Any

from .normalize import (
    EXEC_OPS,
    NET_RECV_OPS,
    NET_SEND_OPS,
    PROC_CREATE_OPS,
    READ_OPS,
    SELF_UPDATE_OPS,
    SIGNAL_OPS,
    WRITE_OPS,
)


class NoDozeNeo4jClient:
    def __init__(
        self,
        *,
        uri: str,
        database: str | None,
        user: str | None = None,
        password: str | None = None,
        node_label: str = "CadetsNode",
    ) -> None:
        try:
            from neo4j import GraphDatabase
        except ModuleNotFoundError as exc:
            raise RuntimeError("Missing neo4j driver. Install the neo4j Python package.") from exc

        auth = None if user is None else (user, "" if password is None else password)
        self._driver = GraphDatabase.driver(uri, auth=auth)
        self.database = database
        self.node_label = node_label
        self.timings: list[dict[str, Any]] = []

    def close(self) -> None:
        self._driver.close()

    def session(self):
        if self.database:
            return self._driver.session(database=self.database)
        return self._driver.session()

    def reset_timings(self) -> None:
        self.timings.clear()

    def timing_summary(self) -> dict[str, Any]:
        by_name: dict[str, dict[str, Any]] = {}
        total_ms = 0.0
        for item in self.timings:
            elapsed = float(item.get("elapsed_ms") or 0.0)
            total_ms += elapsed
            name = str(item.get("name") or "unknown")
            bucket = by_name.setdefault(name, {"calls": 0, "elapsed_ms": 0.0, "rows": 0})
            bucket["calls"] += 1
            bucket["elapsed_ms"] += elapsed
            bucket["rows"] += int(item.get("rows") or 0)
        return {"total_ms": total_ms, "by_name": by_name, "calls": len(self.timings)}

    def healthcheck(self) -> dict[str, Any]:
        started = perf_counter()
        rows = 0
        with self.session() as session:
            row = session.run("RETURN 1 AS ok").single()
            rows = 1 if row else 0
        self._record_timing("healthcheck", started, rows)
        return {"ok": row["ok"] if row else None}

    def schema_summary(self) -> dict[str, Any]:
        cypher = f"""
        MATCH (n:`{self.node_label}`)
        WITH count(n) AS nodes
        MATCH ()-[r:EVENT]->()
        RETURN nodes,
               count(r) AS events,
               min(r.timestamp_rec) AS min_ts,
               max(r.timestamp_rec) AS max_ts
        """
        started = perf_counter()
        rows = 0
        with self.session() as session:
            row = session.run(cypher).single()
            rows = 1 if row else 0
        self._record_timing("schema_summary", started, rows)
        return dict(row) if row else {}

    def score_stats(self, *, quantile: float = 0.99) -> dict[str, Any]:
        cypher = f"""
        MATCH (n:`{self.node_label}`)
        WITH toFloat(n.anomaly_score) AS s
        WHERE s IS NOT NULL
        RETURN count(s) AS scored_nodes,
               min(s) AS score_min,
               percentileCont(s, $quantile) AS score_quantile,
               max(s) AS score_max,
               $quantile AS quantile
        """
        started = perf_counter()
        rows = 0
        with self.session() as session:
            row = session.run(cypher, {"quantile": float(quantile)}).single()
            rows = 1 if row else 0
        self._record_timing("score_stats", started, rows)
        return dict(row) if row else {}

    def get_event_by_id(self, event_id: str | int) -> dict[str, Any] | None:
        cypher = f"""
        MATCH (src:`{self.node_label}`)-[r:EVENT]->(dst:`{self.node_label}`)
        WHERE r._id = $event_id
        RETURN {self._event_projection()}
        LIMIT 1
        """
        try:
            event_id_param: str | int = int(event_id)
        except (TypeError, ValueError):
            event_id_param = str(event_id)
        started = perf_counter()
        rows = 0
        with self.session() as session:
            row = session.run(cypher, {"event_id": event_id_param}).single()
            rows = 1 if row else 0
        self._record_timing("get_event_by_id", started, rows)
        return dict(row) if row else None

    def get_event_by_uuid(self, event_uuid: str) -> dict[str, Any] | None:
        cypher = f"""
        MATCH (src:`{self.node_label}`)-[r:EVENT]->(dst:`{self.node_label}`)
        WHERE r.event_uuid = $event_uuid
        RETURN {self._event_projection()}
        LIMIT 1
        """
        started = perf_counter()
        rows = 0
        with self.session() as session:
            row = session.run(cypher, {"event_uuid": event_uuid}).single()
            rows = 1 if row else 0
        self._record_timing("get_event_by_uuid", started, rows)
        return dict(row) if row else None

    def iter_incident_events(
        self,
        *,
        frontier: Iterable[str | int],
        start_ns: int,
        end_ns: int,
        include_ops: Iterable[str] | None = None,
        limit: int = 5000,
    ) -> Iterator[dict[str, Any]]:
        ids = [str(item) for item in dict.fromkeys(frontier)]
        if not ids:
            return
        ops = sorted(str(op) for op in include_ops) if include_ops else None
        cypher = f"""
        UNWIND $frontier AS id
        MATCH (cur:`{self.node_label}` {{index_id: id}})
        MATCH (cur)-[r:EVENT]-(other:`{self.node_label}`)
        WHERE r.timestamp_rec >= $start_ns
          AND r.timestamp_rec <= $end_ns
          AND ($include_ops IS NULL OR r.operation IN $include_ops)
        WITH DISTINCT r
        WITH r, startNode(r) AS src, endNode(r) AS dst
        RETURN {self._event_projection()}
        ORDER BY timestamp_rec, event_id
        LIMIT $limit
        """
        params = {
            "frontier": ids,
            "start_ns": int(start_ns),
            "end_ns": int(end_ns),
            "include_ops": ops,
            "limit": int(limit),
        }
        started = perf_counter()
        rows_seen = 0
        with self.session() as session:
            try:
                for row in session.run(cypher, params):
                    rows_seen += 1
                    yield dict(row)
            finally:
                self._record_timing(
                    "iter_incident_events",
                    started,
                    rows_seen,
                    extra={"frontier_size": len(ids), "limit": int(limit)},
                )

    def iter_causal_events(
        self,
        *,
        frontier: Iterable[str | int],
        direction: str,
        start_ns: int,
        end_ns: int,
        include_ops: Iterable[str] | None = None,
        limit: int = 5000,
    ) -> Iterator[dict[str, Any]]:
        if direction not in {"backward", "forward"}:
            raise ValueError(f"direction must be backward or forward, got {direction!r}")
        ids = [str(item) for item in dict.fromkeys(frontier)]
        if not ids:
            return
        ops = sorted(str(op) for op in include_ops) if include_ops else None
        src_role = _cypher_endpoint_role_condition("src", "dst", endpoint_is_raw_src=True, direction=direction)
        dst_role = _cypher_endpoint_role_condition("dst", "src", endpoint_is_raw_src=False, direction=direction)
        cypher = f"""
        UNWIND $frontier AS id
        CALL (id) {{
          MATCH (src:`{self.node_label}`)-[r:EVENT]->(dst:`{self.node_label}`)
          WHERE r.src_index_id = id
            AND r.timestamp_rec >= $start_ns
            AND r.timestamp_rec <= $end_ns
            AND ($include_ops IS NULL OR r.operation IN $include_ops)
          WITH src, dst, r,
               replace(toUpper(coalesce(r.operation, 'UNKNOWN')), 'EVENT_', '') AS op
          WHERE ({src_role})
          RETURN r, src, dst
          UNION ALL
          MATCH (src:`{self.node_label}`)-[r:EVENT]->(dst:`{self.node_label}`)
          WHERE r.dst_index_id = id
            AND r.timestamp_rec >= $start_ns
            AND r.timestamp_rec <= $end_ns
            AND ($include_ops IS NULL OR r.operation IN $include_ops)
          WITH src, dst, r,
               replace(toUpper(coalesce(r.operation, 'UNKNOWN')), 'EVENT_', '') AS op
          WHERE ({dst_role})
          RETURN r, src, dst
        }}
        WITH DISTINCT r, src, dst
        RETURN {self._event_projection()}
        ORDER BY timestamp_rec, event_id
        LIMIT $limit
        """
        params = {
            "frontier": ids,
            "start_ns": int(start_ns),
            "end_ns": int(end_ns),
            "include_ops": ops,
            "limit": int(limit),
        }
        started = perf_counter()
        rows_seen = 0
        with self.session() as session:
            try:
                for row in session.run(cypher, params):
                    rows_seen += 1
                    yield dict(row)
            finally:
                self._record_timing(
                    "iter_causal_events",
                    started,
                    rows_seen,
                    extra={
                        "direction": direction,
                        "frontier_size": len(ids),
                        "limit": int(limit),
                    },
                )

    def find_candidate_events(
        self,
        *,
        endpoint_ids: Iterable[str | int],
        start_ns: int,
        end_ns: int,
        operations: Iterable[str] | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        ids = [str(item) for item in dict.fromkeys(endpoint_ids)]
        if not ids:
            return []
        ops = sorted(str(op) for op in operations) if operations else None
        if len(ids) == 1:
            endpoint_filter = "src.index_id IN $endpoint_ids OR dst.index_id IN $endpoint_ids"
        else:
            endpoint_filter = "src.index_id IN $endpoint_ids AND dst.index_id IN $endpoint_ids"
        cypher = f"""
        MATCH (src:`{self.node_label}`)-[r:EVENT]->(dst:`{self.node_label}`)
        WHERE r.timestamp_rec >= $start_ns
          AND r.timestamp_rec <= $end_ns
          AND ({endpoint_filter})
          AND ($operations IS NULL OR r.operation IN $operations)
        RETURN {self._event_projection()},
               coalesce(toFloat(src.anomaly_score), 0.0)
               + coalesce(toFloat(dst.anomaly_score), 0.0) AS endpoint_score_sum
        ORDER BY endpoint_score_sum DESC, r.timestamp_rec ASC, event_id ASC
        LIMIT $limit
        """
        params = {
            "endpoint_ids": ids,
            "start_ns": int(start_ns),
            "end_ns": int(end_ns),
            "operations": ops,
            "limit": int(limit),
        }
        started = perf_counter()
        with self.session() as session:
            rows = [dict(row) for row in session.run(cypher, params)]
        self._record_timing(
            "find_candidate_events",
            started,
            len(rows),
            extra={"endpoint_count": len(ids), "limit": int(limit)},
        )
        return rows

    def find_low_risk_events(
        self,
        *,
        start_ns: int,
        end_ns: int,
        operations: Iterable[str] | None = None,
        exclude_windows: Iterable[tuple[int, int]] | None = None,
        exclude_terms: Iterable[str] | None = None,
        max_raw_score: float = 0.1,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        ops = sorted(str(op) for op in operations) if operations else None
        windows = [[int(start), int(end)] for start, end in (exclude_windows or [])]
        terms = sorted({str(term).lower() for term in (exclude_terms or []) if str(term).strip()})
        cypher = f"""
        MATCH (src:`{self.node_label}`)-[r:EVENT]->(dst:`{self.node_label}`)
        WHERE r.timestamp_rec >= $start_ns
          AND r.timestamp_rec <= $end_ns
          AND ($operations IS NULL OR r.operation IN $operations)
          AND none(window IN $exclude_windows
                   WHERE r.timestamp_rec >= window[0] AND r.timestamp_rec <= window[1])
        WITH r, src, dst,
             coalesce(toFloat(src.anomaly_score), 0.0) AS src_score,
             coalesce(toFloat(dst.anomaly_score), 0.0) AS dst_score
        WHERE src_score <= $max_raw_score
          AND dst_score <= $max_raw_score
          AND coalesce(src.predicted_anomalous, false) = false
          AND coalesce(dst.predicted_anomalous, false) = false
          AND coalesce(src.ground_truth_malicious, false) = false
          AND coalesce(dst.ground_truth_malicious, false) = false
          AND none(term IN $exclude_terms WHERE
              toLower(coalesce(src.path, '')) CONTAINS term OR
              toLower(coalesce(dst.path, '')) CONTAINS term OR
              toLower(coalesce(src.cmd, '')) CONTAINS term OR
              toLower(coalesce(dst.cmd, '')) CONTAINS term OR
              toLower(coalesce(src.src_addr, '')) CONTAINS term OR
              toLower(coalesce(src.dst_addr, '')) CONTAINS term OR
              toLower(coalesce(dst.src_addr, '')) CONTAINS term OR
              toLower(coalesce(dst.dst_addr, '')) CONTAINS term)
        RETURN {self._event_projection()},
               src_score + dst_score AS endpoint_score_sum
        ORDER BY endpoint_score_sum ASC, r.timestamp_rec ASC, event_id ASC
        LIMIT $limit
        """
        params = {
            "start_ns": int(start_ns),
            "end_ns": int(end_ns),
            "operations": ops,
            "exclude_windows": windows,
            "exclude_terms": terms,
            "max_raw_score": float(max_raw_score),
            "limit": int(limit),
        }
        started = perf_counter()
        with self.session() as session:
            rows = [dict(row) for row in session.run(cypher, params)]
        self._record_timing(
            "find_low_risk_events",
            started,
            len(rows),
            extra={"limit": int(limit), "max_raw_score": float(max_raw_score)},
        )
        return rows

    def _record_timing(
        self,
        name: str,
        started: float,
        rows: int,
        *,
        extra: dict[str, Any] | None = None,
    ) -> None:
        item = {
            "name": name,
            "elapsed_ms": (perf_counter() - started) * 1000.0,
            "rows": int(rows),
        }
        if extra:
            item.update(extra)
        self.timings.append(item)

    @staticmethod
    def _event_projection() -> str:
        return """
               r._id AS event_id,
               r.event_uuid AS event_uuid,
               r.operation AS operation,
               r.timestamp_rec AS timestamp_rec,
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


def _cypher_endpoint_role_condition(
    endpoint: str,
    other: str,
    *,
    endpoint_is_raw_src: bool | str,
    direction: str,
) -> str:
    if direction == "backward":
        return _cypher_endpoint_is_flow_dst(endpoint, other, endpoint_is_raw_src=endpoint_is_raw_src)
    if direction == "forward":
        return _cypher_endpoint_is_flow_src(endpoint, other, endpoint_is_raw_src=endpoint_is_raw_src)
    raise ValueError(f"Unknown expansion direction: {direction!r}")


def _cypher_endpoint_is_flow_src(endpoint: str, other: str, *, endpoint_is_raw_src: bool | str) -> str:
    raw_src = _bool_expr(endpoint_is_raw_src)
    return f"""
    (
      (op IN {_cypher_list(READ_OPS)} AND {_is_data(endpoint)} AND {_is_subject(other)})
      OR (op IN {_cypher_list(EXEC_OPS)} AND (
            ({_is_file(endpoint)} AND {_is_subject(other)})
            OR ({_is_subject(endpoint)} AND {_is_subject(other)} AND {raw_src})
          ))
      OR (op IN {_cypher_list(NET_RECV_OPS)} AND {_is_netflow(endpoint)} AND {_is_subject(other)})
      OR (op IN {_cypher_list(WRITE_OPS)} AND {_is_subject(endpoint)} AND {_is_data(other)})
      OR (op IN {_cypher_list(NET_SEND_OPS)} AND {_is_subject(endpoint)} AND {_is_netflow(other)})
      OR (op IN {_cypher_list(PROC_CREATE_OPS)} AND {_is_subject(endpoint)} AND {_is_subject(other)} AND {raw_src})
      OR (op IN {_cypher_list(SIGNAL_OPS)} AND {_is_subject(endpoint)} AND {_is_subject(other)} AND {raw_src})
      OR (op IN {_cypher_list(SELF_UPDATE_OPS)} AND {_is_subject(endpoint)})
    )
    """


def _cypher_endpoint_is_flow_dst(endpoint: str, other: str, *, endpoint_is_raw_src: bool | str) -> str:
    raw_dst = _not_bool_expr(endpoint_is_raw_src)
    return f"""
    (
      (op IN {_cypher_list(READ_OPS)} AND {_is_subject(endpoint)} AND {_is_data(other)})
      OR (op IN {_cypher_list(EXEC_OPS)} AND (
            ({_is_subject(endpoint)} AND {_is_file(other)})
            OR ({_is_subject(endpoint)} AND {_is_subject(other)} AND {raw_dst})
          ))
      OR (op IN {_cypher_list(NET_RECV_OPS)} AND {_is_subject(endpoint)} AND {_is_netflow(other)})
      OR (op IN {_cypher_list(WRITE_OPS)} AND {_is_data(endpoint)} AND {_is_subject(other)})
      OR (op IN {_cypher_list(NET_SEND_OPS)} AND {_is_netflow(endpoint)} AND {_is_subject(other)})
      OR (op IN {_cypher_list(PROC_CREATE_OPS)} AND {_is_subject(endpoint)} AND {_is_subject(other)} AND {raw_dst})
      OR (op IN {_cypher_list(SIGNAL_OPS)} AND {_is_subject(endpoint)} AND {_is_subject(other)} AND {raw_dst})
      OR (op IN {_cypher_list(SELF_UPDATE_OPS)} AND {_is_subject(endpoint)})
    )
    """


def _is_subject(alias: str) -> str:
    return f"toLower(coalesce({alias}.node_type, '')) = 'subject'"


def _is_file(alias: str) -> str:
    return f"toLower(coalesce({alias}.node_type, '')) = 'file'"


def _is_netflow(alias: str) -> str:
    return f"toLower(coalesce({alias}.node_type, '')) = 'netflow'"


def _is_data(alias: str) -> str:
    return f"({_is_file(alias)} OR {_is_netflow(alias)})"


def _cypher_list(values: Iterable[str]) -> str:
    return "[" + ", ".join(repr(value.upper()) for value in sorted(values)) + "]"


def _bool_expr(value: bool | str) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return f"({value})"


def _not_bool_expr(value: bool | str) -> str:
    if isinstance(value, bool):
        return "false" if value else "true"
    return f"(NOT ({value}))"
