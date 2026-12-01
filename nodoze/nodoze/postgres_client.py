from __future__ import annotations

import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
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


try:
    import psycopg
    from psycopg.rows import dict_row
except ModuleNotFoundError:
    deps_path = Path(__file__).resolve().parents[1] / ".deps"
    if deps_path.exists():
        sys.path.insert(0, str(deps_path))
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Missing psycopg. Install the psycopg Python package."
        ) from exc


class NoDozePostgresClient:
    """PostgreSQL accessors for normalized provenance events."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 55432,
        database: str = "cadets_e3_with_score",
        user: str = "postgres",
        password: str | None = "postgres",
        connect_timeout: int = 10,
        incident_strategy: str = "time_window_frontier",
    ) -> None:
        if incident_strategy not in {"time_window_frontier", "adjacency_first", "adjacency_store"}:
            raise ValueError(
                "incident_strategy must be one of: time_window_frontier, adjacency_first, adjacency_store"
            )
        self.host = host
        self.port = int(port)
        self.database = database
        self.user = user
        self.password = password
        self.incident_strategy = incident_strategy
        self.timings: list[dict[str, Any]] = []
        self._conn = psycopg.connect(
            host=host,
            port=self.port,
            dbname=database,
            user=user,
            password=password,
            connect_timeout=connect_timeout,
            row_factory=dict_row,
        )
        self._conn.read_only = True

    def close(self) -> None:
        self._conn.close()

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
        with self._conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            row = cur.fetchone()
        self._record_timing("healthcheck", started, 1 if row else 0)
        return {"ok": row["ok"] if row else None}

    def schema_summary(self) -> dict[str, Any]:
        sql = """
        SELECT
          (SELECT count(*) FROM subject_node_table)
        + (SELECT count(*) FROM file_node_table)
        + (SELECT count(*) FROM netflow_node_table) AS nodes,
          count(*) AS events,
          min(timestamp_rec) AS min_ts,
          max(timestamp_rec) AS max_ts
        FROM event_table
        """
        started = perf_counter()
        with self._conn.cursor() as cur:
            cur.execute(sql)
            row = cur.fetchone()
        self._record_timing("schema_summary", started, 1 if row else 0)
        return dict(row) if row else {}

    def score_stats(self, *, quantile: float = 0.99) -> dict[str, Any]:
        sql = """
        WITH scores AS (
          SELECT anomaly_score AS s FROM subject_node_table WHERE anomaly_score IS NOT NULL
          UNION ALL
          SELECT anomaly_score AS s FROM file_node_table WHERE anomaly_score IS NOT NULL
          UNION ALL
          SELECT anomaly_score AS s FROM netflow_node_table WHERE anomaly_score IS NOT NULL
        )
        SELECT count(*) AS scored_nodes,
               min(s) AS score_min,
               percentile_cont(%(quantile)s) WITHIN GROUP (ORDER BY s) AS score_quantile,
               max(s) AS score_max,
               %(quantile)s::double precision AS quantile
        FROM scores
        """
        started = perf_counter()
        with self._conn.cursor() as cur:
            cur.execute(sql, {"quantile": float(quantile)})
            row = cur.fetchone()
        self._record_timing("score_stats", started, 1 if row else 0)
        return dict(row) if row else {}

    def get_event_by_id(self, event_id: str | int) -> dict[str, Any] | None:
        sql = f"""
        SELECT {event_projection("e")}
        FROM event_table e
        {node_joins("e")}
        WHERE e._id = %(event_id)s
        LIMIT 1
        """
        try:
            event_id_param: str | int = int(event_id)
        except (TypeError, ValueError):
            event_id_param = str(event_id)
        started = perf_counter()
        with self._conn.cursor() as cur:
            cur.execute(sql, {"event_id": event_id_param})
            row = cur.fetchone()
        self._record_timing("get_event_by_id", started, 1 if row else 0)
        return dict(row) if row else None

    def get_event_by_uuid(self, event_uuid: str) -> dict[str, Any] | None:
        sql = f"""
        SELECT {event_projection("e")}
        FROM event_table e
        {node_joins("e")}
        WHERE e.event_uuid = %(event_uuid)s
        LIMIT 1
        """
        started = perf_counter()
        with self._conn.cursor() as cur:
            cur.execute(sql, {"event_uuid": str(event_uuid)})
            row = cur.fetchone()
        self._record_timing("get_event_by_uuid", started, 1 if row else 0)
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
        op_filter = "TRUE" if not ops else "e.operation = ANY(%(include_ops)s)"
        if self.incident_strategy == "adjacency_store":
            incident_sql = _adjacency_store_incident_sql(op_filter)
        elif self.incident_strategy == "adjacency_first":
            incident_sql = _adjacency_first_incident_sql(op_filter)
        else:
            incident_sql = _time_window_frontier_incident_sql(op_filter)

        sql = f"""
        WITH {incident_sql},
        dedup AS (
          SELECT DISTINCT ON (_id) *
          FROM incident
          ORDER BY _id
        ),
        matched AS (
          SELECT *
          FROM dedup
          ORDER BY timestamp_rec ASC, _id ASC
          LIMIT %(limit)s
        )
        SELECT {event_projection("e")}
        FROM matched e
        {node_joins("e")}
        ORDER BY timestamp_rec ASC, event_id ASC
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
        with self._conn.cursor() as cur:
            try:
                cur.execute(sql, params)
                for row in cur:
                    rows_seen += 1
                    yield dict(row)
            finally:
                self._record_timing(
                    "iter_incident_events",
                    started,
                    rows_seen,
                    extra={
                        "frontier_size": len(ids),
                        "limit": int(limit),
                        "incident_strategy": self.incident_strategy,
                    },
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
        op_filter = "TRUE" if not ops else "e.operation = ANY(%(include_ops)s)"
        if self.incident_strategy == "adjacency_store":
            incident_sql = _adjacency_store_causal_sql(op_filter, direction)
        elif self.incident_strategy == "adjacency_first":
            incident_sql = _adjacency_first_causal_sql(op_filter, direction)
        else:
            incident_sql = _time_window_frontier_causal_sql(op_filter, direction)

        sql = f"""
        WITH {incident_sql},
        dedup AS (
          SELECT DISTINCT ON (_id) *
          FROM incident
          ORDER BY _id
        ),
        matched AS (
          SELECT *
          FROM dedup
          ORDER BY timestamp_rec ASC, _id ASC
          LIMIT %(limit)s
        )
        SELECT {event_projection("e")}
        FROM matched e
        {node_joins("e")}
        ORDER BY timestamp_rec ASC, event_id ASC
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
        with self._conn.cursor() as cur:
            try:
                cur.execute(sql, params)
                for row in cur:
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
                        "incident_strategy": self.incident_strategy,
                    },
                )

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


def _time_window_frontier_incident_sql(op_filter: str) -> str:
    return f"""
    frontier(index_id) AS MATERIALIZED (
      SELECT index_id
      FROM unnest(%(frontier)s::text[]) AS input(index_id)
    ),
    filtered_events AS MATERIALIZED (
      SELECT e.*
      FROM event_table e
      WHERE e.timestamp_rec >= %(start_ns)s
        AND e.timestamp_rec <= %(end_ns)s
        AND {op_filter}
    ),
    incident AS MATERIALIZED (
      SELECT e.*
      FROM frontier f
      JOIN filtered_events e
        ON (e.src_index_id = f.index_id OR e.dst_index_id = f.index_id)
    )
    """


def _postgres_operation_expr(alias: str = "e") -> str:
    return (
        f"CASE WHEN {alias}.operation IS NULL THEN 'EVENT_UNKNOWN' "
        f"WHEN upper({alias}.operation) LIKE 'EVENT_%%' THEN upper({alias}.operation) "
        f"ELSE 'EVENT_' || upper({alias}.operation) END"
    )


def _time_window_frontier_causal_sql(op_filter: str, direction: str) -> str:
    src_role = _postgres_endpoint_role_condition("src", endpoint_is_raw_src=True, direction=direction)
    dst_role = _postgres_endpoint_role_condition("dst", endpoint_is_raw_src=False, direction=direction)
    return f"""
    frontier(index_id) AS MATERIALIZED (
      SELECT index_id
      FROM unnest(%(frontier)s::text[]) AS input(index_id)
    ),
    filtered_events AS MATERIALIZED (
      SELECT e.*
      FROM event_table e
      WHERE e.timestamp_rec >= %(start_ns)s
        AND e.timestamp_rec <= %(end_ns)s
        AND {op_filter}
    ),
    incident AS MATERIALIZED (
      SELECT e.*
      FROM frontier f
      JOIN filtered_events e
        ON e.src_index_id = f.index_id
      WHERE {src_role}
      UNION ALL
      SELECT e.*
      FROM frontier f
      JOIN filtered_events e
        ON e.dst_index_id = f.index_id
      WHERE {dst_role}
    )
    """


def _adjacency_first_incident_sql(op_filter: str) -> str:
    return f"""
    frontier(index_id) AS MATERIALIZED (
      SELECT index_id
      FROM unnest(%(frontier)s::text[]) AS input(index_id)
    ),
    incident AS MATERIALIZED (
      SELECT e.*
      FROM frontier f
      JOIN LATERAL (
        SELECT e.*
        FROM event_table e
        WHERE e.src_index_id = f.index_id
          AND e.timestamp_rec >= %(start_ns)s
          AND e.timestamp_rec <= %(end_ns)s
          AND {op_filter}
        UNION ALL
        SELECT e.*
        FROM event_table e
        WHERE e.dst_index_id = f.index_id
          AND e.timestamp_rec >= %(start_ns)s
          AND e.timestamp_rec <= %(end_ns)s
          AND {op_filter}
      ) e ON TRUE
    )
    """


def _adjacency_first_causal_sql(op_filter: str, direction: str) -> str:
    src_role = _postgres_endpoint_role_condition("src", endpoint_is_raw_src=True, direction=direction)
    dst_role = _postgres_endpoint_role_condition("dst", endpoint_is_raw_src=False, direction=direction)
    return f"""
    frontier(index_id) AS MATERIALIZED (
      SELECT index_id
      FROM unnest(%(frontier)s::text[]) AS input(index_id)
    ),
    incident AS MATERIALIZED (
      SELECT e.*
      FROM frontier f
      JOIN LATERAL (
        SELECT e.*
        FROM event_table e
        WHERE e.src_index_id = f.index_id
          AND e.timestamp_rec >= %(start_ns)s
          AND e.timestamp_rec <= %(end_ns)s
          AND {op_filter}
          AND {src_role}
        UNION ALL
        SELECT e.*
        FROM event_table e
        WHERE e.dst_index_id = f.index_id
          AND e.timestamp_rec >= %(start_ns)s
          AND e.timestamp_rec <= %(end_ns)s
          AND {op_filter}
          AND {dst_role}
      ) e ON TRUE
    )
    """


def _adjacency_store_incident_sql(op_filter: str) -> str:
    return f"""
    frontier(index_id) AS MATERIALIZED (
      SELECT index_id
      FROM unnest(%(frontier)s::text[]) AS input(index_id)
    ),
    incident AS MATERIALIZED (
      SELECT e.*
      FROM frontier f
      JOIN LATERAL (
        SELECT e.*
        FROM event_table e
        WHERE e.src_index_id = f.index_id
        OFFSET 0
      ) e ON e.timestamp_rec >= %(start_ns)s
         AND e.timestamp_rec <= %(end_ns)s
         AND {op_filter}
      UNION ALL
      SELECT e.*
      FROM frontier f
      JOIN LATERAL (
        SELECT e.*
        FROM event_table e
        WHERE e.dst_index_id = f.index_id
        OFFSET 0
      ) e ON e.timestamp_rec >= %(start_ns)s
         AND e.timestamp_rec <= %(end_ns)s
         AND {op_filter}
    )
    """


def _adjacency_store_causal_sql(op_filter: str, direction: str) -> str:
    src_role = _postgres_endpoint_role_condition("src", endpoint_is_raw_src=True, direction=direction)
    dst_role = _postgres_endpoint_role_condition("dst", endpoint_is_raw_src=False, direction=direction)
    return f"""
    frontier(index_id) AS MATERIALIZED (
      SELECT index_id
      FROM unnest(%(frontier)s::text[]) AS input(index_id)
    ),
    incident AS MATERIALIZED (
      SELECT e.*
      FROM frontier f
      JOIN LATERAL (
        SELECT e.*
        FROM event_table e
        WHERE e.src_index_id = f.index_id
        OFFSET 0
      ) e ON e.timestamp_rec >= %(start_ns)s
         AND e.timestamp_rec <= %(end_ns)s
         AND {op_filter}
         AND {src_role}
      UNION ALL
      SELECT e.*
      FROM frontier f
      JOIN LATERAL (
        SELECT e.*
        FROM event_table e
        WHERE e.dst_index_id = f.index_id
        OFFSET 0
      ) e ON e.timestamp_rec >= %(start_ns)s
         AND e.timestamp_rec <= %(end_ns)s
         AND {op_filter}
         AND {dst_role}
    )
    """


def event_projection(alias: str = "e") -> str:
    return f"""
           {alias}._id::text AS event_id,
           {alias}.event_uuid AS event_uuid,
           {alias}.operation AS operation,
           {alias}.timestamp_rec AS timestamp_rec,
           COALESCE(src_subject.index_id, src_file.index_id, src_netflow.index_id)::text AS src_id,
           COALESCE(dst_subject.index_id, dst_file.index_id, dst_netflow.index_id)::text AS dst_id,
           CASE
             WHEN src_subject.index_id IS NOT NULL THEN 'subject'
             WHEN src_file.index_id IS NOT NULL THEN 'file'
             WHEN src_netflow.index_id IS NOT NULL THEN 'netflow'
             ELSE ''
           END AS src_type,
           CASE
             WHEN dst_subject.index_id IS NOT NULL THEN 'subject'
             WHEN dst_file.index_id IS NOT NULL THEN 'file'
             WHEN dst_netflow.index_id IS NOT NULL THEN 'netflow'
             ELSE ''
           END AS dst_type,
           COALESCE(src_subject.path, src_file.path) AS src_path,
           COALESCE(dst_subject.path, dst_file.path) AS dst_path,
           src_subject.cmd AS src_cmd,
           dst_subject.cmd AS dst_cmd,
           src_netflow.src_addr AS src_src_addr,
           src_netflow.src_port AS src_src_port,
           src_netflow.dst_addr AS src_dst_addr,
           src_netflow.dst_port AS src_dst_port,
           dst_netflow.src_addr AS dst_src_addr,
           dst_netflow.src_port AS dst_src_port,
           dst_netflow.dst_addr AS dst_dst_addr,
           dst_netflow.dst_port AS dst_dst_port,
           COALESCE(src_subject.anomaly_score, src_file.anomaly_score, src_netflow.anomaly_score) AS src_anomaly_score,
           COALESCE(dst_subject.anomaly_score, dst_file.anomaly_score, dst_netflow.anomaly_score) AS dst_anomaly_score,
           COALESCE(src_subject.predicted_anomalous, src_file.predicted_anomalous, src_netflow.predicted_anomalous) AS src_predicted_anomalous,
           COALESCE(dst_subject.predicted_anomalous, dst_file.predicted_anomalous, dst_netflow.predicted_anomalous) AS dst_predicted_anomalous,
           COALESCE(src_subject.ground_truth_malicious, src_file.ground_truth_malicious, src_netflow.ground_truth_malicious) AS src_ground_truth_malicious,
           COALESCE(dst_subject.ground_truth_malicious, dst_file.ground_truth_malicious, dst_netflow.ground_truth_malicious) AS dst_ground_truth_malicious,
           COALESCE(src_subject.node_uuid, src_file.node_uuid, src_netflow.node_uuid) AS src_node_uuid,
           COALESCE(dst_subject.node_uuid, dst_file.node_uuid, dst_netflow.node_uuid) AS dst_node_uuid,
           COALESCE(src_subject.hash_id, src_file.hash_id, src_netflow.hash_id) AS src_hash_id,
           COALESCE(dst_subject.hash_id, dst_file.hash_id, dst_netflow.hash_id) AS dst_hash_id
    """


def node_joins(alias: str = "e") -> str:
    return f"""
    LEFT JOIN subject_node_table src_subject ON src_subject.index_id = {alias}.src_index_id::bigint
    LEFT JOIN file_node_table src_file ON src_file.index_id = {alias}.src_index_id::bigint
    LEFT JOIN netflow_node_table src_netflow ON src_netflow.index_id = {alias}.src_index_id::bigint
    LEFT JOIN subject_node_table dst_subject ON dst_subject.index_id = {alias}.dst_index_id::bigint
    LEFT JOIN file_node_table dst_file ON dst_file.index_id = {alias}.dst_index_id::bigint
    LEFT JOIN netflow_node_table dst_netflow ON dst_netflow.index_id = {alias}.dst_index_id::bigint
    """


def _postgres_endpoint_role_condition(
    endpoint: str,
    *,
    endpoint_is_raw_src: bool,
    direction: str,
) -> str:
    if direction == "backward":
        return _postgres_endpoint_is_flow_dst(endpoint, endpoint_is_raw_src=endpoint_is_raw_src)
    if direction == "forward":
        return _postgres_endpoint_is_flow_src(endpoint, endpoint_is_raw_src=endpoint_is_raw_src)
    raise ValueError(f"Unknown expansion direction: {direction!r}")


def _postgres_endpoint_is_flow_src(endpoint: str, *, endpoint_is_raw_src: bool) -> str:
    other = "dst" if endpoint == "src" else "src"
    raw_src = "TRUE" if endpoint_is_raw_src else "FALSE"
    op = _postgres_operation_expr("e")
    return f"""
    (
      ({op} = ANY({_pg_array(READ_OPS)}) AND {_pg_is_data(endpoint)} AND {_pg_is_subject(other)})
      OR ({op} = ANY({_pg_array(EXEC_OPS)}) AND (
            ({_pg_is_file(endpoint)} AND {_pg_is_subject(other)})
            OR ({_pg_is_subject(endpoint)} AND {_pg_is_subject(other)} AND {raw_src})
          ))
      OR ({op} = ANY({_pg_array(NET_RECV_OPS)}) AND {_pg_is_netflow(endpoint)} AND {_pg_is_subject(other)})
      OR ({op} = ANY({_pg_array(WRITE_OPS)}) AND {_pg_is_subject(endpoint)} AND {_pg_is_data(other)})
      OR ({op} = ANY({_pg_array(NET_SEND_OPS)}) AND {_pg_is_subject(endpoint)} AND {_pg_is_netflow(other)})
      OR ({op} = ANY({_pg_array(PROC_CREATE_OPS)}) AND {_pg_is_subject(endpoint)} AND {_pg_is_subject(other)} AND {raw_src})
      OR ({op} = ANY({_pg_array(SIGNAL_OPS)}) AND {_pg_is_subject(endpoint)} AND {_pg_is_subject(other)} AND {raw_src})
      OR ({op} = ANY({_pg_array(SELF_UPDATE_OPS)}) AND {_pg_is_subject(endpoint)})
    )
    """


def _postgres_endpoint_is_flow_dst(endpoint: str, *, endpoint_is_raw_src: bool) -> str:
    other = "dst" if endpoint == "src" else "src"
    raw_dst = "FALSE" if endpoint_is_raw_src else "TRUE"
    op = _postgres_operation_expr("e")
    return f"""
    (
      ({op} = ANY({_pg_array(READ_OPS)}) AND {_pg_is_subject(endpoint)} AND {_pg_is_data(other)})
      OR ({op} = ANY({_pg_array(EXEC_OPS)}) AND (
            ({_pg_is_subject(endpoint)} AND {_pg_is_file(other)})
            OR ({_pg_is_subject(endpoint)} AND {_pg_is_subject(other)} AND {raw_dst})
          ))
      OR ({op} = ANY({_pg_array(NET_RECV_OPS)}) AND {_pg_is_subject(endpoint)} AND {_pg_is_netflow(other)})
      OR ({op} = ANY({_pg_array(WRITE_OPS)}) AND {_pg_is_data(endpoint)} AND {_pg_is_subject(other)})
      OR ({op} = ANY({_pg_array(NET_SEND_OPS)}) AND {_pg_is_netflow(endpoint)} AND {_pg_is_subject(other)})
      OR ({op} = ANY({_pg_array(PROC_CREATE_OPS)}) AND {_pg_is_subject(endpoint)} AND {_pg_is_subject(other)} AND {raw_dst})
      OR ({op} = ANY({_pg_array(SIGNAL_OPS)}) AND {_pg_is_subject(endpoint)} AND {_pg_is_subject(other)} AND {raw_dst})
      OR ({op} = ANY({_pg_array(SELF_UPDATE_OPS)}) AND {_pg_is_subject(endpoint)})
    )
    """


def _pg_is_subject(endpoint: str) -> str:
    return _pg_exists("subject_node_table", endpoint)


def _pg_is_file(endpoint: str) -> str:
    return _pg_exists("file_node_table", endpoint)


def _pg_is_netflow(endpoint: str) -> str:
    return _pg_exists("netflow_node_table", endpoint)


def _pg_is_data(endpoint: str) -> str:
    return f"({_pg_is_file(endpoint)} OR {_pg_is_netflow(endpoint)})"


def _pg_exists(table: str, endpoint: str) -> str:
    column = "src_index_id" if endpoint == "src" else "dst_index_id"
    return f"EXISTS (SELECT 1 FROM {table} n WHERE n.index_id = e.{column}::bigint)"


def _pg_array(values: Iterable[str]) -> str:
    normalized = sorted(f"EVENT_{value.upper()}" for value in values)
    return "ARRAY[" + ", ".join(repr(value) for value in normalized) + "]"
