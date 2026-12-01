from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import re
from typing import Any

from .causal import make_causal_event, normalize_operation
from .models import CausalEvent, ExpansionState, NodeInfo


_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass
class PostgresConnectionConfig:
    host: str = "127.0.0.1"
    port: int = 5432
    user: str = "postgres"
    password: str = "postgres"
    database: str = "postgres"
    dsn: str | None = None
    event_table: str = "event_table"
    subject_table: str = "subject_node_table"
    file_table: str = "file_node_table"
    netflow_table: str = "netflow_node_table"
    node_label: str = "TheiaNode"


def _quote_ident(identifier: str) -> str:
    if not _IDENTIFIER_RE.fullmatch(identifier):
        raise ValueError(f"Unsupported PostgreSQL identifier: {identifier!r}")
    return '"' + identifier + '"'


def _postgres_operation_expr(alias: str = "e") -> str:
    return (
        f"CASE WHEN {alias}.operation IS NULL THEN 'EVENT_UNKNOWN' "
        f"WHEN upper({alias}.operation) LIKE 'EVENT_%%' THEN upper({alias}.operation) "
        f"ELSE 'EVENT_' || upper({alias}.operation) END"
    )


class PostgresDepImpactAdapter:
    """DEPIMPACT baseline adapter for the PostgreSQL event/node table layout."""

    def __init__(
        self,
        config: PostgresConnectionConfig,
        reverse_ops: set[str] | None = None,
    ) -> None:
        self.config = config
        self.reverse_ops = set() if reverse_ops is None else {normalize_operation(op) for op in reverse_ops}
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL support requires psycopg. Install it with: "
                "python3 -m pip install 'psycopg[binary]>=3.2'"
            ) from exc
        self._psycopg = psycopg
        if config.dsn:
            self.conn = psycopg.connect(config.dsn, row_factory=dict_row)
        else:
            self.conn = psycopg.connect(
                host=config.host,
                port=config.port,
                dbname=config.database,
                user=config.user,
                password=config.password,
                row_factory=dict_row,
            )
        self.conn.autocommit = True
        self._table_columns_cache: dict[str, set[str]] = {}

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "PostgresDepImpactAdapter":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def run_query(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self.conn.cursor() as cursor:
            cursor.execute(sql, list(params))
            return [dict(row) for row in cursor.fetchall()]

    def run_statement(self, sql: str) -> None:
        with self.conn.cursor() as cursor:
            cursor.execute(sql)

    def fetch_poi_event(
        self,
        *,
        event_id: str | int | None = None,
        event_uuid: str | None = None,
    ) -> CausalEvent:
        if event_id is None and event_uuid is None:
            raise ValueError("Either event_id or event_uuid is required.")
        event_table = _quote_ident(self.config.event_table)
        if event_uuid is not None:
            where = "event_uuid = %s"
            params: list[Any] = [str(event_uuid)]
        else:
            try:
                event_id_value: int | str = int(str(event_id))
                where = "_id = %s"
            except ValueError:
                event_id_value = str(event_id)
                where = "_id::text = %s"
            params = [event_id_value]
        sql = f"""
        SELECT _id::text AS event_id,
               event_uuid,
               src_index_id AS raw_src,
               dst_index_id AS raw_dst,
               operation,
               timestamp_rec
        FROM {event_table}
        WHERE {where}
        LIMIT 2
        """
        rows = self.run_query(sql, params)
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
        sql, params = self._expand_sql(
            event_table=self.config.event_table,
            states=states,
            limit=limit,
            direction=direction,
            reverse_ops=self.reverse_ops,
        )
        rows = self.run_query(sql, params)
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
    def _expand_sql(
        *,
        event_table: str,
        states: list[ExpansionState],
        limit: int,
        direction: str,
        reverse_ops: set[str],
    ) -> tuple[str, list[Any]]:
        event_table_sql = _quote_ident(event_table)
        frontier_sql, frontier_params = _frontier_values_sql(states)
        if direction == "backward":
            direct_index = "dst_index_id"
            reverse_index = "src_index_id"
            time_predicate = "e.timestamp_rec >= f.low_ts AND e.timestamp_rec < f.high_ts"
            order = "timestamp_rec DESC, event_sort_id"
        elif direction == "forward":
            direct_index = "src_index_id"
            reverse_index = "dst_index_id"
            time_predicate = "e.timestamp_rec > f.low_ts AND e.timestamp_rec <= f.high_ts"
            order = "timestamp_rec ASC, event_sort_id"
        else:
            raise ValueError(f"Unknown expansion direction: {direction}")
        if reverse_ops:
            sql = _mixed_direction_expand_sql(
                event_table=event_table_sql,
                frontier_sql=frontier_sql,
                direct_index=direct_index,
                reverse_index=reverse_index,
                time_predicate=time_predicate,
                order=order,
            )
            params = [*frontier_params, sorted(reverse_ops), sorted(reverse_ops), int(limit)]
        else:
            sql = _raw_causal_expand_sql(
                event_table=event_table_sql,
                frontier_sql=frontier_sql,
                index_column=direct_index,
                time_predicate=time_predicate,
                order=order,
            )
            params = [*frontier_params, int(limit)]
        return sql, params

    def fetch_node_info(self, node_ids: Iterable[int], chunk_size: int = 5000) -> dict[int, NodeInfo]:
        ids = sorted({int(node_id) for node_id in node_ids})
        output: dict[int, NodeInfo] = {}
        if not ids:
            return output
        sql = self._node_info_sql()
        for start in range(0, len(ids), chunk_size):
            chunk = ids[start : start + chunk_size]
            rows = self.run_query(
                sql,
                [
                    [self.config.node_label, "Subject"],
                    chunk,
                    [self.config.node_label, "File"],
                    chunk,
                    [self.config.node_label, "Netflow"],
                    chunk,
                ],
            )
            for row in rows:
                index_id = int(row["index_id"])
                output[index_id] = NodeInfo(
                    index_id=index_id,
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

    def _node_info_sql(self) -> str:
        subject = _quote_ident(self.config.subject_table)
        file = _quote_ident(self.config.file_table)
        netflow = _quote_ident(self.config.netflow_table)
        subject_score = self._score_expr(self.config.subject_table)
        file_score = self._score_expr(self.config.file_table)
        netflow_score = self._score_expr(self.config.netflow_table)
        subject_path = self._column_expr(self.config.subject_table, "path", "text")
        subject_cmd = self._column_expr(self.config.subject_table, "cmd", "text")
        file_path = self._column_expr(self.config.file_table, "path", "text")
        subject_predicted = self._column_expr(self.config.subject_table, "predicted_anomalous", "boolean")
        file_predicted = self._column_expr(self.config.file_table, "predicted_anomalous", "boolean")
        netflow_predicted = self._column_expr(self.config.netflow_table, "predicted_anomalous", "boolean")
        netflow_src_addr = self._column_expr(self.config.netflow_table, "src_addr", "text")
        netflow_src_port = self._column_expr(self.config.netflow_table, "src_port", "text")
        netflow_dst_addr = self._column_expr(self.config.netflow_table, "dst_addr", "text")
        netflow_dst_port = self._column_expr(self.config.netflow_table, "dst_port", "text")
        return f"""
        SELECT index_id,
               %s::text[] AS labels,
               'subject' AS node_type,
               {subject_path} AS path,
               {subject_cmd} AS cmd,
               NULL::text AS src_addr,
               NULL::text AS src_port,
               NULL::text AS dst_addr,
               NULL::text AS dst_port,
               {subject_score} AS anomaly_score,
               {subject_predicted} AS predicted_anomalous
        FROM {subject}
        WHERE index_id = ANY(%s::bigint[])
        UNION ALL
        SELECT index_id,
               %s::text[] AS labels,
               'file' AS node_type,
               {file_path} AS path,
               NULL::text AS cmd,
               NULL::text AS src_addr,
               NULL::text AS src_port,
               NULL::text AS dst_addr,
               NULL::text AS dst_port,
               {file_score} AS anomaly_score,
               {file_predicted} AS predicted_anomalous
        FROM {file}
        WHERE index_id = ANY(%s::bigint[])
        UNION ALL
        SELECT index_id,
               %s::text[] AS labels,
               'netflow' AS node_type,
               NULL::text AS path,
               NULL::text AS cmd,
               {netflow_src_addr} AS src_addr,
               {netflow_src_port} AS src_port,
               {netflow_dst_addr} AS dst_addr,
               {netflow_dst_port} AS dst_port,
               {netflow_score} AS anomaly_score,
               {netflow_predicted} AS predicted_anomalous
        FROM {netflow}
        WHERE index_id = ANY(%s::bigint[])
        """

    def _table_columns(self, table_name: str) -> set[str]:
        if table_name not in self._table_columns_cache:
            rows = self.run_query(
                """
                SELECT column_name
                FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = %s
                """,
                [table_name],
            )
            self._table_columns_cache[table_name] = {str(row["column_name"]) for row in rows}
        return self._table_columns_cache[table_name]

    def _score_expr(self, table_name: str) -> str:
        columns = self._table_columns(table_name)
        score_columns = [
            column
            for column in ("anomaly_score", "test_anomaly_score", "val_anomaly_score", "train_anomaly_score")
            if column in columns
        ]
        if not score_columns:
            return "NULL::double precision"
        if len(score_columns) == 1:
            return _quote_ident(score_columns[0])
        return "coalesce(" + ", ".join(_quote_ident(column) for column in score_columns) + ")"

    def _column_expr(self, table_name: str, column_name: str, pg_type: str) -> str:
        if column_name not in self._table_columns(table_name):
            return f"NULL::{pg_type}"
        return _quote_ident(column_name)


def _frontier_values_sql(states: list[ExpansionState]) -> tuple[str, list[Any]]:
    if not states:
        raise ValueError("At least one expansion state is required.")
    params: list[Any] = []
    rows: list[str] = []
    for state in states:
        rows.append("(%s::text, %s::bigint, %s::bigint)")
        params.extend([str(int(state.node)), int(state.low_ts), int(state.high_ts)])
    return ", ".join(rows), params


def _raw_causal_expand_sql(
    *,
    event_table: str,
    frontier_sql: str,
    index_column: str,
    time_predicate: str,
    order: str,
) -> str:
    index_sql = _quote_ident(index_column)
    op_expr = _postgres_operation_expr("e")
    return f"""
    WITH frontier(node, low_ts, high_ts) AS (
      VALUES {frontier_sql}
    )
    SELECT e._id::text AS event_id,
           e._id AS event_sort_id,
           e.event_uuid,
           e.src_index_id AS raw_src,
           e.dst_index_id AS raw_dst,
           e.src_index_id AS causal_src,
           e.dst_index_id AS causal_dst,
           {op_expr} AS operation,
           e.timestamp_rec
    FROM {event_table} e
    JOIN frontier f ON e.{index_sql} = f.node
    WHERE {time_predicate}
    ORDER BY {order}
    LIMIT %s
    """


def _mixed_direction_expand_sql(
    *,
    event_table: str,
    frontier_sql: str,
    direct_index: str,
    reverse_index: str,
    time_predicate: str,
    order: str,
) -> str:
    direct_index_sql = _quote_ident(direct_index)
    reverse_index_sql = _quote_ident(reverse_index)
    op_expr = _postgres_operation_expr("e")
    return f"""
    WITH frontier(node, low_ts, high_ts) AS (
      VALUES {frontier_sql}
    ),
    direct_rows AS (
      SELECT e._id::text AS event_id,
             e._id AS event_sort_id,
             e.event_uuid,
             e.src_index_id AS raw_src,
             e.dst_index_id AS raw_dst,
             e.src_index_id AS causal_src,
             e.dst_index_id AS causal_dst,
             {op_expr} AS operation,
             e.timestamp_rec
      FROM {event_table} e
      JOIN frontier f ON e.{direct_index_sql} = f.node
      WHERE {time_predicate}
    ),
    reverse_rows AS (
      SELECT e._id::text AS event_id,
             e._id AS event_sort_id,
             e.event_uuid,
             e.src_index_id AS raw_src,
             e.dst_index_id AS raw_dst,
             e.dst_index_id AS causal_src,
             e.src_index_id AS causal_dst,
             {op_expr} AS operation,
             e.timestamp_rec
      FROM {event_table} e
      JOIN frontier f ON e.{reverse_index_sql} = f.node
      WHERE {time_predicate}
    )
    SELECT event_id, event_sort_id, event_uuid, raw_src, raw_dst, causal_src, causal_dst, operation, timestamp_rec
    FROM direct_rows
    WHERE NOT (operation = ANY(%s::text[]))
    UNION ALL
    SELECT event_id, event_sort_id, event_uuid, raw_src, raw_dst, causal_src, causal_dst, operation, timestamp_rec
    FROM reverse_rows
    WHERE operation = ANY(%s::text[])
    ORDER BY {order}
    LIMIT %s
    """


def recommended_postgres_index_sql(
    *,
    event_table: str = "event_table",
    subject_table: str = "subject_node_table",
    file_table: str = "file_node_table",
    netflow_table: str = "netflow_node_table",
    concurrently: bool = True,
) -> list[str]:
    _quote_ident(event_table)
    _quote_ident(subject_table)
    _quote_ident(file_table)
    _quote_ident(netflow_table)
    return []
