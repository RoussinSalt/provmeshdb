from __future__ import annotations

from collections.abc import Iterable as IterableABC
from dataclasses import dataclass
import re
from typing import Any, Iterator

from .flow import normalize_operation, operation_from_relationship_type
from .models import EventRecord, NodeRecord
from .neo4j_client import DEFAULT_CPR_REL_BASES, candidate_operations


_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class PostgresConfig:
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
    node_label: str = "TraceNode"
    index_id_type: str = "str"
    node_index_id_type: str = "int"
    relationship_mode: str = "event"
    order_incident_events: bool = True

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> "PostgresConfig":
        return cls(
            host=str(data.get("host", data.get("pg_host", "127.0.0.1"))),
            port=int(data.get("port", data.get("pg_port", 5432))),
            user=str(data.get("user", "postgres")),
            password=str(data.get("password", "postgres")),
            database=str(data.get("database", data.get("dbname", "postgres"))),
            dsn=_none_or_str(data.get("dsn")),
            event_table=str(data.get("event_table", "event_table")),
            subject_table=str(data.get("subject_table", "subject_node_table")),
            file_table=str(data.get("file_table", "file_node_table")),
            netflow_table=str(data.get("netflow_table", "netflow_node_table")),
            node_label=str(data.get("node_label", "TraceNode")),
            index_id_type=str(data.get("index_id_type", data.get("event_index_id_type", "str"))),
            node_index_id_type=str(data.get("node_index_id_type", "int")),
            relationship_mode=str(data.get("relationship_mode", data.get("rel_mode", "event"))),
            order_incident_events=_as_bool(data.get("order_incident_events", True)),
        )


class PostgresClient:
    """PostgreSQL backend with the same expansion interface as Neo4jClient."""

    def __init__(self, config: PostgresConfig) -> None:
        self.config = config
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError("PostgreSQL support requires psycopg[binary]>=3.2") from exc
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
        self._node_cache: dict[str, NodeRecord] = {}

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "PostgresClient":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def inspect_schema(self) -> dict[str, Any]:
        tables = [
            self.config.event_table,
            self.config.subject_table,
            self.config.file_table,
            self.config.netflow_table,
        ]
        estimates = self.run_query(
            """
            SELECT relname AS table_name,
                   reltuples::bigint AS estimated_rows
            FROM pg_class
            WHERE relname = ANY(%s::text[])
            ORDER BY relname
            """,
            [tables],
        )
        columns = {
            table: sorted(self._table_columns(table))
            for table in tables
        }
        return {"tables": estimates, "columns": columns}

    def stream_events(
        self,
        *,
        start_ns: int,
        end_ns: int,
        batch_size: int,
        operations: Iterable[str] = (),
    ) -> Iterator[EventRecord]:
        last_ts = int(start_ns) - 1
        last_event_id = -1
        event_ops = self._event_operations_for_query(operations)
        while True:
            rows = self.run_query(
                self._window_events_sql(event_ops),
                [
                    int(start_ns),
                    int(end_ns),
                    int(last_ts),
                    int(last_ts),
                    int(last_event_id),
                    *_operation_params(event_ops),
                    int(batch_size),
                ],
            )
            if not rows:
                break
            events = self._rows_to_events(rows)
            for event in events:
                yield event
                last_ts = event.timestamp_rec
                last_event_id = _maybe_int_event_id(event.event_id)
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
        operations = self._event_operations_for_query(candidate_operations(kind))
        rows = self.run_query(
            self._candidate_events_sql(operations),
            [int(start_ns), int(end_ns), *_operation_params(operations), int(limit)],
        )
        return self._rows_to_events(rows)

    def fetch_event_by_id(self, event_id: str | int, operations: Iterable[str] = ()) -> EventRecord:
        event_ops = self._event_operations_for_query(operations)
        numeric_id = _maybe_int(event_id)
        if isinstance(numeric_id, int):
            where = "e._id = %s"
            params: list[Any] = [numeric_id]
        else:
            where = "e.event_uuid = %s"
            params = [str(event_id)]
        params.extend(_operation_params(event_ops))
        rows = self.run_query(
            f"""
            SELECT {self._event_select_clause()}
            FROM {self._event_table()} e
            WHERE {where}
              {self._operation_predicate(event_ops)}
            ORDER BY e.timestamp_rec, e._id
            LIMIT 2
            """,
            params,
        )
        rows = _dedupe_event_rows(rows)
        if not rows:
            raise LookupError(f"POI event not found: {event_id!r}")
        if len(rows) > 1:
            raise LookupError(f"POI event matched multiple events: {event_id!r}")
        return self._rows_to_events(rows)[0]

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
        event_ops = self._event_operations_for_query(operations)
        rows_by_id: dict[str, dict[str, Any]] = {}
        sql = self._incident_events_for_node_sql(event_ops)
        for node_id in frontier:
            remaining = int(limit) - len(rows_by_id)
            if remaining <= 0:
                break
            node_param = self._index_param(node_id)
            rows = self.run_query(
                sql,
                [
                    node_param,
                    int(start_ns),
                    int(end_ns),
                    *_operation_params(event_ops),
                    node_param,
                    int(start_ns),
                    int(end_ns),
                    *_operation_params(event_ops),
                    remaining,
                ],
            )
            for row in rows:
                rows_by_id.setdefault(str(row["event_key"]), row)
        rows = list(rows_by_id.values())
        if self.config.order_incident_events:
            rows = sorted(rows, key=_row_sort_key)
        return self._rows_to_events(rows)

    def run_query(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self.conn.cursor() as cursor:
            cursor.execute(sql, list(params))
            return [dict(row) for row in cursor.fetchall()]

    def heatmap_priority_enabled(self) -> bool:
        return False

    def _window_events_sql(self, operations: Iterable[str]) -> str:
        return f"""
        SELECT {self._event_select_clause()}
        FROM {self._event_table()} e
        WHERE e.timestamp_rec >= %s
          AND e.timestamp_rec < %s
          AND (e.timestamp_rec > %s OR (e.timestamp_rec = %s AND e._id > %s))
          {self._operation_predicate(operations)}
        ORDER BY e.timestamp_rec, e._id
        LIMIT %s
        """

    def _candidate_events_sql(self, operations: Iterable[str]) -> str:
        return f"""
        SELECT {self._event_select_clause()}
        FROM {self._event_table()} e
        WHERE e.timestamp_rec >= %s
          AND e.timestamp_rec < %s
          {self._operation_predicate(operations)}
        ORDER BY e.timestamp_rec, e._id
        LIMIT %s
        """

    def _incident_events_for_node_sql(self, operations: Iterable[str]) -> str:
        operation_predicate = self._operation_predicate(operations)
        select_clause = self._event_select_clause()
        event_table = self._event_table()
        order_clause = "ORDER BY timestamp_rec, event_sort_id" if self.config.order_incident_events else ""
        return f"""
        SELECT *
        FROM (
            SELECT {select_clause}
            FROM {event_table} e
            WHERE e.src_index_id = %s
              AND e.timestamp_rec >= %s
              AND e.timestamp_rec <= %s
              {operation_predicate}
            UNION ALL
            SELECT {select_clause}
            FROM {event_table} e
            WHERE e.dst_index_id = %s
              AND e.timestamp_rec >= %s
              AND e.timestamp_rec <= %s
              {operation_predicate}
        ) incident
        {order_clause}
        LIMIT %s
        """

    def fetch_node_info(self, node_ids: Iterable[str], chunk_size: int = 5000) -> dict[str, NodeRecord]:
        ids = [str(item) for item in dict.fromkeys(node_ids)]
        missing = [item for item in ids if item not in self._node_cache]
        if missing:
            sql = self._node_info_sql()
            array_type = self._node_index_array_type()
            for start in range(0, len(missing), chunk_size):
                chunk = missing[start : start + chunk_size]
                typed_chunk = [self._node_index_param(item) for item in chunk]
                rows = self.run_query(
                    sql.format(array_type=array_type),
                    [
                        [self.config.node_label, "Subject"],
                        typed_chunk,
                        [self.config.node_label, "File"],
                        typed_chunk,
                        [self.config.node_label, "Netflow"],
                        typed_chunk,
                    ],
                )
                for row in rows:
                    node = self._row_to_node(row)
                    self._node_cache[node.index_id] = node
            for node_id in missing:
                self._node_cache.setdefault(node_id, NodeRecord(index_id=node_id, node_type="unknown", labels=()))
        return {node_id: self._node_cache[node_id] for node_id in ids}

    def _node_info_sql(self) -> str:
        subject = self._table(self.config.subject_table)
        file = self._table(self.config.file_table)
        netflow = self._table(self.config.netflow_table)
        return f"""
        SELECT index_id::text AS index_id,
               %s::text[] AS labels,
               'subject' AS node_type,
               {self._column_expr(self.config.subject_table, "path", "text")} AS path,
               {self._column_expr(self.config.subject_table, "cmd", "text")} AS cmd,
               NULL::text AS src_addr,
               NULL::text AS src_port,
               NULL::text AS dst_addr,
               NULL::text AS dst_port,
               {self._column_expr(self.config.subject_table, "hash_id", "text")} AS hash_id,
               {self._node_uuid_expr(self.config.subject_table)} AS node_uuid,
               NULL::boolean AS heatmap,
               NULL::text AS risk_bucket
        FROM {subject}
        WHERE index_id = ANY(%s::{{array_type}}[])
        UNION ALL
        SELECT index_id::text AS index_id,
               %s::text[] AS labels,
               'file' AS node_type,
               {self._column_expr(self.config.file_table, "path", "text")} AS path,
               NULL::text AS cmd,
               NULL::text AS src_addr,
               NULL::text AS src_port,
               NULL::text AS dst_addr,
               NULL::text AS dst_port,
               {self._column_expr(self.config.file_table, "hash_id", "text")} AS hash_id,
               {self._node_uuid_expr(self.config.file_table)} AS node_uuid,
               NULL::boolean AS heatmap,
               NULL::text AS risk_bucket
        FROM {file}
        WHERE index_id = ANY(%s::{{array_type}}[])
        UNION ALL
        SELECT index_id::text AS index_id,
               %s::text[] AS labels,
               'netflow' AS node_type,
               NULL::text AS path,
               NULL::text AS cmd,
               {self._column_expr(self.config.netflow_table, "src_addr", "text")} AS src_addr,
               {self._column_expr(self.config.netflow_table, "src_port", "text")} AS src_port,
               {self._column_expr(self.config.netflow_table, "dst_addr", "text")} AS dst_addr,
               {self._column_expr(self.config.netflow_table, "dst_port", "text")} AS dst_port,
               {self._column_expr(self.config.netflow_table, "hash_id", "text")} AS hash_id,
               {self._node_uuid_expr(self.config.netflow_table)} AS node_uuid,
               NULL::boolean AS heatmap,
               NULL::text AS risk_bucket
        FROM {netflow}
        WHERE index_id = ANY(%s::{{array_type}}[])
        """

    @staticmethod
    def _event_select_clause() -> str:
        return """
               e._id::text AS event_id,
               e._id AS event_sort_id,
               e._id::text AS event_key,
               e.event_uuid,
               e.src_index_id::text AS src_index_id,
               e.dst_index_id::text AS dst_index_id,
               e.operation AS operation,
               e.timestamp_rec AS timestamp_rec
        """

    def _rows_to_events(self, rows: list[dict[str, Any]]) -> list[EventRecord]:
        node_ids = []
        for row in rows:
            node_ids.append(str(row["src_index_id"]))
            node_ids.append(str(row["dst_index_id"]))
        nodes = self.fetch_node_info(node_ids)
        return [self._row_to_event(row, nodes) for row in rows]

    def _row_to_event(self, row: dict[str, Any], nodes: dict[str, NodeRecord]) -> EventRecord:
        src_id = str(row["src_index_id"])
        dst_id = str(row["dst_index_id"])
        return EventRecord(
            event_id=str(row["event_id"]),
            event_uuid=_none_or_str(row.get("event_uuid")),
            operation=normalize_operation(_none_or_str(row.get("operation"))),
            timestamp_rec=int(row["timestamp_rec"]),
            src=nodes[src_id],
            dst=nodes[dst_id],
            rel_type="EVENT",
        )

    @staticmethod
    def _row_to_node(row: dict[str, Any]) -> NodeRecord:
        return NodeRecord(
            index_id=str(row["index_id"]),
            labels=tuple(str(label) for label in row.get("labels") or ()),
            node_type=str(row.get("node_type") or ""),
            path=_none_or_str(row.get("path")),
            cmd=_none_or_str(row.get("cmd")),
            src_addr=_none_or_str(row.get("src_addr")),
            src_port=row.get("src_port"),
            dst_addr=_none_or_str(row.get("dst_addr")),
            dst_port=row.get("dst_port"),
            hash_id=_none_or_str(row.get("hash_id")),
            node_uuid=_none_or_str(row.get("node_uuid")),
            heatmap=_none_or_bool(row.get("heatmap")),
            risk_bucket=row.get("risk_bucket"),
        )

    def _operation_predicate(self, operations: Iterable[str]) -> str:
        if not _event_operation_match_values(operations):
            return ""
        return "AND e.operation = ANY(%s::text[])"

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
        return sorted({operation_from_relationship_type(f"{base}_CPR") for base in DEFAULT_CPR_REL_BASES})

    def _event_cpr_ops_mode(self) -> bool:
        return self.config.relationship_mode.lower() in {
            "event_cpr_ops",
            "event_cpr_only_ops",
            "baseline_cpr_ops",
        }

    def _index_param(self, value: str) -> str | int:
        if self.config.index_id_type.lower() in {"int", "integer", "bigint"}:
            return int(str(value))
        return str(value)

    def _node_index_param(self, value: str) -> str | int:
        if self.config.node_index_id_type.lower() in {"int", "integer", "bigint"}:
            return int(str(value))
        return str(value)

    def _node_index_array_type(self) -> str:
        if self.config.node_index_id_type.lower() in {"int", "integer", "bigint"}:
            return "bigint"
        return "text"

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

    def _column_expr(self, table_name: str, column_name: str, pg_type: str) -> str:
        if column_name not in self._table_columns(table_name):
            return f"NULL::{pg_type}"
        return _quote_ident(column_name)

    def _node_uuid_expr(self, table_name: str) -> str:
        for column in ("node_uuid", "uuid", "hash_id"):
            if column in self._table_columns(table_name):
                return _quote_ident(column)
        return "NULL::text"

    def _event_table(self) -> str:
        return self._table(self.config.event_table)

    @staticmethod
    def _table(table_name: str) -> str:
        return _quote_ident(table_name)


def _quote_ident(identifier: str) -> str:
    if not _IDENTIFIER_RE.fullmatch(identifier):
        raise ValueError(f"Unsupported PostgreSQL identifier: {identifier!r}")
    return '"' + identifier + '"'


def _normalize_operations(operations: Iterable[str]) -> list[str]:
    return sorted({normalize_operation(op) for op in operations if str(op).strip()})


def _operation_rel_base(operation: str) -> str:
    normalized = normalize_operation(operation)
    if normalized.startswith("EVENT_"):
        return normalized[6:]
    return normalized


def _event_operation_match_values(operations: Iterable[str]) -> list[str]:
    output: list[str] = []
    for op in _normalize_operations(operations):
        base = _operation_rel_base(op)
        for value in (op, base):
            if value not in output:
                output.append(value)
    return output


def _operation_params(operations: Iterable[str]) -> list[Any]:
    values = _event_operation_match_values(operations)
    if not values:
        return []
    return [values]


def _maybe_int(value: str | int) -> str | int:
    try:
        return int(str(value))
    except ValueError:
        return str(value)


def _maybe_int_event_id(value: str) -> int:
    try:
        return int(str(value))
    except ValueError:
        return -1


def _row_sort_key(row: dict[str, Any]) -> tuple[int, int, str]:
    return (
        int(row.get("timestamp_rec", 0) or 0),
        int(row.get("event_sort_id", 0) or 0),
        str(row.get("event_key", row.get("event_id", ""))),
    )


def _dedupe_event_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output: dict[str, dict[str, Any]] = {}
    for row in sorted(rows, key=_row_sort_key):
        output.setdefault(str(row.get("event_key", row.get("event_id"))), row)
    return list(output.values())


def _none_or_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


def _none_or_bool(value: Any) -> bool | None:
    if value is None:
        return None
    return _as_bool(value)


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}


def _as_sequence(raw: Any) -> tuple[Any, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return tuple(item.strip() for item in raw.split(",") if item.strip())
    if isinstance(raw, IterableABC):
        return tuple(raw)
    return (raw,)
