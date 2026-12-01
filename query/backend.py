"""Read-only database access and the portable execution entry point."""

from __future__ import annotations

import argparse
import base64
from collections.abc import Mapping
import json
import math
import os
from pathlib import Path
import sys
import time
from typing import Any

from .cypher import query_parameters


def json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, Mapping):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(item) for item in value]
    if isinstance(value, bytes):
        return {"base64": base64.b64encode(value).decode("ascii")}
    if hasattr(value, "iso_format"):
        return value.iso_format()
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(json_safe(value), ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


class Neo4jBackend:
    """A single read session with an auditable log of every submitted query."""

    def __init__(self, resolved: dict, queries: dict[str, str], *, uri: str,
                 database: str | None = None, user: str | None = None,
                 password: str | None = None, log_path: Path | None = None):
        try:
            from neo4j import GraphDatabase, READ_ACCESS, Query
        except ImportError as exc:
            raise RuntimeError("Install the dependencies from requirements.txt before execution") from exc
        if bool(user) != bool(password):
            raise ValueError("Set both NEO4J_USER and NEO4J_PASSWORD, or neither")
        self.resolved = resolved
        self.queries = queries
        self.logs: list[dict] = []
        self.query_count = 0
        self._started = time.monotonic()
        self._query_type = Query
        self._password = password
        self._log_file = None
        self._driver = GraphDatabase.driver(uri, auth=(user, password) if user else None,
                                            connection_timeout=15, max_connection_lifetime=300)
        try:
            self._session = self._driver.session(database=database, default_access_mode=READ_ACCESS)
            self._log_file = log_path.open("w", encoding="utf-8") if log_path else None
        except Exception:
            self._driver.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self) -> None:
        try:
            self._session.close()
        finally:
            try:
                self._driver.close()
            finally:
                if self._log_file:
                    self._log_file.close()

    def _run(self, name: str, params: dict, timeout: float | None,
             total_timeout: float | None = None) -> list[dict]:
        cypher = self.queries[name]
        if total_timeout is not None:
            remaining = total_timeout - (time.monotonic() - self._started)
            if remaining <= 0:
                raise TimeoutError("The total query time limit has been reached")
            timeout = remaining if timeout is None else min(timeout, remaining)
        record = {"name": name, "cypher": cypher, "parameters": json_safe(params),
                  "timeout_seconds": timeout, "rows_consumed": 0}
        self.query_count += 1
        started = time.monotonic()
        try:
            cursor = self._session.run(self._query_type(cypher, timeout=timeout), params)
            rows = []
            for row in cursor:
                rows.append(dict(row))
                record["rows_consumed"] += 1
            summary = cursor.consume()
            record["database"] = getattr(getattr(summary, "database", None), "name", None)
            record["status"] = "completed"
            return rows
        except Exception as exc:
            message = str(exc)
            if self._password:
                message = message.replace(self._password, "[redacted]")
            record.update(status="error", error=message, error_type=type(exc).__name__)
            raise RuntimeError(f"Database query {name} failed: {message}") from exc
        finally:
            record["elapsed_ms"] = (time.monotonic() - started) * 1000
            self.logs.append(record)
            if self._log_file:
                self._log_file.write(json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n")
                self._log_file.flush()

    def node_info(self, ids) -> dict[str, dict]:
        output: dict[str, dict] = {}
        size = self.resolved["limits"]["batch_size"]
        ids = list(dict.fromkeys(str(item) for item in ids))
        for start in range(0, len(ids), size):
            rows = self._run("node_lookup", {"node_ids": ids[start:start + size]},
                             self.resolved["limits"]["timeout_seconds"],
                             self.resolved["limits"].get("total_timeout_seconds"))
            for row in rows:
                props = dict(row.get("node_properties") or row.get("node") or {})
                node_id = str(row.get("node_id", props.get(self.resolved["graph"]["id_property"])))
                output[node_id] = {**props, **row, "node_id": node_id,
                                   "node_properties": props}
        missing = [node_id for node_id in ids if node_id not in output]
        if missing:
            raise ValueError("Seed entities do not exist: " + ", ".join(missing[:10]))
        return output

    def expand(self, states, stage, mode, probe=False, visited=()) -> dict:
        index = stage.get("stage_index") if self.resolved["query"] == "Q3" else None
        if index is None and self.resolved["query"] == "Q3":
            index = next((i for i, item in enumerate(self.resolved["stages"])
                          if item is stage or item == stage), 0)
        prefix = f"stage_{index}." if index is not None else ""
        name = prefix + ("probe_" if probe else "expand_") + mode
        params = query_parameters(self.resolved, stage_index=index)
        frontier = []
        for item in states:
            value = dict(item)
            node_id = str(value.get("id", value.get("node_id")))
            value["id"] = node_id
            value.setdefault("node_id", node_id)
            value.setdefault("path_ids", value.get("node_ids", [node_id]))
            value.setdefault("node_ids", value["path_ids"])
            value.setdefault("depth", value.get("hop", 0))
            frontier.append(value)
        visited_states = [{"id": str(item[0]), "mode": item[1]} if isinstance(item, (list, tuple))
                          else {"id": str(item), "mode": None} for item in visited]
        limit = stage["probe"]["row_limit"] if probe else stage["limits"]["row_limit"]
        params.update(frontier=frontier, visited_states=visited_states,
                      visited_ids=[item["id"] for item in visited_states], row_limit=limit)
        rows = self._run(name, params, stage["limits"]["timeout_seconds"],
                         stage["limits"].get("total_timeout_seconds"))
        hit_limit = not probe and limit is not None and len(rows) >= limit
        return {"rows": rows, "complete": not hit_limit, "row_limit_hit": hit_limit}

    def recover(self, edge: dict, config: dict) -> dict:
        evidence = config.get("evidence", self.resolved["evidence"])
        params = query_parameters(self.resolved)
        lower = edge.get("edge_min_ts", edge.get("mints", edge.get("group_start_ts", edge.get("timestamp_rec"))))
        upper = edge.get("edge_max_ts", edge.get("maxts", edge.get("group_end_ts", edge.get("timestamp_rec"))))
        operation = edge.get("operation_base", edge.get("operation", ""))
        operation = str(operation).removeprefix("HM_").removeprefix("EVENT_").removesuffix("_CPR")
        params.update(cpr_element_id=edge.get("rel_element_id", edge.get("element_id")),
                      src_id=str(edge.get("rel_src_id", edge.get("src"))),
                      dst_id=str(edge.get("rel_dst_id", edge.get("dst"))),
                      rel_type=edge.get("rel_type"), rel_id=edge.get("rel_id", edge.get("edge_id")),
                      operation=operation, group_start=lower, group_end=upper,
                      row_limit=evidence.get("per_group_row_limit"))
        limits = config.get("limits", self.resolved["limits"])
        rows = self._run("evidence", params, limits["timeout_seconds"],
                         limits.get("total_timeout_seconds"))
        limit = evidence.get("per_group_row_limit")
        hit_limit = limit is not None and len(rows) >= limit
        return {"rows": rows, "complete": not hit_limit, "row_limit_hit": hit_limit}


def run_standalone(resolved: dict, queries: dict[str, str], argv=None) -> int:
    parser = argparse.ArgumentParser(description="Execute this generated read-only query")
    parser.add_argument("--inspect", action="store_true", help="Print resolved parameters and Cypher without connecting")
    parser.add_argument("--uri", default=os.environ.get("NEO4J_URI", "bolt://127.0.0.1:7687"))
    parser.add_argument("--database", default=os.environ.get("NEO4J_DATABASE"))
    parser.add_argument("--user", default=os.environ.get("NEO4J_USER"))
    parser.add_argument("--out", type=Path, help="New result directory")
    args = parser.parse_args(argv)
    if args.inspect:
        print(json.dumps({"resolved": resolved, "queries": queries}, ensure_ascii=False, indent=2))
        return 0
    if args.out is None:
        parser.error("--out is required unless --inspect is selected")
    from .runtime import execute
    output = args.out.expanduser().absolute()
    try:
        output.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        parser.error("The result directory already exists; choose a new --out directory")
    started = time.monotonic()
    write_json(output / "resolved.json", resolved)
    result: dict = {}
    count = 0
    backend = None
    try:
        with Neo4jBackend(resolved, queries, uri=args.uri, database=args.database, user=args.user,
                          password=os.environ.get("NEO4J_PASSWORD"),
                          log_path=output / "executed_queries.jsonl") as backend:
            result = execute(resolved, backend, queries)
            count = backend.query_count
    except Exception as exc:
        result.setdefault("query", resolved["query"])
        result.update(status="incomplete", stop_reason="error", error=str(exc))
    finally:
        if backend is not None:
            count = backend.query_count
    summary = {"query": resolved["query"], "status": result.get("status", "incomplete"),
               "stop_reason": result.get("stop_reason"), "query_count": count,
               "elapsed_ms": (time.monotonic() - started) * 1000}
    if "error" in result:
        summary["error"] = result["error"]
    write_json(output / "result.json", result)
    write_json(output / "summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False))
    return 2 if summary["status"] == "incomplete" else 0
