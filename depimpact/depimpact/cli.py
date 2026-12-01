from __future__ import annotations

import argparse
import os
from pathlib import Path

from .causal import DEFAULT_REVERSE_OPS
from .causal import make_causal_event
from .models import DepImpactConfig
from .neo4j_adapter import (
    Neo4jConnectionConfig,
    Neo4jCprDepImpactAdapter,
    Neo4jDepImpactAdapter,
    recommended_cpr_index_cypher,
    recommended_index_cypher,
)
from .postgres_adapter import (
    PostgresConnectionConfig,
    PostgresDepImpactAdapter,
    recommended_postgres_index_sql,
)
from .pipeline import run_depimpact


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DEPIMPACT-style Neo4j attack investigation.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    _add_run_parser(subparsers)
    _add_index_parser(subparsers)
    args = parser.parse_args(argv)
    if args.command == "run":
        return _run(args)
    if args.command == "create-indexes":
        return _create_indexes(args)
    parser.error(f"unknown command {args.command}")
    return 2


def _add_common_neo4j_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--backend",
        choices=("neo4j", "postgres"),
        default=os.environ.get("DEPIMPACT_BACKEND", "neo4j"),
        help="Storage backend. PostgreSQL mode supports the baseline EVENT table layout only.",
    )
    parser.add_argument("--uri", default=os.environ.get("NEO4J_URI", "bolt://localhost:7687"))
    parser.add_argument("--user", default=os.environ.get("NEO4J_USER", os.environ.get("PGUSER", "neo4j")))
    parser.add_argument("--password", default=os.environ.get("NEO4J_PASSWORD", os.environ.get("PGPASSWORD", "password")))
    parser.add_argument(
        "--database",
        default=os.environ.get("NEO4J_DATABASE", os.environ.get("PGDATABASE", "theia-e5-with-score")),
    )
    parser.add_argument("--node-label", default=os.environ.get("DEPIMPACT_NODE_LABEL", "TheiaNode"))
    parser.add_argument("--rel-type", default=os.environ.get("DEPIMPACT_REL_TYPE", "EVENT"))
    parser.add_argument(
        "--graph-mode",
        choices=("event", "cpr"),
        default=os.environ.get("DEPIMPACT_GRAPH_MODE", "event"),
        help="Use EVENT relationships or the modified *_CPR/HM_*_CPR relationship-type layout.",
    )
    parser.add_argument(
        "--cpr-rel-types",
        default=os.environ.get("DEPIMPACT_CPR_REL_TYPES", ""),
        help="Comma-separated CPR relationship types. Defaults to discovering *_CPR relationship types from the database.",
    )
    parser.add_argument(
        "--hm-rel-types",
        default=os.environ.get("DEPIMPACT_HM_REL_TYPES", ""),
        help="Comma-separated HM CPR relationship types. Defaults to discovering HM_*_CPR relationship types from the database.",
    )
    parser.add_argument("--pg-host", default=os.environ.get("PGHOST", "127.0.0.1"))
    parser.add_argument("--pg-port", type=int, default=int(os.environ.get("PGPORT", "5432")))
    parser.add_argument("--pg-dsn", default=os.environ.get("DEPIMPACT_PG_DSN"))
    parser.add_argument("--event-table", default=os.environ.get("DEPIMPACT_EVENT_TABLE", "event_table"))
    parser.add_argument("--subject-table", default=os.environ.get("DEPIMPACT_SUBJECT_TABLE", "subject_node_table"))
    parser.add_argument("--file-table", default=os.environ.get("DEPIMPACT_FILE_TABLE", "file_node_table"))
    parser.add_argument("--netflow-table", default=os.environ.get("DEPIMPACT_NETFLOW_TABLE", "netflow_node_table"))


def _add_run_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("run", help="Run the full DEPIMPACT pipeline from a POI event.")
    _add_common_neo4j_args(parser)
    poi = parser.add_mutually_exclusive_group(required=False)
    poi.add_argument("--poi-event-id", help="Relationship _id of the POI EVENT.")
    poi.add_argument("--poi-event-uuid", help="Relationship event_uuid of the POI EVENT.")
    parser.add_argument("--poi-raw-src", type=int, help="Manual POI raw source index_id.")
    parser.add_argument("--poi-raw-dst", type=int, help="Manual POI raw destination index_id.")
    parser.add_argument("--poi-operation", help="Manual POI operation.")
    parser.add_argument("--poi-ts", type=int, help="Manual POI timestamp_rec.")
    parser.add_argument("--manual-poi-id", default="manual-poi")
    parser.add_argument("--window-start-ns", type=int, required=True)
    parser.add_argument("--window-end-ns", type=int, help="Defaults to the POI timestamp.")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--batch-size", type=int, default=DepImpactConfig.batch_size)
    parser.add_argument("--query-limit", type=int, default=DepImpactConfig.query_limit)
    parser.add_argument("--max-nodes", type=int, default=DepImpactConfig.max_nodes)
    parser.add_argument("--max-depth", type=int, default=DepImpactConfig.max_depth)
    parser.add_argument("--min-split-ns", type=int, default=DepImpactConfig.min_split_ns)
    parser.add_argument("--merge-threshold-ns", type=int, default=DepImpactConfig.merge_threshold_ns)
    parser.add_argument("--top-per-category", type=int, default=DepImpactConfig.top_per_category)
    parser.add_argument("--write-backward", action="store_true")
    parser.add_argument("--write-forward", action="store_true")
    parser.add_argument(
        "--reverse-ops",
        default="",
        help="Comma-separated operations whose raw endpoints should be reversed. Default is empty because Theia E5 raw EVENT edges are already causal.",
    )
    parser.add_argument(
        "--use-generic-reverse-ops",
        action="store_true",
        help="Use the generic READ/RECV/EXECUTE reverse list. Do not use this for Theia E5 unless its raw direction is not causal.",
    )


def _add_index_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("create-indexes", help="Print or execute recommended Neo4j indexes.")
    _add_common_neo4j_args(parser)
    parser.add_argument("--execute", action="store_true", help="Execute the index statements instead of only printing them.")


def _run(args: argparse.Namespace) -> int:
    dep_config = DepImpactConfig(
        database=args.database,
        node_label=args.node_label,
        rel_type=args.rel_type,
        batch_size=args.batch_size,
        query_limit=args.query_limit,
        max_nodes=args.max_nodes,
        max_depth=args.max_depth,
        min_split_ns=args.min_split_ns,
        merge_threshold_ns=args.merge_threshold_ns,
        top_per_category=args.top_per_category,
        write_backward=args.write_backward,
        write_forward=args.write_forward,
    )
    reverse_ops = _parse_reverse_ops(args.reverse_ops)
    if args.use_generic_reverse_ops:
        reverse_ops.update(DEFAULT_REVERSE_OPS)
    with _open_adapter(args, reverse_ops) as adapter:
        poi_event = _resolve_poi_event(args, adapter, reverse_ops)
        window_end = args.window_end_ns if args.window_end_ns is not None else poi_event.timestamp_rec
        summary = run_depimpact(
            adapter=adapter,
            poi_event=poi_event,
            window_start_ns=args.window_start_ns,
            window_end_ns=window_end,
            output_dir=args.output,
            config=dep_config,
        )
    print(f"Wrote DEPIMPACT output to {args.output}")
    print(
        "critical_edges={critical} backward_edges={backward} selected_entries={entries}".format(
            critical=summary["critical_component"]["merged_edges"],
            backward=summary["backward"]["merged_edges"],
            entries=len(summary["selected_entries"]),
        )
    )
    return 0


def _open_adapter(args: argparse.Namespace, reverse_ops: set[str]):
    if args.backend == "postgres":
        if args.graph_mode != "event":
            raise SystemExit("PostgreSQL backend supports only --graph-mode event baseline mode.")
        pg_config = PostgresConnectionConfig(
            host=args.pg_host,
            port=args.pg_port,
            user=args.user,
            password=args.password,
            database=args.database,
            dsn=args.pg_dsn,
            event_table=args.event_table,
            subject_table=args.subject_table,
            file_table=args.file_table,
            netflow_table=args.netflow_table,
            node_label=args.node_label,
        )
        return PostgresDepImpactAdapter(pg_config, reverse_ops=reverse_ops)

    neo_config = Neo4jConnectionConfig(
        uri=args.uri,
        user=args.user,
        password=args.password,
        database=args.database,
        node_label=args.node_label,
        rel_type=args.rel_type,
    )
    rel_types = _parse_rel_types(args.cpr_rel_types)
    hm_rel_types = _parse_rel_types(args.hm_rel_types)
    adapter_cls = Neo4jCprDepImpactAdapter if args.graph_mode == "cpr" else Neo4jDepImpactAdapter
    adapter_kwargs = (
        {"rel_types": rel_types or None, "hm_rel_types": hm_rel_types or None, "reverse_ops": reverse_ops}
        if args.graph_mode == "cpr"
        else {"reverse_ops": reverse_ops}
    )
    return adapter_cls(neo_config, **adapter_kwargs)


def _resolve_poi_event(args: argparse.Namespace, adapter, reverse_ops: set[str]):
    if args.poi_event_id or args.poi_event_uuid:
        return adapter.fetch_poi_event(event_id=args.poi_event_id, event_uuid=args.poi_event_uuid)
    missing = [
        name
        for name, value in (
            ("--poi-raw-src", args.poi_raw_src),
            ("--poi-raw-dst", args.poi_raw_dst),
            ("--poi-operation", args.poi_operation),
            ("--poi-ts", args.poi_ts),
        )
        if value is None
    ]
    if missing:
        raise SystemExit("Manual POI requires: " + ", ".join(missing))
    return make_causal_event(
        event_id=args.manual_poi_id,
        raw_src=args.poi_raw_src,
        raw_dst=args.poi_raw_dst,
        operation=args.poi_operation,
        timestamp_rec=args.poi_ts,
        reverse_ops=reverse_ops,
    )


def _parse_reverse_ops(raw: str) -> set[str]:
    output: set[str] = set()
    for value in raw.split(","):
        op = value.strip().upper()
        if not op:
            continue
        if not op.startswith("EVENT_"):
            op = "EVENT_" + op
        output.add(op)
    return output


def _parse_rel_types(raw: str) -> tuple[str, ...]:
    output: list[str] = []
    seen: set[str] = set()
    for value in raw.split(","):
        rel_type = value.strip().upper()
        if not rel_type:
            continue
        if rel_type not in seen:
            seen.add(rel_type)
            output.append(rel_type)
    return tuple(output)


def _create_indexes(args: argparse.Namespace) -> int:
    if args.backend == "postgres":
        statements = recommended_postgres_index_sql(
            event_table=args.event_table,
            subject_table=args.subject_table,
            file_table=args.file_table,
            netflow_table=args.netflow_table,
        )
        if not statements:
            print("PostgreSQL baseline mode does not add extra indexes; keeping the existing baseline index set.")
            return 0
        if not args.execute:
            for statement in statements:
                print(statement)
            return 0
        pg_config = PostgresConnectionConfig(
            host=args.pg_host,
            port=args.pg_port,
            user=args.user,
            password=args.password,
            database=args.database,
            dsn=args.pg_dsn,
            event_table=args.event_table,
            subject_table=args.subject_table,
            file_table=args.file_table,
            netflow_table=args.netflow_table,
            node_label=args.node_label,
        )
        with PostgresDepImpactAdapter(pg_config) as adapter:
            for statement in statements:
                print(statement)
                adapter.run_statement(statement)
        return 0

    rel_types = _parse_rel_types(args.cpr_rel_types)
    hm_rel_types = _parse_rel_types(args.hm_rel_types)
    if args.graph_mode == "cpr":
        statements = recommended_cpr_index_cypher(
            rel_types=rel_types or None,
            hm_rel_types=hm_rel_types or None,
            node_label=args.node_label,
        )
    else:
        statements = recommended_index_cypher(rel_type=args.rel_type, node_label=args.node_label)
    if not args.execute:
        for statement in statements:
            print(statement)
        return 0
    neo_config = Neo4jConnectionConfig(
        uri=args.uri,
        user=args.user,
        password=args.password,
        database=args.database,
        node_label=args.node_label,
        rel_type=args.rel_type,
    )
    with Neo4jDepImpactAdapter(neo_config) as adapter:
        for statement in statements:
            print(statement)
            adapter.run_query(statement, {})
    return 0
