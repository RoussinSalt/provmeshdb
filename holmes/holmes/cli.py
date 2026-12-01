from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any

from .candidates import CandidateExtractor, LocalExpander
from .config import AppConfig, parse_csv
from .detector import HolmesDetector
from .neo4j_client import Neo4jClient, Neo4jConfig
from .output import write_json
from .postgres_client import PostgresClient, PostgresConfig
from .rules import load_path_sets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="holmes")
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect = subparsers.add_parser("inspect", help="Inspect database schema and operation distribution.")
    add_config_arg(inspect)
    inspect.add_argument("--output", help="Optional JSON output path.")

    run_window = subparsers.add_parser("run-window", help="Replay a bounded database time window.")
    add_config_arg(run_window)
    add_time_args(run_window)
    run_window.add_argument("--output", required=True, help="Output directory.")
    run_window.add_argument("--batch-size", type=int, help="Override stream batch size.")
    run_window.add_argument("--operations", help="Comma-separated operation allow-list.")

    run_candidates = subparsers.add_parser("run-candidates", help="Run candidate-driven local HSGs.")
    add_config_arg(run_candidates)
    add_time_args(run_candidates)
    run_candidates.add_argument("--output", required=True, help="Output directory.")
    run_candidates.add_argument("--kinds", help="Comma-separated candidate kinds.")
    run_candidates.add_argument("--max-candidates", type=int, help="Override max candidates.")
    run_candidates.add_argument("--limit-per-kind", type=int, help="Override candidate query limit per kind.")
    run_candidates.add_argument("--operations", help="Comma-separated operation allow-list for local expansion.")

    run_poi = subparsers.add_parser("run-poi", help="Run one POI as a manually supplied candidate seed.")
    add_config_arg(run_poi)
    run_poi.add_argument("--poi-event-id", required=True, help="Neo4j EVENT _id or event_uuid.")
    run_poi.add_argument("--poi-operation", help="Optional POI operation hint, e.g. EVENT_READ. Does not restrict expansion.")
    run_poi.add_argument("--window-start-ns", type=int, help="Expansion window start timestamp.")
    run_poi.add_argument("--window-end-ns", type=int, help="Expansion window end timestamp. Defaults to POI timestamp.")
    run_poi.add_argument("--lookback-ns", type=int, help="Use POI timestamp minus this duration as window start.")
    run_poi.add_argument("--lookahead-ns", type=int, default=0, help="Use POI timestamp plus this duration as window end.")
    run_poi.add_argument("--output", required=True, help="Output directory.")
    run_poi.add_argument("--max-depth", type=int, help="Override max_hops.")
    run_poi.add_argument("--query-limit", type=int, help="Override max_events_per_hop.")
    run_poi.add_argument("--max-nodes", type=int, help="Override max_nodes.")
    run_poi.add_argument("--max-total-events", type=int, help="Override max_total_events.")
    run_poi.add_argument("--direction", choices=("backward", "forward", "both"), help="Expansion direction.")
    run_poi.add_argument("--operations", help="Comma-separated operation allow-list for local expansion.")

    args = parser.parse_args(argv)
    if args.command == "inspect":
        return inspect_command(args)
    if args.command == "run-window":
        return run_window_command(args)
    if args.command == "run-candidates":
        return run_candidates_command(args)
    if args.command == "run-poi":
        return run_poi_command(args)
    raise AssertionError(args.command)


def _int_override(value: int | None, fallback: Any) -> int:
    return int(fallback if value is None else value)


def _make_progress_printer():
    start = time.perf_counter()

    def progress(message: str) -> None:
        elapsed = time.perf_counter() - start
        print(f"[progress +{elapsed:9.3f}s] {message}", file=sys.stderr, flush=True)

    return progress


def inspect_command(args: argparse.Namespace) -> int:
    cfg = AppConfig.load(args.config)
    with make_client(cfg) as client:
        result = client.inspect_schema()
    if args.output:
        write_json(args.output, result)
    else:
        import json

        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def run_window_command(args: argparse.Namespace) -> int:
    cfg = AppConfig.load(args.config)
    run_cfg = cfg.section("run")
    batch_size = int(args.batch_size or run_cfg.get("stream_batch_size", 10000))
    operations = parse_csv(args.operations) or list(run_cfg.get("include_operations") or [])
    output_dir = Path(args.output)
    detector = build_detector(cfg)

    with make_client(cfg) as client:
        events = client.stream_events(
            start_ns=args.start_ns,
            end_ns=args.end_ns,
            batch_size=batch_size,
            operations=operations,
        )
        result = detector.detect(events, hsg_id=f"window_{args.start_ns}_{args.end_ns}")

    write_json(output_dir / "hsg.json", result.hsg.as_dict())
    write_json(output_dir / "alerts.json", [alert.as_dict() for alert in result.alerts])
    write_json(
        output_dir / "summary.json",
        {
            "mode": "window",
            "start_ns": args.start_ns,
            "end_ns": args.end_ns,
            "event_count": result.event_count,
            "match_count": result.match_count,
            "alert_count": len(result.alerts),
            "threshold": float(run_cfg.get("threshold", 454.0)),
            "output_dir": str(output_dir),
        },
    )
    return 0


def run_candidates_command(args: argparse.Namespace) -> int:
    cfg = AppConfig.load(args.config)
    run_cfg = cfg.section("run")
    cand_cfg = cfg.section("candidate")
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    hsg_dir = output_dir / "hsg"
    expansion_dir = output_dir / "expansions"

    kinds = parse_csv(args.kinds) or list(cand_cfg.get("kinds") or [])
    max_candidates = int(args.max_candidates or cand_cfg.get("max_candidates", 200))
    limit_per_kind = int(args.limit_per_kind or cand_cfg.get("limit_per_kind", 200))
    operations = parse_csv(args.operations) or list(run_cfg.get("include_operations") or [])

    all_alerts: list[dict[str, Any]] = []
    candidate_rows: list[dict[str, Any]] = []

    with make_client(cfg) as client:
        extractor = CandidateExtractor(client=client, path_sets=load_path_sets(cfg.path_sets_path()))
        expander = LocalExpander(client=client)
        candidates = extractor.extract(
            kinds=kinds,
            start_ns=args.start_ns,
            end_ns=args.end_ns,
            limit_per_kind=limit_per_kind,
            max_candidates=max_candidates,
        )

        for candidate in candidates:
            expansion = expander.expand(
                candidate,
                lookback_minutes=int(cand_cfg.get("lookback_minutes", 30)),
                lookahead_minutes=int(cand_cfg.get("lookahead_minutes", 10)),
                max_hops=int(cand_cfg.get("max_hops", 3)),
                max_events_per_hop=int(cand_cfg.get("max_events_per_hop", 3000)),
                max_total_events=int(cand_cfg.get("max_total_events", 15000)),
                max_nodes=int(cand_cfg.get("max_nodes", 1160)),
                direction=str(cand_cfg.get("direction", "both")),
                operations=operations,
            )
            detector = build_detector(cfg)
            result = detector.detect(expansion.events, hsg_id=candidate.candidate_id)
            write_json(hsg_dir / f"{safe_filename(candidate.candidate_id)}.json", result.hsg.as_dict())
            write_json(expansion_dir / f"{safe_filename(candidate.candidate_id)}.json", expansion.as_dict())
            alert_dicts = [alert.as_dict() for alert in result.alerts]
            all_alerts.extend(alert_dicts)
            candidate_rows.append(
                {
                    **candidate.as_dict(),
                    "event_count": result.event_count,
                    "match_count": result.match_count,
                    "alert_count": len(result.alerts),
                    "truncated": expansion.truncated,
                    "expansion_event_count": len(expansion.events),
                    "visited_entity_count": len(expansion.visited_entity_ids),
                    "alerts": alert_dicts,
                }
            )

    all_alerts.sort(key=lambda item: item["score"], reverse=True)
    write_json(output_dir / "alerts.json", all_alerts)
    write_json(output_dir / "candidates.json", candidate_rows)
    write_json(
        output_dir / "summary.json",
        {
            "mode": "candidates",
            "start_ns": args.start_ns,
            "end_ns": args.end_ns,
            "candidate_count": len(candidate_rows),
            "alert_count": len(all_alerts),
            "threshold": float(run_cfg.get("threshold", 454.0)),
            "kinds": kinds,
            "output_dir": str(output_dir),
        },
    )
    return 0


def run_poi_command(args: argparse.Namespace) -> int:
    cfg = AppConfig.load(args.config)
    run_cfg = cfg.section("run")
    cand_cfg = cfg.section("candidate")
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    operations = parse_csv(args.operations) or list(run_cfg.get("include_operations") or [])
    poi_operations = parse_csv(args.poi_operation)
    max_depth = _int_override(args.max_depth, cand_cfg.get("max_hops", 3))
    query_limit = _int_override(args.query_limit, cand_cfg.get("max_events_per_hop", 3000))
    max_total_events = _int_override(args.max_total_events, cand_cfg.get("max_total_events", 15000))
    max_nodes = _int_override(args.max_nodes, cand_cfg.get("max_nodes", 1160))
    direction = str(args.direction or cand_cfg.get("direction", "both"))
    progress = _make_progress_printer()
    progress(
        f"run_poi_start poi={args.poi_event_id} max_depth={max_depth} "
        f"query_limit={query_limit} max_nodes={max_nodes} max_total_events={max_total_events} "
        f"poi_operations={poi_operations or 'all'}"
    )

    with make_client(cfg) as client:
        poi_start = time.perf_counter()
        progress("fetch_poi_start")
        poi_event = client.fetch_event_by_id(args.poi_event_id, operations=poi_operations)
        progress(
            f"fetch_poi_done sec={time.perf_counter() - poi_start:.3f} "
            f"event_id={poi_event.event_id} rel_type={poi_event.rel_type} operation={poi_event.operation} "
            f"src={poi_event.src.index_id} dst={poi_event.dst.index_id}"
        )
        start_ns, end_ns = poi_window(args, poi_event.timestamp_rec)
        from .models import Candidate

        candidate = Candidate(
            candidate_id=f"poi_{poi_event.event_id}",
            kind="poi",
            event=poi_event,
            seed_entity_ids=(poi_event.src.index_id, poi_event.dst.index_id),
            reason="manual POI seed",
        )
        expander = LocalExpander(client=client)
        expansion = expander.expand_absolute(
            candidate,
            start_ns=start_ns,
            end_ns=end_ns,
            max_hops=max_depth,
            max_events_per_hop=query_limit,
            max_total_events=max_total_events,
            max_nodes=max_nodes,
            direction=direction,
            operations=operations,
            progress=progress,
        )
        progress(
            f"expand_summary events={len(expansion.events)} visited={len(expansion.visited_entity_ids)} "
            f"hops={expansion.hop_count} truncated={expansion.truncated}"
        )
        detect_start = time.perf_counter()
        progress(f"detect_start events={len(expansion.events)}")
        detector = build_detector(cfg)
        result = detector.detect(expansion.events, hsg_id=candidate.candidate_id)
        progress(
            f"detect_done sec={time.perf_counter() - detect_start:.3f} "
            f"matches={result.match_count} alerts={len(result.alerts)}"
        )

    write_start = time.perf_counter()
    progress(f"write_outputs_start output={output_dir}")
    write_json(output_dir / "poi_event.json", poi_event.as_dict())
    write_json(output_dir / "expansion.json", expansion.as_dict())
    write_json(output_dir / "hsg.json", result.hsg.as_dict())
    write_json(output_dir / "alerts.json", [alert.as_dict() for alert in result.alerts])
    write_json(
        output_dir / "summary.json",
        {
            "mode": "poi",
            "poi_event_id": args.poi_event_id,
            "poi_operations": poi_operations,
            "window_start_ns": start_ns,
            "window_end_ns": end_ns,
            "max_depth": max_depth,
            "query_limit": query_limit,
            "max_nodes": max_nodes,
            "max_total_events": max_total_events,
            "direction": direction,
            "event_count": result.event_count,
            "match_count": result.match_count,
            "alert_count": len(result.alerts),
            "visited_entity_count": len(expansion.visited_entity_ids),
            "truncated": expansion.truncated,
            "threshold": float(run_cfg.get("threshold", 454.0)),
            "output_dir": str(output_dir),
        },
    )
    progress(f"write_outputs_done sec={time.perf_counter() - write_start:.3f} output={output_dir}")
    return 0


def build_detector(cfg: AppConfig) -> HolmesDetector:
    run_cfg = cfg.section("run")
    return HolmesDetector(
        rules_path=cfg.rules_path(),
        path_sets_path=cfg.path_sets_path(),
        threshold=float(run_cfg.get("threshold", 454.0)),
        path_thres=int(run_cfg.get("path_thres", 3)),
        max_states_per_stage=int(run_cfg.get("max_states_per_stage", 4)),
        max_ancestor_depth=int(run_cfg.get("max_ancestor_depth", 128)),
    )


def make_client(cfg: AppConfig):
    postgres_cfg = cfg.section("postgres")
    if postgres_cfg:
        return PostgresClient(PostgresConfig.from_mapping(postgres_cfg))
    return Neo4jClient(Neo4jConfig.from_mapping(cfg.section("neo4j")))


def add_config_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", required=True, help="Path to YAML config.")


def add_time_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--start-ns", type=int, required=True, help="Inclusive start timestamp in ns.")
    parser.add_argument("--end-ns", type=int, required=True, help="Exclusive end timestamp in ns.")


def safe_filename(value: str) -> str:
    return "".join(char if char.isalnum() or char in "._-" else "_" for char in value)


def poi_window(args: argparse.Namespace, poi_ts: int) -> tuple[int, int]:
    if args.window_start_ns is not None:
        start_ns = int(args.window_start_ns)
    elif args.lookback_ns is not None:
        start_ns = int(poi_ts) - int(args.lookback_ns)
    else:
        raise ValueError("run-poi requires --window-start-ns or --lookback-ns")

    if args.window_end_ns is not None:
        end_ns = int(args.window_end_ns)
    else:
        end_ns = int(poi_ts) + int(args.lookahead_ns or 0)
    return start_ns, end_ns


if __name__ == "__main__":
    raise SystemExit(main())
