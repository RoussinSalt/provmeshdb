#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from time import perf_counter
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nodoze.config import DEFAULT_CONFIG, load_config  # noqa: E402
from nodoze.node_scores import ScoreNormalizer, score_stats_to_dict  # noqa: E402
from nodoze.normalize import normalize_event  # noqa: E402
from nodoze.runner import client_from_config, prepare_score_stats  # noqa: E402


DEFAULT_OUT = (ROOT / "outputs/curated_alert_events.json")


def main() -> None:
    parser = argparse.ArgumentParser(description="Resolve user-provided alert selection rules to Neo4j EVENT ids.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--alerts-config", type=Path, required=True, help="YAML file containing user-provided alert selection rules.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--limit-per-spec", type=int)
    args = parser.parse_args()

    config = load_config(args.config)
    alert_config = yaml.safe_load(args.alerts_config.read_text()) or {}
    default_limit = int(alert_config.get("defaults", {}).get("limit_per_spec", 2))
    limit = int(args.limit_per_spec or default_limit)
    selected_names = set(args.only)

    client = client_from_config(config)
    total_started = perf_counter()
    try:
        client.reset_timings()
        score_stats = prepare_score_stats(client, config)
        normalizer = ScoreNormalizer.from_config_and_stats(config, score_stats)
        resolved = []
        for spec in alert_config.get("alerts", []):
            if selected_names and spec.get("name") not in selected_names:
                continue
            resolved.append(resolve_spec(client, normalizer, spec, limit))
        timing_summary = client.timing_summary()
        timings = list(client.timings)
    finally:
        client.close()

    output = {
        "source": str(args.alerts_config),
        "config": str(args.config),
        "score_stats": score_stats_to_dict(score_stats),
        "elapsed_ms": (perf_counter() - total_started) * 1000.0,
        "neo4j_timing_summary": timing_summary,
        "neo4j_timings": timings,
        "resolved": resolved,
        "selected_events": flatten_selected_events(resolved),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, indent=2, ensure_ascii=False))

    print(f"wrote {args.out}")
    for item in resolved:
        status = "ok" if item["events"] else "missing"
        print(f"{status:7s} {item['name']} events={len(item['events'])}")


def resolve_spec(
    client: Any,
    normalizer: ScoreNormalizer,
    spec: dict[str, Any],
    limit: int,
) -> dict[str, Any]:
    rows = client.find_candidate_events(
        endpoint_ids=spec.get("endpoint_ids", []),
        start_ns=int(spec["t0_ns"]),
        end_ns=int(spec["t1_ns"]),
        operations=spec.get("operations") or None,
        limit=limit,
    )
    events = []
    for row in rows:
        event = normalize_event(row, normalizer)
        if event is None:
            continue
        events.append(
            {
                "event_id": event.event_id,
                "event_uuid": event.event_uuid,
                "timestamp_rec": event.timestamp_rec,
                "operation": event.operation,
                "rel": event.rel,
                "flow_src_id": event.flow_src_id,
                "flow_dst_id": event.flow_dst_id,
                "stored_src_id": event.stored_src_id,
                "stored_dst_id": event.stored_dst_id,
                "src_display": event.stored_src.display,
                "dst_display": event.stored_dst.display,
                "src_anomaly_score": event.src_anomaly_score,
                "dst_anomaly_score": event.dst_anomaly_score,
                "edge_score": event.edge_score,
            }
        )
    events.sort(key=lambda item: (-float(item["edge_score"]), int(item["timestamp_rec"]), str(item["event_id"])))
    return {
        "name": spec.get("name"),
        "case": spec.get("case"),
        "label": spec.get("label"),
        "description": spec.get("description"),
        "selector": {
            "t0_ns": spec.get("t0_ns"),
            "t1_ns": spec.get("t1_ns"),
            "endpoint_ids": spec.get("endpoint_ids", []),
            "operations": spec.get("operations", []),
            "expected_nodes": spec.get("expected_nodes", []),
            "ioc_nodes": spec.get("ioc_nodes", []),
            "high_score_nodes": spec.get("high_score_nodes", []),
        },
        "events": events,
    }


def flatten_selected_events(resolved: list[dict[str, Any]]) -> list[dict[str, Any]]:
    selected = []
    seen: set[str] = set()
    for spec in resolved:
        if not spec.get("events"):
            continue
        event = dict(spec["events"][0])
        if event["event_id"] in seen:
            continue
        seen.add(event["event_id"])
        event.update(
            {
                "alert_name": spec.get("name"),
                "case": spec.get("case"),
                "label": spec.get("label"),
                "description": spec.get("description"),
            }
        )
        selected.append(event)
    return selected


if __name__ == "__main__":
    main()
