#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nodoze.config import DEFAULT_CONFIG, load_config  # noqa: E402
from nodoze.node_scores import ScoreNormalizer, score_stats_to_dict  # noqa: E402
from nodoze.normalize import normalize_event  # noqa: E402
from nodoze.runner import client_from_config, prepare_score_stats  # noqa: E402


DEFAULT_OUT = (ROOT / "outputs/low_risk_alert_events.json")

DEFAULT_OPERATIONS = [
    "EVENT_READ",
    "EVENT_OPEN",
    "EVENT_WRITE",
    "EVENT_RECVFROM",
    "EVENT_SENDTO",
    "EVENT_CONNECT",
    "EVENT_EXECUTE",
    "EVENT_FORK",
    "EVENT_CLONE",
]

DEFAULT_SAFE_WINDOWS = [
    ("2018-04-03T00:00:00Z", "2018-04-03T00:30:00Z"),
    ("2018-04-03T12:00:00Z", "2018-04-03T12:30:00Z"),
    ("2018-04-04T00:00:00Z", "2018-04-04T00:30:00Z"),
    ("2018-04-04T12:00:00Z", "2018-04-04T12:30:00Z"),
    ("2018-04-05T00:00:00Z", "2018-04-05T00:30:00Z"),
    ("2018-04-05T12:00:00Z", "2018-04-05T12:30:00Z"),
    ("2018-04-09T00:00:00Z", "2018-04-09T00:30:00Z"),
    ("2018-04-10T00:00:00Z", "2018-04-10T00:30:00Z"),
]

ATTACK_WINDOWS = [
    (1523027700000000000, 1523031300000000000),
    (1523473200000000000, 1523474700000000000),
    (1523555700000000000, 1523559000000000000),
    (1523624400000000000, 1523628000000000000),
]

EXCLUDE_TERMS = [
    "81.49.200.166",
    "139.123.0.113",
    "61.167.39.128",
    "25.159.96.207",
    "53.158.101.118",
    "192.113.144.28",
    "/tmp/xim",
    "/tmp/peja72ma",
    "eraseme",
    "vugefal",
    "peja72ma",
]


def main() -> None:
    parser = argparse.ArgumentParser(description="Select low-risk negative alert seeds from CADETS-E3 Neo4j.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--limit", type=int, default=8)
    parser.add_argument("--per-window-limit", type=int, default=40)
    parser.add_argument("--max-raw-score", type=float, default=0.05)
    parser.add_argument("--fallback-max-raw-score", type=float, action="append", default=[0.1, 0.2])
    args = parser.parse_args()

    config = load_config(args.config)
    client = client_from_config(config)
    total_started = perf_counter()
    try:
        client.reset_timings()
        score_stats = prepare_score_stats(client, config)
        normalizer = ScoreNormalizer.from_config_and_stats(config, score_stats)
        candidates = collect_candidates(
            client=client,
            normalizer=normalizer,
            limit=args.limit,
            per_window_limit=args.per_window_limit,
            max_scores=[args.max_raw_score, *args.fallback_max_raw_score],
        )
        timing_summary = client.timing_summary()
        timings = list(client.timings)
    finally:
        client.close()

    selected = select_diverse(candidates, args.limit)
    output = {
        "source": "low_risk_selector",
        "config": str(args.config),
        "criteria": {
            "label": "negative",
            "endpoint_predicted_anomalous": False,
            "endpoint_ground_truth_malicious": False,
            "max_raw_score_requested": args.max_raw_score,
            "fallback_max_raw_scores": args.fallback_max_raw_score,
            "safe_windows": DEFAULT_SAFE_WINDOWS,
            "excluded_attack_windows": ATTACK_WINDOWS,
            "exclude_terms": EXCLUDE_TERMS,
            "operations": DEFAULT_OPERATIONS,
        },
        "score_stats": score_stats_to_dict(score_stats),
        "elapsed_ms": (perf_counter() - total_started) * 1000.0,
        "neo4j_timing_summary": timing_summary,
        "neo4j_timings": timings,
        "candidate_count": len(candidates),
        "selected_events": selected,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {args.out}")
    for item in selected:
        print(
            f"{item['alert_name']} event_id={item['event_id']} "
            f"op={item['operation']} edge_score={item['edge_score']:.6f} "
            f"{item['src_display']} -> {item['dst_display']}"
        )


def collect_candidates(
    *,
    client: Any,
    normalizer: ScoreNormalizer,
    limit: int,
    per_window_limit: int,
    max_scores: list[float],
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for max_score in max_scores:
        for start_iso, end_iso in DEFAULT_SAFE_WINDOWS:
            rows = client.find_low_risk_events(
                start_ns=iso_to_ns(start_iso),
                end_ns=iso_to_ns(end_iso),
                operations=DEFAULT_OPERATIONS,
                exclude_windows=ATTACK_WINDOWS,
                exclude_terms=EXCLUDE_TERMS,
                max_raw_score=max_score,
                limit=per_window_limit,
            )
            for row in rows:
                event = normalize_event(row, normalizer)
                if event is None or event.event_id in seen:
                    continue
                seen.add(event.event_id)
                candidates.append(event_record(event, max_score))
        if len(candidates) >= limit:
            break
    candidates.sort(key=lambda item: (float(item["edge_score"]), int(item["timestamp_rec"]), str(item["event_id"])))
    return candidates


def select_diverse(candidates: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    seen_events: set[str] = set()
    seen_ops: set[str] = set()
    for item in candidates:
        if item["operation"] in seen_ops:
            continue
        selected.append(with_alert_fields(item, len(selected) + 1))
        seen_ops.add(item["operation"])
        seen_events.add(item["event_id"])
        if len(selected) >= limit:
            return selected
    for item in candidates:
        if item["event_id"] in seen_events:
            continue
        selected.append(with_alert_fields(item, len(selected) + 1))
        seen_events.add(item["event_id"])
        if len(selected) >= limit:
            break
    return selected


def with_alert_fields(item: dict[str, Any], ordinal: int) -> dict[str, Any]:
    event = dict(item)
    event.update(
        {
            "alert_name": f"lowrisk_{ordinal:02d}_{safe_name(event['operation'])}",
            "case": "LowRisk_Control",
            "label": "negative",
            "description": "Low-score, non-malicious, non-anomalous control alert seed.",
        }
    )
    return event


def event_record(event: Any, selected_max_raw_score: float) -> dict[str, Any]:
    return {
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
        "selected_max_raw_score": selected_max_raw_score,
    }


def iso_to_ns(value: str) -> int:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return int(parsed.timestamp() * 1_000_000_000)


def safe_name(value: str) -> str:
    text = value.lower().replace("event_", "")
    return "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in text)


if __name__ == "__main__":
    main()
