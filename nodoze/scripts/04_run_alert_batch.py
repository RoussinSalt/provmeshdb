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

from nodoze.config import DEFAULT_CONFIG, cfg_get, load_config  # noqa: E402
from nodoze.output import write_result  # noqa: E402
from nodoze.node_scores import score_stats_to_dict  # noqa: E402
from nodoze.runner import client_from_config, prepare_score_stats, run_single_alert  # noqa: E402


DEFAULT_ALERTS = (ROOT / "data/example.json")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run node-proxy NoDoze for a batch of alert events.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--alerts", type=Path, default=DEFAULT_ALERTS)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--only-case", action="append", default=[])
    parser.add_argument("--max-alerts", type=int)
    args = parser.parse_args()

    config = load_config(args.config)
    payload = json.loads(args.alerts.read_text())
    events = payload.get("selected_events", [])
    if args.only_case:
        allowed = set(args.only_case)
        events = [event for event in events if event.get("case") in allowed]
    if args.max_alerts is not None:
        events = events[: args.max_alerts]

    out_dir = args.out_dir or Path(str(cfg_get(config, "output.dir", str(ROOT / "outputs"))))
    batch_id = datetime.now(timezone.utc).strftime("curated_batch_%Y%m%dT%H%M%SZ")
    batch_dir = out_dir / batch_id
    batch_dir.mkdir(parents=True, exist_ok=True)

    client = client_from_config(config)
    summary = []
    batch_started = perf_counter()
    score_stats = None
    score_stats_timing = {}
    try:
        client.reset_timings()
        started = perf_counter()
        score_stats = prepare_score_stats(client, config)
        score_stats_timing = {
            "elapsed_ms": (perf_counter() - started) * 1000.0,
            "neo4j_timings": list(client.timings),
            "neo4j_timing_summary": client.timing_summary(),
            "score_stats": score_stats_to_dict(score_stats),
        }
        for event in events:
            run_id = f"{_safe(event.get('alert_name'))}_{_safe(event.get('event_id'))}"
            print(f"running {event.get('alert_name')} event_id={event.get('event_id')}", flush=True)
            try:
                alert_started = perf_counter()
                result = run_single_alert(
                    client=client,
                    config=config,
                    event_id=event.get("event_id"),
                    event_rel_type=event.get("cpr_rel_type") or event.get("event_rel_type"),
                    event_operation=event.get("operation"),
                    score_stats=score_stats,
                )
                detection = result.metadata.get("detection", {})
                output_started = perf_counter()
                path = write_result(result, batch_dir, run_id=run_id)
                output_write_ms = (perf_counter() - output_started) * 1000.0
                alert_total_ms = (perf_counter() - alert_started) * 1000.0
                summary.append(
                    {
                        "alert_name": event.get("alert_name"),
                        "case": event.get("case"),
                        "label": event.get("label"),
                        "event_id": event.get("event_id"),
                        "raw_event_id": event.get("raw_event_id"),
                        "cpr_rel_type": event.get("cpr_rel_type"),
                        "status": "ok",
                        "result_path": str(path),
                        "alert_score": result.alert_score,
                        "path_count": len(result.path_scores),
                        "selected_path_count": len(result.selected_path_ids),
                        "graph_events": len(result.graph.events),
                        "graph_nodes": len(result.graph.entities),
                        "truncated": result.graph.truncated,
                        "attack_detected": detection.get("final_attack_detected"),
                        "supplement_attempted": detection.get("supplement_attempted"),
                        "detection": detection,
                        "alert_total_ms": alert_total_ms,
                        "output_write_ms": output_write_ms,
                        "phase_timings": result.metadata.get("phase_timings", {}),
                        "neo4j_timing_summary": result.metadata.get("neo4j_timing_summary", {}),
                        "neo4j_timings": result.metadata.get("neo4j_timings", []),
                    }
                )
            except Exception as exc:  # Keep the batch useful even if one alert is problematic.
                summary.append(
                    {
                        "alert_name": event.get("alert_name"),
                        "case": event.get("case"),
                        "label": event.get("label"),
                        "event_id": event.get("event_id"),
                        "status": "error",
                        "error": exc.__class__.__name__,
                        "error_message": str(exc),
                    }
                )
                print(f"  error: {exc.__class__.__name__}: {exc}", flush=True)
    finally:
        client.close()

    batch_elapsed_ms = (perf_counter() - batch_started) * 1000.0
    summary_path = batch_dir / "summary.json"
    backend = str(cfg_get(config, "expansion.backend", cfg_get(config, "neo4j.backend", "event")))
    summary_payload = {
        "batch_id": batch_id,
        "backend": backend,
        "postgres_incident_strategy": (
            str(cfg_get(config, "postgres.incident_strategy", ""))
            if backend == "postgres"
            else None
        ),
        "batch_elapsed_ms": batch_elapsed_ms,
        "score_stats_timing": score_stats_timing,
        "alerts": summary,
        "aggregate": aggregate_summary(summary, score_stats_timing, batch_elapsed_ms),
    }
    summary_path.write_text(json.dumps(summary_payload, indent=2, ensure_ascii=False))
    summary_zh_path = batch_dir / "summary_zh.md"
    write_chinese_summary(summary_zh_path, summary_payload)
    print(f"wrote {summary_path}")
    print(f"wrote {summary_zh_path}")


def _safe(value: Any) -> str:
    text = str(value or "unknown")
    return "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in text)


def write_chinese_summary(path: Path, payload: dict[str, Any]) -> None:
    aggregate = payload.get("aggregate") or {}
    alerts = payload.get("alerts") or []
    db_label = _database_label(payload)
    batch_elapsed_ms = float(aggregate.get("batch_elapsed_ms") or payload.get("batch_elapsed_ms") or 0.0)
    neo4j_total_ms = float(aggregate.get("neo4j_total_ms") or 0.0)
    local_ms = float(aggregate.get("local_or_overhead_ms") or 0.0)
    neo4j_share = (neo4j_total_ms / batch_elapsed_ms * 100.0) if batch_elapsed_ms > 0 else 0.0

    lines = [
        "# NoDoze 批量分析中文总结",
        "",
        f"批次：`{payload.get('batch_id', 'unknown')}`",
        f"后端：`{payload.get('backend', 'event')}`",
    ]
    if payload.get("postgres_incident_strategy"):
        lines.append(f"PostgreSQL incident 策略：`{payload.get('postgres_incident_strategy')}`")
    lines.extend(
        [
        "",
        "## 总体结果",
        "",
        "| 指标 | 数值 |",
        "| --- | ---: |",
        f"| Alert 总数 | {int(aggregate.get('alerts_total') or len(alerts))} |",
        f"| 成功 Alert 数 | {int(aggregate.get('alerts_ok') or 0)} |",
        f"| 失败 Alert 数 | {int(aggregate.get('alerts_error') or 0)} |",
        f"| 批量总耗时 | {_fmt_ms(batch_elapsed_ms)} |",
        f"| {db_label}交互总耗时 | {_fmt_ms(neo4j_total_ms)} |",
        f"| 本地计算/写文件/调度耗时 | {_fmt_ms(local_ms)} |",
        f"| {db_label}耗时占比 | {neo4j_share:.2f}% |",
        "",
        "## 分阶段耗时",
        "",
        "| 阶段 | 耗时 |",
        "| --- | ---: |",
        ]
    )
    for name, value in (aggregate.get("phase_totals_ms") or {}).items():
        lines.append(f"| `{name}` | {_fmt_ms(float(value or 0.0))} |")

    lines.extend(
        [
            "",
            f"## {db_label}查询耗时",
            "",
            "| 查询 | 调用次数 | 返回行数 | 耗时 |",
            "| --- | ---: | ---: | ---: |",
        ]
    )
    for name, bucket in (aggregate.get("neo4j_by_name") or {}).items():
        calls = int(bucket.get("calls") or 0)
        rows = int(bucket.get("rows") or 0)
        elapsed = float(bucket.get("elapsed_ms") or 0.0)
        lines.append(f"| `{name}` | {calls} | {rows} | {_fmt_ms(elapsed)} |")

    lines.extend(
        [
            "",
            "## Alert 明细",
            "",
            f"| Alert | Case | 状态 | 分数 | 攻击检出 | 补扩展 | 路径数 | 选中路径 | 事件数 | 节点数 | 是否截断 | 总耗时 | {db_label}耗时 |",
            "| --- | --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |",
        ]
    )
    for item in alerts:
        lines.append(
            "| "
            f"`{item.get('alert_name', 'unknown')}` | "
            f"{item.get('case', '')} | "
            f"{item.get('status', '')} | "
            f"{_fmt_float(item.get('alert_score'))} | "
            f"{item.get('attack_detected')} | "
            f"{item.get('supplement_attempted')} | "
            f"{int(item.get('path_count') or 0)} | "
            f"{int(item.get('selected_path_count') or 0)} | "
            f"{int(item.get('graph_events') or 0)} | "
            f"{int(item.get('graph_nodes') or 0)} | "
            f"{item.get('truncated')} | "
            f"{_fmt_ms(float(item.get('alert_total_ms') or 0.0))} | "
            f"{_fmt_ms(float((item.get('neo4j_timing_summary') or {}).get('total_ms') or 0.0))} |"
        )

    errors = aggregate.get("errors") or []
    if errors:
        lines.extend(["", "## 错误", ""])
        for error in errors:
            lines.append(
                f"- `{error.get('alert_name', 'unknown')}`："
                f"{error.get('error', 'Error')}，{error.get('error_message', '')}"
            )

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _fmt_ms(value: float) -> str:
    return f"{value:.2f} ms"


def _fmt_float(value: Any) -> str:
    if value is None:
        return ""
    return f"{float(value):.6f}"


def _database_label(payload: dict[str, Any]) -> str:
    backend = str(payload.get("backend") or "").lower()
    if backend == "postgres":
        return "PostgreSQL "
    if backend == "cpr_split":
        return "CPR Neo4j "
    return "Neo4j "


def aggregate_summary(
    summary: list[dict[str, Any]],
    score_stats_timing: dict[str, Any],
    batch_elapsed_ms: float,
) -> dict[str, Any]:
    ok = [item for item in summary if item.get("status") == "ok"]
    errors = [item for item in summary if item.get("status") != "ok"]
    neo4j_ms = float(score_stats_timing.get("neo4j_timing_summary", {}).get("total_ms") or 0.0)
    phase_totals: dict[str, float] = {}
    neo4j_by_name: dict[str, dict[str, Any]] = {}
    for item in ok:
        neo4j_ms += float(item.get("neo4j_timing_summary", {}).get("total_ms") or 0.0)
        for name, value in (item.get("phase_timings") or {}).items():
            phase_totals[name] = phase_totals.get(name, 0.0) + float(value or 0.0)
        by_name = item.get("neo4j_timing_summary", {}).get("by_name") or {}
        for name, bucket in by_name.items():
            agg = neo4j_by_name.setdefault(name, {"calls": 0, "elapsed_ms": 0.0, "rows": 0})
            agg["calls"] += int(bucket.get("calls") or 0)
            agg["elapsed_ms"] += float(bucket.get("elapsed_ms") or 0.0)
            agg["rows"] += int(bucket.get("rows") or 0)
    for name, bucket in (score_stats_timing.get("neo4j_timing_summary", {}).get("by_name") or {}).items():
        agg = neo4j_by_name.setdefault(name, {"calls": 0, "elapsed_ms": 0.0, "rows": 0})
        agg["calls"] += int(bucket.get("calls") or 0)
        agg["elapsed_ms"] += float(bucket.get("elapsed_ms") or 0.0)
        agg["rows"] += int(bucket.get("rows") or 0)
    return {
        "alerts_total": len(summary),
        "alerts_ok": len(ok),
        "alerts_error": len(errors),
        "batch_elapsed_ms": batch_elapsed_ms,
        "neo4j_total_ms": neo4j_ms,
        "local_or_overhead_ms": max(0.0, batch_elapsed_ms - neo4j_ms),
        "phase_totals_ms": phase_totals,
        "neo4j_by_name": neo4j_by_name,
        "errors": errors,
    }


if __name__ == "__main__":
    main()
