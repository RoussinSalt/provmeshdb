from __future__ import annotations

from datetime import datetime, timezone
from time import perf_counter
from typing import Any

from .config import cfg_get
from .cpr_dependency_graph import HeatFirstCprDependencyGraphBuilder
from .cpr_neo4j_client import DEFAULT_CPR_BASES, NoDozeCprSplitNeo4jClient
from .dependency_graph import DependencyGraphBuilder, expansion_config_from_dict
from .merge import merge_config_from_dict, select_paths
from .models import DependencyEvent, DependencyGraph, DependencyPath, PathScore, RunResult, ScoreStats
from .neo4j_client import NoDozeNeo4jClient
from .node_scores import ScoreNormalizer, score_stats_from_config
from .normalize import normalize_event
from .paths import PathEnumerator, path_config_from_dict
from .postgres_client import NoDozePostgresClient
from .scoring import PathScorer, scoring_config_from_dict


def client_from_config(config: dict[str, Any]) -> NoDozeNeo4jClient | NoDozePostgresClient:
    neo4j = config.get("neo4j", {})
    backend = str(cfg_get(config, "expansion.backend", cfg_get(config, "neo4j.backend", "event")))
    if backend == "postgres":
        postgres = config.get("postgres", {})
        return NoDozePostgresClient(
            host=str(postgres.get("host", "127.0.0.1")),
            port=int(postgres.get("port", 55432)),
            database=str(postgres.get("database", "cadets_e3_with_score")),
            user=str(postgres.get("user", "postgres")),
            password=postgres.get("password", "postgres"),
            connect_timeout=int(postgres.get("connect_timeout", 10)),
            incident_strategy=str(postgres.get("incident_strategy", "time_window_frontier")),
        )
    client_cls = NoDozeCprSplitNeo4jClient if backend == "cpr_split" else NoDozeNeo4jClient
    kwargs: dict[str, Any] = {}
    if client_cls is NoDozeCprSplitNeo4jClient:
        kwargs["cpr_bases"] = tuple(
            str(item)
            for item in cfg_get(config, "expansion.cpr_bases", list(DEFAULT_CPR_BASES))
        )
    client = client_cls(
        uri=str(neo4j.get("uri")),
        database=neo4j.get("database"),
        user=neo4j.get("user"),
        password=neo4j.get("password"),
        node_label=str(neo4j.get("node_label", "CadetsNode")),
        **kwargs,
    )
    if isinstance(client, NoDozeCprSplitNeo4jClient):
        client.refresh_cpr_relationship_types()
    return client


def prepare_score_stats(client: NoDozeNeo4jClient | NoDozePostgresClient, config: dict[str, Any]):
    normalization = str(cfg_get(config, "score.normalization", "quantile"))
    fixed_max = cfg_get(config, "score.fixed_score_max")
    if normalization == "fixed" and fixed_max is not None:
        score_min = float(cfg_get(config, "score.score_min", 0.0))
        score_max = float(fixed_max)
        if score_max <= score_min:
            score_max = score_min + 1.0
        return ScoreStats(
            scored_nodes=0,
            score_min=score_min,
            score_max=score_max,
            raw_min=None,
            raw_max=None,
            quantile=None,
            quantile_value=None,
        )
    quantile = float(cfg_get(config, "score.quantile", 0.99))
    neo4j_stats = client.score_stats(quantile=quantile)
    return score_stats_from_config(config, neo4j_stats)


def run_single_alert(
    *,
    client: NoDozeNeo4jClient | NoDozePostgresClient,
    config: dict[str, Any],
    event_id: str | int | None = None,
    event_uuid: str | None = None,
    event_rel_type: str | None = None,
    event_operation: str | None = None,
    score_stats: ScoreStats | None = None,
) -> RunResult:
    total_started = perf_counter()
    phase_timings: dict[str, float] = {}
    client.reset_timings()
    mode = str(cfg_get(config, "score.mode", "node_proxy"))
    if mode != "node_proxy":
        raise NotImplementedError(f"Only score.mode=node_proxy is implemented, got {mode!r}")

    started = perf_counter()
    if score_stats is None:
        score_stats = prepare_score_stats(client, config)
    phase_timings["prepare_score_stats_ms"] = _elapsed_ms(started)

    started = perf_counter()
    normalizer = ScoreNormalizer.from_config_and_stats(config, score_stats)
    phase_timings["build_normalizer_ms"] = _elapsed_ms(started)

    started = perf_counter()
    row = _resolve_alert_row(
        client,
        event_id=event_id,
        event_uuid=event_uuid,
        event_rel_type=event_rel_type,
        event_operation=event_operation,
    )
    phase_timings["resolve_alert_ms"] = _elapsed_ms(started)

    started = perf_counter()
    alert_event = normalize_event(row, normalizer)
    if alert_event is None:
        raise ValueError("Alert event could not be normalized into a NoDoze dependency event")
    phase_timings["normalize_alert_ms"] = _elapsed_ms(started)

    expansion_backend = str(cfg_get(config, "expansion.backend", "event"))
    expansion_config = expansion_config_from_dict(config)
    if expansion_backend == "cpr_split":
        if not isinstance(client, NoDozeCprSplitNeo4jClient):
            raise TypeError("expansion.backend=cpr_split requires NoDozeCprSplitNeo4jClient")
        builder = HeatFirstCprDependencyGraphBuilder(
            client=client,
            normalizer=normalizer,
            config=expansion_config,
            use_heat_first=bool(cfg_get(config, "expansion.cpr_heat_first", True)),
        )
    else:
        builder = DependencyGraphBuilder(
            client=client,
            normalizer=normalizer,
            config=expansion_config,
        )
    started = perf_counter()
    graph = builder.build(alert_event)
    phase_timings["build_dependency_graph_ms"] = _elapsed_ms(started)

    paths, path_scores, selected_path_ids, alert_score = _detect_on_graph(
        graph,
        alert_event,
        config,
        phase_timings=phase_timings,
        prefix="",
    )

    threshold = _detection_threshold(config)
    initial_attack_detected = alert_score >= threshold
    supplement_attempted = False
    supplement_reason = "not_needed_detected_attack" if initial_attack_detected else "not_cpr_backend"
    initial_detection = {
        "alert_score": alert_score,
        "path_count": len(path_scores),
        "selected_path_count": len(selected_path_ids),
        "attack_detected": initial_attack_detected,
    }
    if (
        expansion_backend == "cpr_split"
        and isinstance(builder, HeatFirstCprDependencyGraphBuilder)
        and bool(cfg_get(config, "expansion.cpr_supplement_on_no_attack", True))
        and not initial_attack_detected
    ):
        supplement_attempted = True
        started = perf_counter()
        before_events = len(graph.events)
        before_nodes = len(graph.entities)
        graph = builder.supplement_from_heatmap(graph, alert_event)
        phase_timings["cpr_heatmap_supplement_ms"] = _elapsed_ms(started)
        supplement_stats = graph.metadata.get("cpr_heatmap_supplement") or {}
        supplement_reason = str(supplement_stats.get("reason") or "attempted")

        paths, path_scores, selected_path_ids, alert_score = _detect_on_graph(
            graph,
            alert_event,
            config,
            phase_timings=phase_timings,
            prefix="redetect_",
        )
        graph.metadata["cpr_heatmap_supplement_delta"] = {
            "events_before": before_events,
            "events_after": len(graph.events),
            "events_added": max(0, len(graph.events) - before_events),
            "nodes_before": before_nodes,
            "nodes_after": len(graph.entities),
            "nodes_added": max(0, len(graph.entities) - before_nodes),
        }
    phase_timings["total_algorithm_ms"] = _elapsed_ms(total_started)
    final_attack_detected = alert_score >= threshold

    metadata = {
        "run_started_utc": datetime.now(timezone.utc).isoformat(),
        "score_mode": mode,
        "expansion_backend": expansion_backend,
        "score_normalizer": normalizer.metadata(),
        "config_path": config.get("_config_path"),
        "event_id": event_id,
        "event_uuid": event_uuid,
        "event_rel_type": event_rel_type,
        "event_operation": event_operation,
        "path_count": len(paths),
        "selected_path_count": len(selected_path_ids),
        "detection": {
            "threshold": threshold,
            "initial": initial_detection,
            "supplement_attempted": supplement_attempted,
            "supplement_reason": supplement_reason,
            "final_attack_detected": final_attack_detected,
            "final_alert_score": alert_score,
        },
        "phase_timings": phase_timings,
        "neo4j_timings": list(client.timings),
        "neo4j_timing_summary": client.timing_summary(),
    }
    return RunResult(
        alert_event=alert_event,
        score_stats=score_stats,
        graph=graph,
        path_scores=path_scores,
        selected_path_ids=selected_path_ids,
        alert_score=alert_score,
        metadata=metadata,
    )


def _elapsed_ms(started: float) -> float:
    return (perf_counter() - started) * 1000.0


def _detect_on_graph(
    graph: DependencyGraph,
    alert_event: DependencyEvent,
    config: dict[str, Any],
    *,
    phase_timings: dict[str, float],
    prefix: str,
) -> tuple[tuple[DependencyPath, ...], tuple[PathScore, ...], tuple[str, ...], float]:
    enumerator = PathEnumerator(config=path_config_from_dict(config))
    started = perf_counter()
    paths = enumerator.enumerate(graph, alert_event)
    phase_timings[f"{prefix}enumerate_paths_ms"] = _elapsed_ms(started)

    scorer = PathScorer(config=scoring_config_from_dict(config))
    started = perf_counter()
    path_scores = scorer.score_paths(graph, paths)
    alert_score = scorer.alert_score(path_scores)
    phase_timings[f"{prefix}score_paths_ms"] = _elapsed_ms(started)

    started = perf_counter()
    selected_path_ids = select_paths(path_scores, merge_config_from_dict(config))
    phase_timings[f"{prefix}merge_paths_ms"] = _elapsed_ms(started)
    return paths, path_scores, selected_path_ids, alert_score


def _detection_threshold(config: dict[str, Any]) -> float:
    return float(cfg_get(config, "detection.threshold", cfg_get(config, "score.alert_threshold", 0.5)))


def _resolve_alert_row(
    client: NoDozeNeo4jClient | NoDozePostgresClient,
    *,
    event_id: str | int | None,
    event_uuid: str | None,
    event_rel_type: str | None = None,
    event_operation: str | None = None,
) -> dict[str, Any]:
    if event_id is None and event_uuid is None:
        raise ValueError("Provide either event_id or event_uuid")
    row: dict[str, Any] | None = None
    if event_id is not None and isinstance(client, NoDozeCprSplitNeo4jClient):
        if event_rel_type:
            row = client.get_event_by_id_and_rel_type(event_id, event_rel_type)
        if row is None and event_operation:
            row = client.get_event_by_id_and_operation(event_id, event_operation)
    if row is None:
        row = client.get_event_by_id(event_id) if event_id is not None else client.get_event_by_uuid(str(event_uuid))
    if row is None:
        key = f"event_id={event_id}" if event_id is not None else f"event_uuid={event_uuid}"
        raise LookupError(f"Alert EVENT not found: {key}")
    return row
