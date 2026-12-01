"""Resolve and validate the five JSON query forms without database access."""

from __future__ import annotations

import copy
import datetime as dt
import json
import math
import re
from pathlib import Path
from typing import Any


class ConfigurationError(ValueError):
    """An input does not satisfy the query contract."""


IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
OPERATION = re.compile(r"[A-Z][A-Z0-9_]*\Z")
PLACEHOLDER = re.compile(r"(?:SEED|SOURCE|TARGET|INTERMEDIATE|FINAL_TARGET|PRIORITY)_ID(?:_[A-Z0-9]+)?\Z")
ISO_TIME = re.compile(
    r"(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})\Z"
)
SORT_KEYS = frozenset({
    "id", "edge_id", "time", "time_max", "time_bound", "hop", "risk_bucket",
    "anomaly_score", "score", "mode", "in_heat", "predicted_anomalous",
    "operation_priority", "max_bucket", "max_score", "sum_score",
})
PATH_KEYS = frozenset({"max_bucket", "max_score", "sum_score"})
CONDITION_OPERATORS = frozenset({
    "eq", "ieq", "ne", "in", "contains", "icontains", "starts_with",
    "ends_with", "iends_with", "exists",
})
_PROBE = {"row_limit": 1, "order": [], "scan_batches": "until_hit", "exclude_visited": False, "exclude_path_nodes": False}
_EVIDENCE = {
    "level": "summary", "event_budget": None, "scope": "window_intersection",
    "per_group_row_limit": None, "group_order": "selection",
    "event_order": [{"key": "time", "order": "asc"}, {"key": "edge_id", "order": "asc"}],
    "dedup": "event_uuid",
}
_SCORING = {"fields": [{"field": "anomaly_score", "weight": 1.0, "missing": 0.0}], "bonuses": []}


def _fail(path: str, message: str) -> None:
    raise ConfigurationError(f"{path}: {message}")


def _object(value: Any, path: str, allowed: set[str], required: set[str] | None = None) -> dict:
    if not isinstance(value, dict):
        _fail(path, "must be an object")
    unknown = set(value) - allowed
    if unknown:
        _fail(path, f"unknown fields: {', '.join(sorted(unknown))}")
    missing = (required or set()) - set(value)
    if missing:
        _fail(path, f"missing fields: {', '.join(sorted(missing))}")
    return value


def _enum(value: Any, options: set[str] | frozenset[str], path: str) -> None:
    if not isinstance(value, str) or value not in options:
        _fail(path, f"must be one of {', '.join(sorted(options))}")


def _boolean(value: Any, path: str) -> None:
    if type(value) is not bool:
        _fail(path, "must be a boolean")


def _number(value: Any, path: str, *, positive: bool = False, integer: bool = False, nullable: bool = False) -> None:
    if value is None and nullable:
        return
    if type(value) not in ((int,) if integer else (int, float)):
        _fail(path, "must be an integer" if integer else "must be a finite number")
    if type(value) is float and not math.isfinite(value):
        _fail(path, "must be finite")
    if positive and value <= 0:
        _fail(path, "must be positive")


def _json_value(value: Any, path: str) -> None:
    if type(value) is int:
        if not -(2**63) <= value < 2**63:
            _fail(path, "integers must fit the database integer range")
        return
    if value is None or type(value) in (str, bool):
        return
    if type(value) is float:
        _number(value, path)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _json_value(item, f"{path}[{index}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                _fail(path, "object keys must be strings")
            _json_value(item, f"{path}.{key}")
    else:
        _fail(path, "must contain JSON values only")


def identifier(value: Any, path: str = "identifier") -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        _fail(path, "must be a plain identifier")
    return value


def timestamp_ns(value: Any, path: str = "time") -> int:
    """Parse a zoned ISO timestamp, retaining all nine fractional digits."""
    match = ISO_TIME.fullmatch(value) if isinstance(value, str) else None
    if not match:
        _fail(path, "must be an ISO timestamp with seconds, a timezone and at most nine fractional digits")
    date, clock, fraction, zone = match.groups()
    if zone != "Z" and (int(zone[1:3]) > 23 or int(zone[4:6]) > 59):
        _fail(path, "invalid timezone offset")
    try:
        stamp = dt.datetime.fromisoformat(f"{date}T{clock}{'+00:00' if zone == 'Z' else zone}")
    except ValueError as exc:
        _fail(path, str(exc))
    delta = stamp.astimezone(dt.timezone.utc) - dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    result = (delta.days * 86400 + delta.seconds) * 1_000_000_000 + int((fraction or "").ljust(9, "0") or "0")
    if not -(2**63) <= result < 2**63:
        _fail(path, "nanoseconds exceed the database integer range")
    return result


def _merge(base: Any, override: Any) -> Any:
    if isinstance(base, dict) and isinstance(override, dict):
        result = copy.deepcopy(base)
        for key, value in override.items():
            result[key] = _merge(result[key], value) if key in result else copy.deepcopy(value)
        return result
    return copy.deepcopy(override)


def _ids(value: Any, path: str) -> list[str]:
    if not isinstance(value, list) or not value:
        _fail(path, "must be a nonempty array of string IDs")
    result = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or any(ord(char) < 32 for char in item):
            _fail(path, "IDs must be nonempty strings without control characters")
        if PLACEHOLDER.fullmatch(item):
            _fail(path, "replace placeholder IDs before generation")
        if item not in result:
            result.append(item)
    return result


def _condition(value: Any, path: str, depth: int = 0) -> None:
    if depth > 32:
        _fail(path, "condition nesting exceeds 32 levels")
    if not isinstance(value, dict):
        _fail(path, "must be a condition object")
    combinators = set(value) & {"any", "all"}
    if combinators:
        if len(value) != 1 or len(combinators) != 1:
            _fail(path, "a condition must contain one combinator or one leaf")
        key = next(iter(combinators))
        if not isinstance(value[key], list) or not value[key]:
            _fail(path, "condition arrays must not be empty")
        for index, child in enumerate(value[key]):
            _condition(child, f"{path}.{key}[{index}]", depth + 1)
        return
    _object(value, path, {"field", "op", "value"}, {"field", "op", "value"})
    identifier(value["field"], f"{path}.field")
    _enum(value["op"], CONDITION_OPERATORS, f"{path}.op")
    operand = value["value"]
    if value["op"] == "exists":
        _boolean(operand, f"{path}.value")
    elif value["op"] == "in":
        if not isinstance(operand, list) or not operand or any(type(item) not in (str, int, float, bool) for item in operand):
            _fail(path, "in requires a nonempty scalar array")
    elif value["op"] not in {"eq", "ne"}:
        if not isinstance(operand, str):
            _fail(path, "text comparisons require a string value")
    elif type(operand) not in (str, int, float, bool):
        _fail(path, "comparisons require a non-null scalar value")


def _target(value: Any, path: str, *, nullable: bool) -> None:
    if value is None and nullable:
        return
    _object(value, path, {"ids", "where"})
    if not value:
        _fail(path, "target must contain ids or where")
    if "ids" in value:
        value["ids"] = _ids(value["ids"], f"{path}.ids")
    if "where" in value:
        _condition(value["where"], f"{path}.where")


def _operations(value: Any, path: str) -> None:
    if value is None:
        return
    if not isinstance(value, list) or not value:
        _fail(path, "must be null or a nonempty operation array")
    for operation in value:
        if not isinstance(operation, str) or not OPERATION.fullmatch(operation) or operation.startswith("HM_") or operation.endswith("_CPR"):
            _fail(path, "use logical uppercase operation names without view prefixes or suffixes")
    value[:] = list(dict.fromkeys(value))


def _sort(value: Any, path: str, *, sql: bool = False, evidence: bool = False) -> None:
    if not isinstance(value, list):
        _fail(path, "must be a sorting array")
    for index, item in enumerate(value):
        loc = f"{path}[{index}]"
        _object(item, loc, {"key", "order", "missing"}, {"key", "order"})
        _enum(item["key"], SORT_KEYS, f"{loc}.key")
        _enum(item["order"], {"asc", "desc"}, f"{loc}.order")
        if sql and item["key"] in PATH_KEYS:
            _fail(loc, "path aggregates are unavailable before the database expansion")
        if evidence and item["key"] not in {"time", "edge_id"}:
            _fail(loc, "evidence ordering accepts time and edge_id only")
        if "missing" in item and type(item["missing"]) not in (str, bool, int, float):
            _fail(loc, "missing must be a scalar")


def _access(value: Any, path: str) -> None:
    keys = {"mode", "normal_expansion", "probe_normal_expansion", "empty_scope", "group_order", "fallback_schedule", "row_merge"}
    _object(value, path, keys, keys)
    _enum(value["mode"], {"risk_first", "representative"}, f"{path}.mode")
    for key in ("normal_expansion", "probe_normal_expansion"):
        _enum(value[key], {"supplement_all", "on_empty", "none"}, f"{path}.{key}")
    _enum(value["empty_scope"], {"frontier", "batch"}, f"{path}.empty_scope")
    if value["group_order"] not in [["heat", "normal", "supplement"], ["heat", "supplement", "normal"]]:
        _fail(path, "group_order must contain heat, normal and supplement in a supported order")
    _enum(value["fallback_schedule"], {"after_group", "after_batch"}, f"{path}.fallback_schedule")
    if value["fallback_schedule"] == "after_batch" and value["group_order"] != ["heat", "supplement", "normal"]:
        _fail(path, "after_batch requires heat, supplement, normal ordering")
    _enum(value["row_merge"], {"query_order"}, f"{path}.row_merge")


def _traversal(value: Any, path: str, *, online: bool = False) -> None:
    keys = {"simple_paths", "path_filter_stage", "edge_identity", "visited", "frontier_merge", "time_bound", "parent_binding", "cap_policy", "sql_order", "processing_order", "frontier_order"}
    _object(value, path, keys, keys)
    _boolean(value["simple_paths"], f"{path}.simple_paths")
    _enum(value["path_filter_stage"], {"database", "processing"}, f"{path}.path_filter_stage")
    _enum(value["edge_identity"], {"logical", "physical"}, f"{path}.edge_identity")
    seen = _object(value["visited"], f"{path}.visited", {"key", "update"}, {"key", "update"})
    _enum(seen["key"], {"node", "node_mode", "none"}, f"{path}.visited.key")
    _enum(seen["update"], {"on_discovery", "after_layer_before_cap"}, f"{path}.visited.update")
    merge = _object(value["frontier_merge"], f"{path}.frontier_merge", {"key", "keep", "ties"}, {"key", "keep", "ties"})
    _enum(merge["key"], {"node", "node_mode", "none"}, f"{path}.frontier_merge.key")
    _enum(merge["keep"], {"first", "min_bound", "max_bound"}, f"{path}.frontier_merge.keep")
    _enum(merge["ties"], {"first_seen"}, f"{path}.frontier_merge.ties")
    if merge["key"] == "none" and merge["keep"] != "first":
        _fail(path, "unmerged states require keep=first")
    bound = _object(value["time_bound"], f"{path}.time_bound", {"initial", "next"}, {"initial", "next"})
    _enum(bound["initial"], {"window_start", "window_end"}, f"{path}.time_bound.initial")
    _enum(bound["next"], {"edge_min", "edge_max"}, f"{path}.time_bound.next")
    _enum(value["parent_binding"], {"candidate", "state_first"}, f"{path}.parent_binding")
    _enum(value["cap_policy"], {"stop_processing_rows", "rank_then_truncate", "truncate_then_rank"}, f"{path}.cap_policy")
    for key in ("sql_order", "processing_order", "frontier_order"):
        _sort(value[key], f"{path}.{key}", sql=key == "sql_order")
    if value["cap_policy"] == "stop_processing_rows" and (seen["update"] != "on_discovery" or merge["keep"] != "first" or value["frontier_order"]):
        _fail(path, "prefix caps require immediate visited, first state retention and an unsorted frontier")
    if online and (seen["update"] != "on_discovery" or value["cap_policy"] != "rank_then_truncate"):
        _fail(path, "online selection requires immediate visited and rank_then_truncate")


def _probe(value: Any, path: str) -> None:
    keys = set(_PROBE)
    _object(value, path, keys, keys)
    _number(value["row_limit"], f"{path}.row_limit", positive=True, integer=True)
    _sort(value["order"], f"{path}.order", sql=True)
    _enum(value["scan_batches"], {"until_hit", "all"}, f"{path}.scan_batches")
    for key in ("exclude_visited", "exclude_path_nodes"):
        _boolean(value[key], f"{path}.{key}")


def _limits(value: Any, path: str, query: str) -> None:
    keys = {"row_limit", "frontier_cap", "batch_size", "timeout_seconds", "total_timeout_seconds", "candidate_limit"}
    _object(value, path, keys, keys)
    for key, item in value.items():
        _number(item, f"{path}.{key}", positive=True, integer=key not in {"timeout_seconds", "total_timeout_seconds"}, nullable=key in {"total_timeout_seconds", "candidate_limit"})
    if query in {"Q1", "Q2", "Q3"} and value["candidate_limit"] is not None:
        _fail(path, "candidate_limit is reserved for candidate selection queries")


def _stop_probe(config: dict, path: str, query: str, witness: dict) -> None:
    _boolean(config["probe_before_expand"], f"{path}.probe_before_expand")
    _target(config["target"], f"{path}.target", nullable=query != "Q3")
    _object(config["stop"], f"{path}.stop", {"mode"}, {"mode"})
    modes = {"none", "first_hit", "after_hit_layer"} | ({"witness_limit"} if query != "Q3" else set())
    _enum(config["stop"]["mode"], modes, f"{path}.stop.mode")
    if config["target"] is None and (config["probe_before_expand"] or config["stop"]["mode"] != "none"):
        _fail(path, "target-free tracing cannot probe or stop on a hit")
    if config["probe_before_expand"] and config["stop"]["mode"] != "first_hit":
        _fail(path, "target probing requires first_hit stopping")
    if config["stop"]["mode"] == "witness_limit" and witness["limit"] is None:
        _fail(path, "witness_limit stopping requires a finite witness limit")
    _probe(config["probe"], f"{path}.probe")


def _scoring(value: Any, path: str) -> None:
    _object(value, path, {"fields", "bonuses"}, {"fields", "bonuses"})
    if not isinstance(value["fields"], list) or not isinstance(value["bonuses"], list):
        _fail(path, "fields and bonuses must be arrays")
    for index, field in enumerate(value["fields"]):
        loc = f"{path}.fields[{index}]"
        _object(field, loc, {"field", "weight", "missing"}, {"field", "weight", "missing"})
        identifier(field["field"], f"{loc}.field")
        if field["field"] in PATH_KEYS | {"score"}:
            _fail(loc, "scoring cannot depend on its own score or future path aggregates")
        _number(field["weight"], f"{loc}.weight")
        _number(field["missing"], f"{loc}.missing")
    for index, bonus in enumerate(value["bonuses"]):
        loc = f"{path}.bonuses[{index}]"
        _object(bonus, loc, {"when", "add"}, {"when", "add"})
        _condition(bonus["when"], f"{loc}.when")
        def referenced(condition):
            if "field" in condition:
                return {condition["field"]}
            return set().union(*(referenced(child) for children in condition.values() for child in children))
        if referenced(bonus["when"]) & (PATH_KEYS | {"score"}):
            _fail(loc, "scoring bonuses cannot depend on their own score or future aggregates")
        _number(bonus["add"], f"{loc}.add")


def _candidate(value: Any, path: str) -> None:
    _object(value, path, {"strategy", "ranking", "ties"}, {"strategy", "ranking", "ties"})
    _enum(value["strategy"], {"best_rank", "first_seen"}, f"{path}.strategy")
    _enum(value["ties"], {"first_seen"}, f"{path}.ties")
    _sort(value["ranking"], f"{path}.ranking")
    if (value["strategy"] == "first_seen") != (not value["ranking"]):
        _fail(path, "first_seen requires an empty ranking; best_rank requires a nonempty ranking")


def _evidence(value: Any, path: str) -> None:
    keys = set(_EVIDENCE)
    _object(value, path, keys, keys)
    _enum(value["level"], {"summary", "raw_events"}, f"{path}.level")
    _enum(value["scope"], {"window_intersection", "group"}, f"{path}.scope")
    _enum(value["group_order"], {"selection"}, f"{path}.group_order")
    _enum(value["dedup"], {"event_uuid", "composite", "none"}, f"{path}.dedup")
    for key in ("event_budget", "per_group_row_limit"):
        _number(value[key], f"{path}.{key}", positive=True, integer=True, nullable=True)
    _sort(value["event_order"], f"{path}.event_order", evidence=True)


def resolve_request(request: dict) -> dict:
    """Return a detached, fully resolved request; never read inputs at import time."""
    _json_value(request, "request")
    if not isinstance(request, dict):
        _fail("request", "must be an object")
    query = request.get("query")
    _enum(query, {"Q1", "Q2", "Q3", "Q4", "Q5"}, "query")
    required = {"query", "seed_ids", "window"} | ({"stages"} if query == "Q3" else set())
    base = json.loads((Path(__file__).parent / "templates" / f"{query}.json").read_text(encoding="utf-8"))
    base["traversal"].setdefault("path_filter_stage", "database")
    base.update({"graph": {"node_label": "TraceNode", "id_property": "index_id"}, "match_seed": False, "operation_weights": {}, "evidence": copy.deepcopy(_EVIDENCE), "scoring": copy.deepcopy(_SCORING)})
    if query in {"Q1", "Q2"}:
        base["target"] = None
    if query == "Q4":
        base["output"] = {"include_candidate_paths": True}
    allowed = set(base)
    if query == "Q3":
        allowed.add("probe")
    _object(request, "request", allowed, required)
    _object(request["window"], "window", {"start", "end"}, {"start", "end"})
    config = _merge(base, request)
    if type(config["version"]) is not int or config["version"] != 1:
        _fail("version", "must be 1")
    config["seed_ids"] = _ids(config["seed_ids"], "seed_ids")
    if query == "Q3" and len(config["seed_ids"]) != 1:
        _fail("seed_ids", "this query accepts exactly one starting entity")
    window = _object(config["window"], "window", {"start", "end"}, {"start", "end"})
    window["start_ns"] = timestamp_ns(window["start"], "window.start")
    window["end_ns"] = timestamp_ns(window["end"], "window.end")
    if window["start_ns"] > window["end_ns"]:
        _fail("window", "start must not follow end")
    graph = _object(config["graph"], "graph", {"node_label", "id_property"}, {"node_label", "id_property"})
    for key, value in graph.items():
        identifier(value, f"graph.{key}")
    _boolean(config["match_seed"], "match_seed")
    _operations(config["edge_types"], "edge_types")
    _access(config["access"], "access")
    _limits(config["limits"], "limits", query)
    _scoring(config["scoring"], "scoring")
    _evidence(config["evidence"], "evidence")
    if query == "Q5":
        _object(config["selection"], "selection", {"strategy", "path_budget", "node_budget", "edge_budget", "include_seeds_in_budget", "require_new_node", "path_score_source", "ranking", "path_dedup", "edge_dedup", "edge_order", "edge_rule"}, {"strategy", "path_budget", "node_budget", "edge_budget", "include_seeds_in_budget", "require_new_node", "path_score_source", "path_dedup", "edge_dedup", "edge_order"})
    if not isinstance(config["operation_weights"], dict):
        _fail("operation_weights", "must be an object")
    for key, value in config["operation_weights"].items():
        _operations([key], "operation_weights")
        _number(value, f"operation_weights.{key}")
    output_keys = {"target_hit_limit"} if query in {"Q1", "Q2", "Q3"} else ({"include_candidate_paths"} if query == "Q4" else {"path_limit"})
    _object(config["output"], "output", output_keys, output_keys)
    for key, value in config["output"].items():
        if key == "include_candidate_paths":
            _boolean(value, f"output.{key}")
        else:
            _number(value, f"output.{key}", positive=True, integer=True, nullable=True)
    if query in {"Q1", "Q2", "Q3"}:
        witness = _object(config["witness"], "witness", {"format", "limit", "dedup"}, {"format", "limit", "dedup"})
        _enum(witness["format"], {"terminal_edges", "path"}, "witness.format")
        _enum(witness["dedup"], {"none", "edge", "path"}, "witness.dedup")
        _number(witness["limit"], "witness.limit", positive=True, integer=True, nullable=True)
    if query == "Q3":
        if "probe" in config:
            config["probe"] = _merge({**_PROBE, "scan_batches": "all"}, config["probe"])
            _probe(config["probe"], "probe")
        handoff = _object(config["handoff"], "handoff", {"selection", "time_bound"}, {"selection", "time_bound"})
        _enum(handoff["selection"], {"first_hit"}, "handoff.selection")
        _enum(handoff["time_bound"], {"inherit", "reset"}, "handoff.time_bound")
        if not isinstance(request["stages"], list) or not request["stages"]:
            _fail("stages", "must be a nonempty stage array")
        stages = []
        stage_keys = {"direction", "max_hops", "target", "probe_before_expand", "stop", "edge_types", "probe", "access", "traversal", "limits"}
        for index, original in enumerate(request["stages"]):
            loc = f"stages[{index}]"
            _object(original, loc, stage_keys, {"direction", "max_hops", "target"})
            stage_default = {key: copy.deepcopy(config[key]) for key in ("edge_types", "access", "traversal", "limits")}
            stage_default.update({"probe_before_expand": False, "stop": {"mode": "first_hit"}, "probe": _merge({**_PROBE, "scan_batches": "all"}, config.get("probe", {}))})
            stage = _merge(stage_default, original)
            _enum(stage["direction"], {"forward", "backward", "both"}, f"{loc}.direction")
            _number(stage["max_hops"], f"{loc}.max_hops", positive=True, integer=True)
            _operations(stage["edge_types"], f"{loc}.edge_types")
            _access(stage["access"], f"{loc}.access")
            _traversal(stage["traversal"], f"{loc}.traversal")
            _limits(stage["limits"], f"{loc}.limits", query)
            _stop_probe(stage, loc, query, config["witness"])
            stages.append(stage)
        config["stages"] = stages
        if "probe" in config:
            _probe(_merge({**_PROBE, "scan_batches": "all"}, config["probe"]), "probe")
    else:
        _enum(config["direction"], {"forward", "backward", "both"}, "direction")
        _number(config["max_hops"], "max_hops", positive=True, integer=True)
        _traversal(config["traversal"], "traversal", online=query == "Q5" and config["selection"]["strategy"] == "online_path_union")
        if query in {"Q1", "Q2"}:
            _stop_probe(config, "request", query, config["witness"])
    if query in {"Q4", "Q5"}:
        _candidate(config["candidate_selection"], "candidate_selection")
    if query == "Q4":
        _number(config["top_k"], "top_k", positive=True, integer=True)
        candidate = _object(config["candidate_filter"], "candidate_filter", {"exclude_seeds", "require_score", "min_score"}, {"exclude_seeds", "require_score", "min_score"})
        for key in ("exclude_seeds", "require_score"):
            _boolean(candidate[key], f"candidate_filter.{key}")
        _number(candidate["min_score"], "candidate_filter.min_score", nullable=True)
        _sort(config["ranking"], "ranking")
        if not config["ranking"]:
            _fail("ranking", "must contain at least one ranking key")
        if config["evidence"]["level"] == "raw_events" and not config["output"]["include_candidate_paths"]:
            _fail("output", "event evidence requires candidate paths")
    if query == "Q5":
        selection = config["selection"]
        selection_keys = {"strategy", "path_budget", "node_budget", "edge_budget", "include_seeds_in_budget", "require_new_node", "path_score_source", "ranking", "path_dedup", "edge_dedup", "edge_order", "edge_rule"}
        _object(selection, "selection", selection_keys)
        _enum(selection["strategy"], {"ranked_path_union", "ranked_endpoints", "online_path_union"}, "selection.strategy")
        for key in ("node_budget", "edge_budget", "path_budget"):
            _number(selection[key], f"selection.{key}", positive=True, integer=True, nullable=key == "path_budget")
        for key in ("include_seeds_in_budget", "require_new_node"):
            _boolean(selection[key], f"selection.{key}")
        _enum(selection["path_score_source"], {"anomaly_score", "score"}, "selection.path_score_source")
        _enum(selection["path_dedup"], {"edge_sequence", "none"}, "selection.path_dedup")
        _enum(selection["edge_dedup"], {"identity", "none"}, "selection.edge_dedup")
        _enum(selection["edge_order"], {"selection", "discovery"}, "selection.edge_order")
        if selection["include_seeds_in_budget"] and len(config["seed_ids"]) > selection["node_budget"]:
            _fail("selection.node_budget", "must accommodate all budgeted seeds")
        if selection["strategy"] == "online_path_union":
            if "ranking" in request.get("selection", {}):
                _fail("selection.ranking", "must be absent for online selection")
            selection.pop("ranking", None)
        else:
            _sort(selection["ranking"], "selection.ranking")
            if not selection["ranking"]:
                _fail("selection.ranking", "must contain at least one ranking key")
        if selection["strategy"] == "ranked_endpoints":
            selection.setdefault("edge_rule", "selected_endpoint")
            _enum(selection["edge_rule"], {"selected_endpoint", "both_endpoints"}, "selection.edge_rule")
            if selection["path_budget"] is not None or selection["require_new_node"] or selection["path_dedup"] != "none":
                _fail("selection", "endpoint selection requires null path_budget, false require_new_node and no path deduplication")
            if any(item["key"] in PATH_KEYS for item in selection["ranking"]):
                _fail("selection.ranking", "endpoint selection cannot rank by path aggregates")
        elif "edge_rule" in selection or selection["edge_dedup"] != "identity":
            _fail("selection", "path union requires identity edge deduplication and no edge_rule")
    _traversal(config["traversal"], "traversal", online=query == "Q5" and config["selection"]["strategy"] == "online_path_union")
    inactive = []
    if query == "Q5" and config["selection"]["strategy"] != "ranked_endpoints":
        inactive.append("candidate_selection")
    if config["evidence"]["level"] == "summary":
        inactive.append("evidence.recovery")
    if query in {"Q1", "Q2"} and not config["probe_before_expand"]:
        inactive.append("probe")
    if query == "Q3":
        inactive.extend(f"stages[{index}].probe" for index, stage in enumerate(config["stages"]) if not stage["probe_before_expand"])
    config["inactive"] = inactive
    return config
