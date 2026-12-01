"""Portable, standard-library execution engine for parameterized graph queries.

The backend owns database access, SQL-side ordering, filtering, and row limits.
It exposes node_info(ids), expand(states, stage, mode, probe=False, visited=()),
and recover(edge, config). Calls may return rows directly or a metadata mapping
containing rows, complete, and row_limit_hit. No connection is opened here.
"""

from __future__ import annotations

import copy
import datetime as _datetime
import functools
import json
import math
import re
import time
from dataclasses import dataclass, field
from typing import Any


def _number(value, default=0):
    if value is None:
        return default
    try:
        result = float(value)
        return result if math.isfinite(result) else default
    except (TypeError, ValueError, OverflowError):
        return default


def _integer(value, default=0):
    try:
        return int(value) if value is not None else default
    except (TypeError, ValueError, OverflowError):
        return default


def _first(mapping, *keys, default=None):
    for key in keys:
        if mapping.get(key) is not None:
            return mapping[key]
    return default


def _operation(value):
    text = str(value or "")
    if text.startswith("HM_"):
        text = text[3:]
    if text.endswith("_CPR"):
        text = text[:-4]
    if text.endswith("_cre"):
        text = text[:-4]
    if text.startswith("EVENT_"):
        text = text[6:]
    return text


def field_value(record, name):
    """Read a public logical field, preserving missing attributes as None."""
    aliases = {
        "id": ("node_id", "id", "index_id", "next_id"),
        "risk_bucket": ("risk_bucket", "riskBucket"),
        "in_heat": ("in_heat", "node_in_heat"),
        "hop": ("hop", "depth", "hop_count"),
        "edge_id": ("edge_id", "rel_id", "_id"),
        "time": ("edge_min_ts", "mints", "timestamp_rec"),
        "time_max": ("edge_max_ts", "maxts", "timestamp_rec"),
        "operation": ("operation_base", "operation", "rel_type"),
    }
    if name == "display":
        path, cmd = field_value(record, "path"), field_value(record, "cmd")
        if path or cmd:
            return path or cmd
        src, dst = field_value(record, "src_addr"), field_value(record, "dst_addr")
        if src or dst:
            def part(name):
                value = field_value(record, name)
                return "" if value is None else str(value)
            return f"{part('src_addr')}:{part('src_port')}->{part('dst_addr')}:{part('dst_port')}"
        return ""
    names = aliases.get(name, (name,))
    for source in (record, record.get("node_properties", {})):
        for key in names:
            if source.get(key) is not None:
                value = source[key]
                return _operation(value) if name == "operation" else value
    if name == "in_heat":
        return "RiskHeatmapNode" in (record.get("labels") or [])
    return None


def match_condition(record, condition):
    """Evaluate the safe condition tree used by targets and scoring bonuses."""
    if "all" in condition:
        return all(match_condition(record, item) for item in condition["all"])
    if "any" in condition:
        return any(match_condition(record, item) for item in condition["any"])
    actual = field_value(record, condition["field"])
    expected, op = condition.get("value"), condition["op"]
    if op == "exists":
        return (actual is not None) == bool(expected)
    if actual is None:
        return False
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op == "in":
        return actual in expected
    if op in ("ieq", "icontains", "iends_with"):
        actual, expected = str(actual).lower(), str(expected).lower()
        op = {"ieq": "eq", "icontains": "contains", "iends_with": "ends_with"}[op]
    if op == "eq":
        return actual == expected
    actual, expected = str(actual), str(expected)
    if op == "contains":
        return expected in actual
    if op == "starts_with":
        return actual.startswith(expected)
    if op == "ends_with":
        return actual.endswith(expected)
    raise ValueError(f"Unsupported condition operator: {op}")


def score_record(record, scoring):
    """Return the weighted score and an inspectable list of contributions."""
    components = []
    for item in scoring.get("fields", []):
        value = _number(field_value(record, item["field"]), item.get("missing", 0))
        contribution = value * item["weight"]
        components.append({"field": item["field"], "value": value,
                           "weight": item["weight"], "contribution": contribution})
    for item in scoring.get("bonuses", []):
        if match_condition(record, item["when"]):
            components.append({"when": item["when"], "contribution": item["add"]})
    return sum(item["contribution"] for item in components), components


def _sort_value(record, spec):
    key = spec["key"]
    value = field_value(record, key)
    if key == "mode":
        return 1 if value == "heat" else 0
    if key in ("in_heat", "predicted_anomalous"):
        return bool(value if value is not None else spec.get("missing", False))
    if key == "id":
        return str(value if value is not None else spec.get("missing", ""))
    default = spec.get("missing", -1)
    if key in ("time", "time_max", "time_bound", "edge_id", "hop"):
        return _integer(value, default)
    return _number(value, default)


def sort_records(records, ordering):
    """Stable, typed sorting; an empty ordering preserves discovery order."""
    if not ordering:
        return list(records)

    def compare(left, right):
        for spec in ordering:
            a, b = _sort_value(left, spec), _sort_value(right, spec)
            result = (a > b) - (a < b)
            if result:
                return -result if spec["order"] == "desc" else result
        return 0

    return sorted(records, key=functools.cmp_to_key(compare))


def _merge_dict(base, override):
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge_dict(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _iso_ns(value):
    match = re.fullmatch(r"(.+?)(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})", value)
    if not match:
        raise ValueError("An explicit timezone is required")
    base, fraction, zone = match.groups()
    stamp = _datetime.datetime.fromisoformat(base + ("+00:00" if zone == "Z" else zone))
    delta = stamp - _datetime.datetime(1970, 1, 1, tzinfo=_datetime.timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + int((fraction or "").ljust(9, "0"))


def _window(config):
    window = config["window"]
    if "start_ns" in window and "end_ns" in window:
        return int(window["start_ns"]), int(window["end_ns"])
    if "window_ns" in config:
        other = config["window_ns"]
        return int(other["start"]), int(other["end"])
    return _iso_ns(window["start"]), _iso_ns(window["end"])


def _rows(payload):
    if isinstance(payload, dict) and "rows" in payload:
        return list(payload["rows"]), payload
    return list(payload or []), {}


def _node(record):
    result = dict(record.get("node_properties") or {})
    excluded = {"node_properties", "frontier_key", "cur_id", "cur_node_type", "cur_path", "cur_cmd"}
    for key, value in record.items():
        if key not in excluded and not key.startswith(("rel_", "edge_", "cur_", "_")):
            result[key] = value
    result["node_id"] = str(field_value(record, "id") or field_value(result, "id"))
    result["in_heat"] = bool(field_value(record, "in_heat"))
    return result


def _edge_identity(edge, kind):
    src = _first(edge, "rel_src_id", "src", "source_id", "cur_id")
    dst = _first(edge, "rel_dst_id", "dst", "target_id", "node_id")
    operation = field_value(edge, "operation")
    if kind == "physical" and _first(edge, "rel_element_id", "element_id") is not None:
        return ("physical", str(_first(edge, "rel_element_id", "element_id")))
    event = _first(edge, "cre_id", "representative_id", "rel_id", "edge_id", "_id", "event_uuid")
    if kind == "logical" and event is not None:
        return "logical", str(src), str(dst), operation, str(event)
    return (kind, str(src), str(dst), operation, str(event),
            str(edge.get("rel_type")) if kind == "physical" else "",
            str(field_value(edge, "time")), str(field_value(edge, "time_max")))


@dataclass
class _State:
    node: dict
    seed_id: str
    stage: int
    depth: int
    time_bound: int
    mode: str
    key: str
    path: list = field(default_factory=list)
    node_ids: list = field(default_factory=list)
    prefix: list = field(default_factory=list)
    max_bucket: float = -1
    max_score: float = -1
    sum_score: float = 0
    score: float = 0
    score_components: list = field(default_factory=list)

    @property
    def node_id(self):
        return str(self.node["node_id"])

    def param(self):
        return {"key": self.key, "id": self.node_id, "node_id": self.node_id,
                "seed_id": self.seed_id, "stage": self.stage, "depth": self.depth,
                "hop": self.depth, "time_bound": self.time_bound, "mode": self.mode,
                "node_ids": list(self.node_ids)}

    def record(self):
        result = dict(self.node)
        result.update({"node_id": self.node_id, "id": self.node_id, "seed_id": self.seed_id,
                       "hop": self.depth, "hop_count": self.depth, "mode": self.mode,
                       "time_bound": self.time_bound, "max_bucket": self.max_bucket,
                       "max_score": self.max_score, "sum_score": self.sum_score,
                       "score": self.score, "score_components": self.score_components,
                       "witness_path": self.prefix + self.path})
        if self.path:
            last = self.path[-1]
            result.update({"operation": field_value(last, "operation"),
                           "operation_priority": last.get("operation_priority", 0),
                           "edge_min_ts": field_value(last, "time"),
                           "edge_max_ts": field_value(last, "time_max"),
                           "edge_id": field_value(last, "edge_id")})
        return result


class _Engine:
    def __init__(self, config, backend, queries):
        self.config, self.backend = config, backend
        self.started = time.monotonic()
        self.stats = {"query_count": 0, "rows_returned": 0, "rows_processed": 0,
                      "states_enqueued": 0, "states_dropped": 0, "peak_frontier": 0,
                      "candidate_records": 0, "recovery_queries": 0, "recovery_rows": 0}
        self.reasons, self.errors = [], []
        self.aborted = False
        self.nodes, self.recovery_cache = {}, {}
        self.evidence_complete, self.evidence_truncated = True, False
        self.sequence = 0
        self.queries = queries

    def incomplete(self, reason, error=None, abort=False):
        if reason not in self.reasons:
            self.reasons.append(reason)
        if error is not None:
            self.errors.append(str(error))
        self.aborted |= abort

    def deadline(self, cfg):
        limit = cfg.get("limits", {}).get("total_timeout_seconds")
        if limit is not None and time.monotonic() - self.started >= limit:
            self.incomplete("total_timeout", abort=True)
        return not self.aborted

    def load_nodes(self, ids):
        missing = [str(item) for item in ids if str(item) not in self.nodes]
        if missing:
            try:
                self.stats["query_count"] += 1
                payload = self.backend.node_info(missing)
                if isinstance(payload, dict) and "rows" not in payload:
                    records = []
                    for key, value in payload.items():
                        if value is not None:
                            record = dict(value)
                            record.setdefault("node_id", str(key))
                            records.append(record)
                else:
                    records, _ = _rows(payload)
                for record in records:
                    node = _node(record)
                    self.nodes[node["node_id"]] = node
            except Exception as error:
                self.incomplete("backend_error", error, abort=True)
            for node_id in missing:
                self.nodes.setdefault(node_id, {"node_id": node_id, "missing": True, "in_heat": False})
        return [self.nodes[str(item)] for item in ids]

    def new_key(self, node_id, seed_id, stage, bound, mode, cfg):
        self.sequence += 1
        if cfg["traversal"].get("parent_binding") == "state_first":
            return json.dumps([stage, seed_id, node_id, bound, mode], separators=(",", ":"))
        return f"state:{self.sequence}"

    def initial(self, node, cfg, stage=0, seed_id=None, bound=None, prefix=None):
        start, end = _window(cfg)
        node_id = str(node["node_id"])
        seed_id = seed_id or node_id
        mode = "heat" if cfg["access"]["mode"] == "risk_first" and node.get("in_heat") else "normal"
        if bound is None:
            bound = end if cfg["traversal"]["time_bound"]["initial"] == "window_end" else start
        scoring_input = dict(node, mode=mode, hop=0, time_bound=bound)
        score, components = score_record(scoring_input, cfg.get("scoring", {"fields": [{"field": "anomaly_score", "weight": 1, "missing": 0}]}))
        use_score = cfg.get("selection", {}).get("path_score_source") == "score"
        aggregate = score if use_score else _number(field_value(node, "anomaly_score"), -1)
        seed_sum = score if use_score else _number(field_value(node, "anomaly_score"), 0)
        return _State(node, seed_id, stage, 0, int(bound), mode,
                      self.new_key(node_id, seed_id, stage, bound, mode, cfg), [], [node_id],
                      list(prefix or []), _number(field_value(node, "risk_bucket"), -1),
                      aggregate, seed_sum, score, components)

    def extend(self, parent, row, cfg, probe=False):
        node = _node(row)
        node_id = node["node_id"]
        exclude_path = cfg.get("probe", {}).get("exclude_path_nodes", False) if probe else cfg["traversal"].get("simple_paths", True)
        if exclude_path and node_id in parent.node_ids:
            return None
        edge = dict(row)
        edge["node_id"] = node_id
        edge.setdefault("cur_id", parent.node_id)
        edge.setdefault("hop", parent.depth + 1)
        edge["operation_base"] = field_value(edge, "operation")
        edge["operation_priority"] = cfg.get("operation_weights", {}).get(edge["operation_base"], 0)
        node.setdefault("in_heat", False)
        self.nodes[node_id] = node
        mode = "heat" if cfg["access"]["mode"] == "risk_first" and node["in_heat"] else "normal"
        which = "time" if cfg["traversal"]["time_bound"]["next"] == "edge_min" else "time_max"
        bound = _integer(field_value(edge, which), parent.time_bound)
        scoring_input = dict(node)
        scoring_input.update({"operation_base": edge["operation_base"], "operation_priority": edge["operation_priority"],
                              "mode": mode, "hop": parent.depth + 1, "time_bound": bound,
                              "edge_min_ts": field_value(edge, "time"), "edge_max_ts": field_value(edge, "time_max")})
        score, components = score_record(scoring_input, cfg.get("scoring", {"fields": [{"field": "anomaly_score", "weight": 1, "missing": 0}]}))
        use_score = cfg.get("selection", {}).get("path_score_source") == "score"
        aggregate = score if use_score else _number(field_value(node, "anomaly_score"), -1)
        return _State(node, parent.seed_id, parent.stage, parent.depth + 1, bound, mode,
                      self.new_key(node_id, parent.seed_id, parent.stage, bound, mode, cfg),
                      parent.path + [edge], parent.node_ids + [node_id], parent.prefix,
                      max(parent.max_bucket, _number(field_value(node, "risk_bucket"), -1)),
                      max(parent.max_score, aggregate), parent.sum_score + max(aggregate, 0), score, components)

    @staticmethod
    def visit_key(state, cfg):
        key = cfg["traversal"]["visited"]["key"]
        if key == "node":
            return state.node_id
        if key == "node_mode":
            return state.node_id, state.mode
        return None

    def _call_expand(self, states, cfg, mode, probe, visited):
        if not states or not self.deadline(cfg):
            return []
        try:
            self.stats["query_count"] += 1
            payload = self.backend.expand([state.param() for state in states], cfg, mode,
                                          probe=probe, visited=tuple(visited))
            rows, metadata = _rows(payload)
            rows = [dict(row) for row in rows]
            if len(states) == 1:
                for row in rows:
                    row.setdefault("frontier_key", states[0].key)
            self.stats["rows_returned"] += len(rows)
            if not probe:
                limit = cfg["limits"]["row_limit"]
                if metadata.get("complete") is False or metadata.get("row_limit_hit") or len(rows) >= limit:
                    self.incomplete("row_limit")
            self.deadline(cfg)
            return rows
        except Exception as error:
            self.incomplete("backend_error", error, abort=True)
            return []

    def grouped(self, states, cfg, probe=False, visited=()):
        access = cfg["access"]
        batch_size = cfg["limits"]["batch_size"]
        policy = access["probe_normal_expansion" if probe else "normal_expansion"]
        all_rows, pending = [], []
        if access["mode"] == "representative":
            groups = {"heat": [], "normal": list(states)}
        else:
            groups = {"heat": [s for s in states if s.mode == "heat"],
                      "normal": [s for s in states if s.mode != "heat"]}
        until = probe and cfg["probe"]["scan_batches"] == "until_hit"

        def chunks(items):
            return (items[i:i + batch_size] for i in range(0, len(items), batch_size))

        def supplement(batch, rows):
            if policy == "none":
                return []
            if policy == "supplement_all":
                return batch
            if access["empty_scope"] == "batch":
                return batch if not rows else []
            keys = {row.get("frontier_key") for row in rows}
            return [state for state in batch if state.key not in keys]

        for group in access["group_order"]:
            if group == "supplement":
                if access["fallback_schedule"] == "after_batch":
                    continue
                work = pending
            else:
                work = list(chunks(groups[group]))
            for batch in work:
                rows = self._call_expand(batch, cfg, "heat" if group == "heat" else "normal", probe, visited)
                all_rows.extend(rows)
                if until and rows:
                    return all_rows
                if group == "heat":
                    fallback = supplement(batch, rows)
                    if fallback:
                        if access["fallback_schedule"] == "after_batch":
                            more = self._call_expand(fallback, cfg, "normal", probe, visited)
                            all_rows.extend(more)
                            if until and more:
                                return all_rows
                        else:
                            pending.append(fallback)
                if self.aborted:
                    return all_rows
        return all_rows

    def order_states(self, states, ordering):
        decorated = [(state.record(), state) for state in states]
        index = {id(record): state for record, state in decorated}
        return [index[id(record)] for record in sort_records([r for r, _ in decorated], ordering)]

    def merge_states(self, states, cfg):
        spec = cfg["traversal"]["frontier_merge"]
        if spec["key"] == "none":
            return list(states)
        merged = {}
        for state in states:
            if not self.deadline(cfg):
                break
            key = state.node_id if spec["key"] == "node" else (state.node_id, state.mode)
            old = merged.get(key)
            if old is None or (spec["keep"] == "min_bound" and state.time_bound < old.time_bound) or (spec["keep"] == "max_bound" and state.time_bound > old.time_bound):
                merged[key] = state
        return list(merged.values())

    def cap(self, states, cfg):
        values = self.merge_states(states, cfg)
        traversal, limit = cfg["traversal"], cfg["limits"]["frontier_cap"]
        if traversal["cap_policy"] == "rank_then_truncate":
            values = self.order_states(values, traversal["frontier_order"])
        dropped = max(0, len(values) - limit)
        if dropped:
            self.stats["states_dropped"] += dropped
            self.incomplete("frontier_cap")
        values = values[:limit]
        if traversal["cap_policy"] == "truncate_then_rank":
            values = self.order_states(values, traversal["frontier_order"])
        self.stats["peak_frontier"] = max(self.stats["peak_frontier"], len(values))
        return values

    def candidate_allowed(self, state, cfg):
        settings = cfg.get("candidate_filter", {})
        score = field_value(state.node, "anomaly_score")
        if settings.get("exclude_seeds", True) and state.node_id in self.config["seed_ids"]:
            return False
        if settings.get("require_score", cfg["query"] == "Q4") and score is None:
            return False
        minimum = settings.get("min_score")
        return minimum is None or (score is not None and _number(score, -math.inf) >= minimum)

    def select_candidate(self, state, candidates, cfg):
        if not self.candidate_allowed(state, cfg):
            return
        old = candidates.get(state.node_id)
        selection = cfg.get("candidate_selection", {"strategy": "first_seen"})
        if old is None:
            candidates[state.node_id] = state
        elif selection["strategy"] == "best_rank":
            old_record, new_record = old.record(), state.record()
            # Stable sorting keeps the old record on ties.
            if sort_records([old_record, new_record], selection["ranking"])[0] is new_record:
                candidates[state.node_id] = state

    def target_matches(self, state, cfg):
        target = cfg.get("target")
        if not target or state.node.get("missing"):
            return False
        return ("ids" not in target or state.node_id in target["ids"]) and (
            "where" not in target or match_condition(state.record(), target["where"]))

    def recover(self, edge, cfg):
        settings = cfg.get("evidence", {"level": "summary"})
        key = (_edge_identity(edge, "physical"), json.dumps(settings, sort_keys=True), _window(cfg))
        if key in self.recovery_cache:
            return self.recovery_cache[key]
        if not self.deadline(cfg):
            self.evidence_complete = False
            return []
        try:
            self.stats["query_count"] += 1
            self.stats["recovery_queries"] += 1
            context = _merge_dict(cfg, settings)
            context["window_ns"] = {"start": _window(cfg)[0], "end": _window(cfg)[1]}
            rows, metadata = _rows(self.backend.recover(edge, context))
            self.stats["recovery_rows"] += len(rows)
            limit = settings.get("per_group_row_limit")
            if metadata.get("complete") is False or metadata.get("row_limit_hit") or (limit is not None and len(rows) >= limit):
                self.evidence_complete = False
                self.incomplete("evidence_row_limit")
            rows = [dict(row) for row in rows]
            # The backend applies this order before its limit. Sorting again is
            # harmless and keeps in-memory backends on the same typed contract.
            rows = sort_records(rows, settings.get("event_order", []))
            self.recovery_cache[key] = rows
            self.deadline(cfg)
            return rows
        except Exception as error:
            self.evidence_complete = False
            self.incomplete("evidence_error", error)
            return []

    def verify_hit(self, state, cfg):
        evidence = cfg.get("evidence", {})
        if evidence.get("level") != "raw_events" or evidence.get("scope") == "group":
            return True
        for edge in state.prefix + state.path:
            if not self.deadline(cfg):
                self.evidence_complete = False
                return False
            events = self.recover(edge, cfg)
            if not events:
                if not self.evidence_complete:
                    self.incomplete("evidence_verification")
                return False
        return True

    def evidence(self, edges, cfg):
        settings = cfg.get("evidence", {})
        if settings.get("level", "summary") != "raw_events":
            return {}
        events, seen = [], set()
        for edge in edges:
            if not self.deadline(cfg):
                self.evidence_complete = False
                break
            for event in self.recover(edge, cfg):
                if not self.deadline(cfg):
                    self.evidence_complete = False
                    break
                identity = self.event_identity(event, settings.get("dedup", "event_uuid"))
                if identity is not None and identity in seen:
                    continue
                if identity is not None:
                    seen.add(identity)
                event = dict(event)
                event["selected_order"] = len(events) + 1
                events.append(event)
        limit = settings.get("event_budget")
        if limit is not None and len(events) > limit:
            self.evidence_truncated = True
            events = events[:limit]
        return {"evidence_events": events, "evidence_complete": self.evidence_complete,
                "evidence_truncated": self.evidence_truncated,
                "evidence_scope": settings.get("scope", "window_intersection")}

    @staticmethod
    def event_identity(event, policy):
        if policy == "none":
            return None
        uuid = event.get("event_uuid")
        if policy == "event_uuid" and uuid:
            return "uuid", str(uuid)
        return (str(_first(event, "src", "rel_src_id")), str(_first(event, "dst", "rel_dst_id")),
                _operation(_first(event, "operation_base", "evidence_type", "operation")),
                _integer(event.get("timestamp_rec")), _integer(field_value(event, "edge_id")))

    def traversal(self, cfg, starts, stage=0, online=None):
        frontier = list(starts)
        visited = {self.visit_key(state, cfg) for state in starts}
        visited.discard(None)
        canonical = {state.key: state for state in starts}
        candidates, paths, discovered, edges, trace_nodes = {}, [], [], {}, {}
        hits, witnesses, witness_keys = [], [], set()
        first_hit, first_hop = None, None
        summary_hits, saved_witnesses, candidate_count = 0, 0, 0
        hops, stop_reason = [], "max_hops"
        config_witness = cfg.get("witness", {"format": "path", "limit": 1, "dedup": "none"})
        self.stats["states_enqueued"] += len(starts)
        for state in starts:
            trace_nodes[state.node_id] = state.node

        def register_hit(state):
            nonlocal first_hit, first_hop, summary_hits, saved_witnesses
            if not self.target_matches(state, cfg):
                return False
            summary_hits += 1
            if not self.verify_hit(state, cfg):
                return False
            hits.append(state.record())
            if first_hit is None:
                first_hit, first_hop = state, state.depth
            path = state.prefix + state.path
            kind = config_witness.get("dedup", "none")
            identity = None
            if kind == "edge":
                identity = _edge_identity(path[-1], cfg["traversal"]["edge_identity"]) if path else ("seed", state.node_id)
            elif kind == "path":
                identity = tuple(_edge_identity(edge, cfg["traversal"]["edge_identity"]) for edge in path)
            if identity is None or identity not in witness_keys:
                if identity is not None:
                    witness_keys.add(identity)
                limit = config_witness.get("limit")
                if limit is None or len(witnesses) < limit:
                    witnesses.append(list(path) if config_witness["format"] == "path" else (dict(path[-1]) if path else {"node_id": state.node_id, "hop": 0}))
                    saved_witnesses += 1
            return True

        if cfg.get("match_seed"):
            seed_hit = False
            for state in starts:
                if not self.deadline(cfg):
                    break
                matched = register_hit(state)
                seed_hit |= matched
                mode = cfg.get("stop", {}).get("mode")
                if matched and mode == "first_hit":
                    stop_reason = "first_hit"
                    frontier = []
                    break
                if mode == "witness_limit" and saved_witnesses >= config_witness["limit"]:
                    stop_reason = "witness_limit"
                    frontier = []
                    break
            if seed_hit and cfg.get("stop", {}).get("mode") == "after_hit_layer":
                stop_reason = "after_hit_layer"
                frontier = []
        iterations = 0
        while frontier and self.deadline(cfg):
            if online is not None:
                if online.full():
                    stop_reason = "budget"
                    break
                frontier = self.order_states(frontier, cfg["traversal"]["frontier_order"])
                size = cfg["limits"]["batch_size"]
                unit, frontier = frontier[:size], frontier[size:]
                unit = [state for state in unit if state.depth < cfg["max_hops"]]
                if not unit:
                    continue
                local_hop = min(state.depth for state in unit) + 1
            else:
                iterations += 1
                if iterations > cfg["max_hops"]:
                    break
                local_hop, unit = iterations, frontier
                frontier = []
            by_key = {state.key: state for state in unit}
            hop_info = {"hop": local_hop, "frontier_in": len(unit), "rows_returned": 0, "rows_processed": 0}
            before_rows, before_processed = self.stats["rows_returned"], self.stats["rows_processed"]
            hit_layer, stop_unit, cap_stopped = False, False, False
            if cfg.get("probe_before_expand"):
                rows = self.grouped(unit, cfg, probe=True, visited=visited)
                for row in rows:
                    if not self.deadline(cfg):
                        stop_unit = True
                        break
                    parent = by_key.get(row.get("frontier_key"))
                    if parent is None:
                        continue
                    state = self.extend(parent, row, cfg, probe=True)
                    if state is None:
                        continue
                    if cfg["probe"].get("exclude_visited") and self.visit_key(state, cfg) in visited:
                        continue
                    self.stats["rows_processed"] += 1
                    trace_nodes[state.node_id] = state.node
                    edge = state.path[-1]
                    edges.setdefault(_edge_identity(edge, cfg["traversal"]["edge_identity"]), edge)
                    if register_hit(state):
                        hit_layer = stop_unit = True
                        stop_reason = "first_hit"
                        break
            next_states = []
            if not stop_unit and not self.aborted:
                rows = self.grouped(unit, cfg, visited=visited)
                # Materialize state records for client ordering, but defer path,
                # result, and visited mutations until a row is actually handled.
                decorated = []
                for row in rows:
                    if not self.deadline(cfg):
                        stop_unit = True
                        break
                    parent = by_key.get(row.get("frontier_key"))
                    if parent is not None:
                        state = self.extend(parent, row, cfg)
                        if state is not None:
                            decorated.append((state.record(), state))
                state_by_record = {id(record): state for record, state in decorated}
                ordered = sort_records([r for r, _ in decorated], cfg["traversal"]["processing_order"])
                for record in ordered:
                    if not self.deadline(cfg):
                        stop_unit = True
                        break
                    state = state_by_record[id(record)]
                    if cfg["query"] in ("Q4", "Q5"):
                        limit = cfg["limits"].get("candidate_limit")
                        if limit is not None and candidate_count >= limit:
                            self.incomplete("candidate_limit", abort=True)
                            stop_unit = True
                            break
                    self.stats["rows_processed"] += 1
                    trace_nodes[state.node_id] = state.node
                    edge = state.path[-1]
                    edges.setdefault(_edge_identity(edge, cfg["traversal"]["edge_identity"]), edge)
                    discovered.append((state, edge))
                    hit = register_hit(state)
                    hit_layer |= hit
                    stop_mode = cfg.get("stop", {}).get("mode", "none")
                    if hit and stop_mode == "first_hit":
                        stop_reason, stop_unit = "first_hit", True
                    if stop_mode == "witness_limit" and saved_witnesses >= config_witness["limit"]:
                        stop_reason, stop_unit = "witness_limit", True
                    if cfg["query"] in ("Q4", "Q5"):
                        candidate_count += 1
                        self.stats["candidate_records"] += 1
                        paths.append(state)
                        if cfg["query"] == "Q4" or cfg.get("selection", {}).get("strategy") == "ranked_endpoints":
                            self.select_candidate(state, candidates, cfg)
                    if stop_unit:
                        break
                    accepted = online.add(state) if online is not None else True
                    if online is not None and online.full():
                        stop_reason, stop_unit = "budget", True
                    key = self.visit_key(state, cfg)
                    if accepted and (key is None or key not in visited):
                        if cfg["traversal"].get("parent_binding") == "state_first":
                            state = canonical.setdefault(state.key, state)
                        next_states.append(state)
                        if cfg["traversal"]["visited"]["update"] == "on_discovery" and key is not None:
                            visited.add(key)
                        self.stats["states_enqueued"] += 1
                        if online is not None:
                            if state.depth < cfg["max_hops"]:
                                frontier.append(state)
                                frontier = self.cap(frontier, cfg)
                            next_states = []
                        elif cfg["traversal"]["cap_policy"] == "stop_processing_rows" and len(next_states) >= cfg["limits"]["frontier_cap"]:
                            self.incomplete("frontier_cap")
                            stop_reason, cap_stopped = "frontier_cap", True
                            break
                    if stop_unit:
                        break
            if cfg["traversal"]["visited"]["update"] == "after_layer_before_cap":
                visited.update(key for key in (self.visit_key(s, cfg) for s in next_states) if key is not None)
            if online is None and not stop_unit:
                frontier = self.cap(next_states, cfg)
            hop_info.update({"rows_returned": self.stats["rows_returned"] - before_rows,
                             "rows_processed": self.stats["rows_processed"] - before_processed,
                             "frontier_out": len(frontier), "visited": len(visited)})
            hops.append(hop_info)
            if stop_unit:
                break
            if hit_layer and not cap_stopped and cfg.get("stop", {}).get("mode") == "after_hit_layer":
                stop_reason = "after_hit_layer"
                break
            if not frontier:
                stop_reason = "frontier_empty" if not cap_stopped else "frontier_cap"
        if self.aborted:
            stop_reason = "error" if "backend_error" in self.reasons else self.reasons[-1]
        return {"hits": hits, "summary_hit_count": summary_hits, "witnesses": witnesses,
                "first_hit": first_hit, "first_hop": first_hop, "candidates": candidates,
                "paths": paths, "discovered": discovered, "edges": list(edges.values()),
                "nodes": list(trace_nodes.values()), "hops": hops, "visited_count": len(visited),
                "stop_reason": stop_reason}


class _PathSelection:
    def __init__(self, engine, cfg, starts):
        self.engine, self.cfg = engine, cfg
        self.spec = cfg["selection"]
        self.seeds = {state.node_id for state in starts}
        self.nodes = {state.node_id: dict(state.node) for state in starts}
        self.edges, self.signatures, self.accepted = {}, set(), []
        self.attempts, self.skipped, self.existing = 0, 0, 0

    def used_nodes(self):
        return len(self.nodes) if self.spec["include_seeds_in_budget"] else len(set(self.nodes) - self.seeds)

    def full(self):
        budget = self.spec.get("path_budget")
        return self.used_nodes() >= self.spec["node_budget"] or len(self.edges) >= self.spec["edge_budget"] or (budget is not None and len(self.accepted) >= budget)

    def add(self, state):
        identity = self.cfg["traversal"]["edge_identity"]
        signature = tuple(_edge_identity(edge, identity) for edge in state.path)
        if self.spec.get("path_dedup") == "edge_sequence":
            if signature in self.signatures:
                return False
            self.signatures.add(signature)
        self.attempts += 1
        new_ids = set(state.node_ids) - set(self.nodes)
        if self.spec["require_new_node"] and not new_ids:
            self.existing += 1
            return False
        new_edges = {key: edge for key, edge in zip(signature, state.path) if key not in self.edges}
        if self.used_nodes() + len(new_ids - (self.seeds if not self.spec["include_seeds_in_budget"] else set())) > self.spec["node_budget"] or len(self.edges) + len(new_edges) > self.spec["edge_budget"]:
            self.skipped += 1
            return False
        for node_id in state.node_ids:
            if node_id not in self.nodes:
                self.nodes[node_id] = dict(self.engine.nodes.get(node_id, {"node_id": node_id}))
        for key, edge in zip(signature, state.path):
            if key not in self.edges:
                self.edges[key] = dict(edge)
        self.accepted.append(state)
        return True

    def result(self, discovered):
        edges = list(self.edges.values())
        if self.spec.get("edge_order") == "discovery":
            ordered, seen = [], set()
            for _, edge in discovered:
                key = _edge_identity(edge, self.cfg["traversal"]["edge_identity"])
                if key in self.edges and key not in seen:
                    seen.add(key)
                    ordered.append(self.edges[key])
            edges = ordered
        nodes = [dict(node, selected_order=i + 1) for i, node in enumerate(self.nodes.values())]
        edges = [dict(edge, selected_order=i + 1) for i, edge in enumerate(edges)]
        limit = self.cfg.get("output", {}).get("path_limit", 20)
        summaries = [state.record() for state in self.accepted]
        if limit is not None:
            summaries = summaries[:limit]
        return {"selected_nodes": nodes, "selected_edges": edges,
                "selected_paths": len(self.accepted), "top_paths": summaries,
                "budget_nodes": self.used_nodes(), "budget_edges": len(edges),
                "path_attempts": self.attempts, "skipped_for_budget": self.skipped,
                "rejected_existing_node_paths": self.existing}


def _endpoint_result(engine, cfg, traversal, starts):
    selection = cfg["selection"]
    records = [state.record() for state in traversal["candidates"].values()]
    ranked = sort_records(records, selection["ranking"])
    seed_ids = {state.node_id for state in starts}
    selected, budget = {}, selection["node_budget"]
    if selection["include_seeds_in_budget"]:
        for state in starts:
            selected[state.node_id] = state.record()
    for record in ranked:
        if not engine.deadline(cfg):
            break
        if record["node_id"] in selected:
            continue
        consumed = len(selected) if selection["include_seeds_in_budget"] else len(set(selected) - seed_ids)
        if consumed >= budget:
            break
        selected[record["node_id"]] = record
    if not selection["include_seeds_in_budget"]:
        for state in starts:
            selected.setdefault(state.node_id, state.record())
    discovered = traversal["discovered"]
    if selection.get("edge_order") == "selection":
        positions = {node_id: i for i, node_id in enumerate(selected)}
        discovered = sorted(discovered, key=lambda item: positions.get(item[0].node_id, len(positions)))
    edges, seen = [], set()
    for state, raw_edge in discovered:
        if not engine.deadline(cfg):
            break
        src = str(_first(raw_edge, "rel_src_id", "src", default=""))
        dst = str(_first(raw_edge, "rel_dst_id", "dst", default=""))
        if selection.get("edge_rule", "selected_endpoint") == "both_endpoints":
            allowed = src in selected and dst in selected
        else:
            allowed = state.node_id in selected
        if not allowed:
            continue
        key = _edge_identity(raw_edge, cfg["traversal"]["edge_identity"])
        if selection.get("edge_dedup") == "identity" and key in seen:
            continue
        seen.add(key)
        edge = dict(raw_edge)
        edge["boundary"] = src not in selected or dst not in selected
        edge["selected_order"] = len(edges) + 1
        edges.append(edge)
        if len(edges) >= selection["edge_budget"]:
            break
    return {"selected_nodes": [dict(node, selected_order=i + 1) for i, node in enumerate(selected.values())],
            "selected_edges": edges, "selected_paths": None, "top_paths": [],
            "budget_nodes": len(selected) if selection["include_seeds_in_budget"] else len(set(selected) - seed_ids),
            "budget_edges": len(edges), "candidate_count": len(records)}


def execute(resolved: dict, backend, queries: dict[str, str] | None = None) -> dict:
    """Execute one resolved request against a backend without database imports."""
    cfg = copy.deepcopy(resolved)
    engine = _Engine(cfg, backend, queries)
    nodes = engine.load_nodes(cfg["seed_ids"])
    result = {"query": cfg["query"], "scope": {"window": cfg["window"], "access": cfg["access"],
              "max_hops": cfg.get("max_hops"), "direction": cfg.get("direction")}}
    evidence_edges = []
    if cfg["query"] == "Q3":
        stage_results, combined, found = [], [], False
        start_node, bound = nodes[0], None
        stage_configs = cfg.get("resolved_stages", cfg["stages"])
        for index, override in enumerate(stage_configs):
            stage_cfg = _merge_dict(cfg, override)
            stage_cfg["stage_index"] = index
            initial = engine.initial(start_node, stage_cfg, stage=index, seed_id=cfg["seed_ids"][0], bound=bound, prefix=combined)
            traversal = engine.traversal(stage_cfg, [initial], stage=index)
            hit = traversal["first_hit"]
            stage_results.append({"stage": index, "found": hit is not None,
                                  "first_witness_hop": traversal["first_hop"],
                                  "path": list(hit.path) if hit else [], "hops": traversal["hops"],
                                  "target_hit_count": len(traversal["hits"]),
                                  "witnesses": traversal["witnesses"],
                                  "stop_reason": traversal["stop_reason"]})
            if hit is None:
                break
            combined = hit.prefix + hit.path
            start_node = hit.node
            bound = hit.time_bound if cfg.get("handoff", {}).get("time_bound", "inherit") == "inherit" else None
            found = index == len(stage_configs) - 1
        result.update({"connection_found": found, "witness_found": found,
                       "stages": stage_results, "combined_witness": combined if found else [],
                       "witnesses": ([combined] if cfg["witness"]["format"] == "path" else [combined[-1] if combined else {"node_id": start_node["node_id"], "hop": 0}]) if found and cfg["witness"].get("limit") != 0 else [],
                       "total_hops": len(combined) if found else None})
        result["scope"]["stage_chain"] = "first_hit"
        evidence_edges = combined if found else []
        stop_reason = stage_results[-1]["stop_reason"] if stage_results else "error"
    else:
        starts = [engine.initial(node, cfg) for node in nodes]
        selector = None
        if cfg["query"] == "Q5" and cfg["selection"]["strategy"] == "online_path_union":
            selector = _PathSelection(engine, cfg, starts)
        traversal = engine.traversal(cfg, starts, online=selector)
        stop_reason = traversal["stop_reason"]
        result.update({"hops": traversal["hops"], "visited_count": traversal["visited_count"]})
        if cfg["query"] in ("Q1", "Q2"):
            hits = traversal["hits"]
            hit_limit = cfg.get("output", {}).get("target_hit_limit")
            result.update({"witness_found": bool(hits), "target_hit_count": len(hits),
                           "target_hits": hits if hit_limit is None else hits[:hit_limit],
                           "summary_hit_count": traversal["summary_hit_count"],
                           "first_witness_hop": traversal["first_hop"],
                           "witnesses": traversal["witnesses"],
                           "first_witness_path": (traversal["first_hit"].prefix + traversal["first_hit"].path) if traversal["first_hit"] else [],
                           "nodes": traversal["nodes"], "edges": traversal["edges"]})
            evidence_edges = traversal["edges"]
        elif cfg["query"] == "Q4":
            ranked = sort_records([state.record() for state in traversal["candidates"].values()], cfg["ranking"])
            top = ranked[:cfg["top_k"]]
            evidence_edges = [edge for record in top for edge in record["witness_path"]]
            if not cfg.get("output", {}).get("include_candidate_paths", True):
                top = [{key: value for key, value in record.items() if key != "witness_path"} for record in top]
            result.update({"top_nodes": top, "candidate_count": len(ranked)})
        else:
            if selector is None and cfg["selection"]["strategy"] == "ranked_endpoints":
                selected = _endpoint_result(engine, cfg, traversal, starts)
            else:
                if selector is None:
                    selector = _PathSelection(engine, cfg, starts)
                    ordered = engine.order_states(traversal["paths"], cfg["selection"]["ranking"])
                    for state in ordered:
                        if not engine.deadline(cfg):
                            break
                        budget = cfg["selection"].get("path_budget")
                        if budget is not None and len(selector.accepted) >= budget:
                            break
                        selector.add(state)
                selected = selector.result(traversal["discovered"])
            result.update(selected)
            result["candidate_path_count"] = len(traversal["paths"])
            result["candidate_edge_count"] = len({_edge_identity(edge, cfg["traversal"]["edge_identity"]) for _, edge in traversal["discovered"]})
            evidence_edges = result["selected_edges"]
    result.update(engine.evidence(evidence_edges, cfg))
    engine.deadline(cfg)
    found = result.get("witness_found", result.get("connection_found", False))
    if engine.reasons:
        status = "incomplete"
    elif cfg["query"] in ("Q4", "Q5"):
        status = "completed"
    else:
        status = "found" if found else "not_found_within_scope"
    actual_count = getattr(backend, "query_count", None)
    if isinstance(actual_count, int):
        engine.stats["query_count"] = actual_count
    result.update({"status": status, "complete": not engine.reasons,
                   "stop_reason": "error" if engine.errors else (engine.reasons[-1] if engine.aborted else stop_reason),
                   "resource_truncation": list(engine.reasons), "errors": engine.errors,
                   "stats": dict(engine.stats, elapsed_seconds=time.monotonic() - engine.started)})
    return result
