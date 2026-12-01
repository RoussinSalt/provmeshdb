"""Compile parameterized, read-only Cypher from a resolved request."""

from __future__ import annotations

import copy
from typing import Any

from .config import ConfigurationError, identifier


_BASE_TYPES = (
    "READ", "WRITE", "OPEN", "RECVFROM", "RECVMSG", "SENDTO", "SENDMSG",
    "EXECUTE", "CLONE", "FORK", "MMAP_LOAD", "CONNECT", "ACCEPT",
    "CREATE_OBJECT", "RENAME", "LINK", "UNLINK", "TRUNCATE",
    "MODIFY_FILE_ATTRIBUTES", "CHANGE_PRINCIPAL", "MODIFY_PROCESS", "SIGNAL",
)


def _quoted(value: str) -> str:
    return f"`{identifier(value)}`"


def _effective(resolved: dict, stage_index: int | None) -> dict:
    config = dict(resolved)
    if stage_index is not None:
        if resolved["query"] != "Q3" or not 0 <= stage_index < len(resolved["stages"]):
            raise ConfigurationError("stage_index: invalid stage")
        config.update(resolved["stages"][stage_index])
    return config


def _operation_steps(alias: str, carry: str) -> list[str]:
    """Decode prefixes once per step instead of expanding nested expressions."""
    return [
        f"WITH {carry}, CASE WHEN type({alias}) STARTS WITH 'HM_' "
        f"THEN substring(type({alias}), 3) ELSE type({alias}) END AS type_without_heat",
        f"WITH {carry}, CASE WHEN type_without_heat ENDS WITH '_CPR' "
        "THEN substring(type_without_heat, 0, size(type_without_heat) - 4) "
        "ELSE type_without_heat END AS operation_type",
        f"WITH {carry}, CASE WHEN operation_type = 'DEFAULT' "
        f"THEN coalesce({alias}.operation, 'DEFAULT') ELSE operation_type END AS raw_operation",
        f"WITH {carry}, CASE WHEN raw_operation STARTS WITH 'HM_EVENT_' THEN substring(raw_operation, 9) "
        "WHEN raw_operation STARTS WITH 'EVENT_' THEN substring(raw_operation, 6) "
        "WHEN raw_operation STARTS WITH 'HM_' THEN substring(raw_operation, 3) "
        "ELSE raw_operation END AS operation_base",
    ]


def _display(alias: str) -> str:
    return (
        f"CASE WHEN coalesce({alias}.path, '') <> '' THEN {alias}.path "
        f"WHEN coalesce({alias}.cmd, '') <> '' THEN {alias}.cmd "
        f"WHEN {alias}.src_addr IS NOT NULL OR {alias}.dst_addr IS NOT NULL THEN coalesce(toString({alias}.src_addr), '') + ':' + "
        f"coalesce(toString({alias}.src_port), '') + '->' + coalesce(toString({alias}.dst_addr), '') + ':' + "
        f"coalesce(toString({alias}.dst_port), '') ELSE '' END"
    )


def _field(name: str, config: dict, *, node: str = "next", edge: str = "r") -> str:
    identity = f"{node}.{_quoted(config['graph']['id_property'])}"
    mapping = {
        "id": identity,
        "risk_bucket": f"{node}.riskBucket",
        "in_heat": f"('RiskHeatmapNode' IN labels({node}))",
        "operation": "operation_base",
        "display": _display(node),
        "time": "edge_min_ts",
        "time_max": "edge_max_ts",
        "time_bound": "edge_min_ts" if config["traversal"]["time_bound"]["next"] == "edge_min" else "edge_max_ts",
        "hop": "(coalesce(f.depth, 0) + 1)",
        "edge_id": f"toInteger({edge}._id)",
        "mode": "'normal'" if config["access"]["mode"] == "representative" else f"CASE WHEN 'RiskHeatmapNode' IN labels({node}) THEN 'heat' ELSE 'normal' END",
        "score": "score",
        "operation_priority": "coalesce($operation_weights[operation_base], 0)",
    }
    return mapping.get(name, f"{node}.{_quoted(name)}")


def _condition(condition: dict, config: dict, parameters: dict, prefix: str) -> str:
    counter = [0]

    def visit(item):
        if "any" in item or "all" in item:
            key = "any" if "any" in item else "all"
            separator = " OR " if key == "any" else " AND "
            return "(" + separator.join(visit(child) for child in item[key]) + ")"
        field = _field(item["field"], config)
        value_name = f"{prefix}_{counter[0]}"
        counter[0] += 1
        parameters[value_name] = copy.deepcopy(item["value"])
        value = f"${value_name}"
        operation = item["op"]
        if operation == "exists":
            return f"(({field} IS NOT NULL) = {value})"
        if operation in {"eq", "ne", "in"}:
            token = {"eq": "=", "ne": "<>", "in": "IN"}[operation]
            return f"coalesce(({field} {token} {value}), false)"
        left, right = f"toString({field})", value
        if operation in {"ieq", "icontains", "iends_with"}:
            left, right = f"toLower({left})", f"toLower({right})"
        token = {
            "ieq": "=", "contains": "CONTAINS", "icontains": "CONTAINS",
            "starts_with": "STARTS WITH", "ends_with": "ENDS WITH", "iends_with": "ENDS WITH",
        }[operation]
        return f"coalesce(({left} {token} {right}), false)"

    return visit(condition)


def _score(config: dict, parameters: dict) -> str:
    terms = []
    for index, field in enumerate(config["scoring"]["fields"]):
        missing, weight = f"score_missing_{index}", f"score_weight_{index}"
        parameters[missing], parameters[weight] = field["missing"], field["weight"]
        expression = _field(field["field"], config)
        if field["field"] in {"in_heat", "predicted_anomalous"}:
            expression = f"CASE WHEN {expression} = true THEN 1.0 WHEN {expression} = false THEN 0.0 ELSE null END"
        terms.append(f"(coalesce(toFloat({expression}), ${missing}) * ${weight})")
    for index, bonus in enumerate(config["scoring"]["bonuses"]):
        predicate = _condition(bonus["when"], config, parameters, f"score_bonus_{index}_value")
        add = f"score_bonus_{index}_add"
        parameters[add] = bonus["add"]
        terms.append(f"(CASE WHEN {predicate} THEN ${add} ELSE 0.0 END)")
    return " + ".join(terms) or "0.0"


def _order(items: list, config: dict, parameters: dict, prefix: str, *, event: bool = False) -> str:
    expressions = []
    defaults = {"id": "", "in_heat": False, "predicted_anomalous": False}
    for index, item in enumerate(items):
        key = item["key"]
        if event:
            expression = "e.timestamp_rec" if key == "time" else "toInteger(e._id)"
        else:
            expression = _field(key, config)
        name = f"{prefix}_missing_{index}"
        parameters[name] = item.get("missing", defaults.get(key, -1))
        if key in {"risk_bucket", "anomaly_score", "edge_id"}:
            expression = f"toFloat({expression})" if key == "anomaly_score" else f"toInteger({expression})"
        if key == "mode":
            expression = f"CASE WHEN ({expression}) = 'heat' THEN 1 ELSE 0 END"
        expressions.append(f"coalesce(({expression}), ${name}) {item['order'].upper()}")
    return "ORDER BY " + ", ".join(expressions) if expressions else ""


def _context(config: dict) -> dict:
    parameters = {
        "t0": config["window"]["start_ns"], "t1": config["window"]["end_ns"],
        "edge_types": config["edge_types"], "operation_weights": config["operation_weights"],
        "visited_ids": [], "visited_states": [], "node_ids": [],
        "row_limit": config["limits"]["row_limit"],
    }
    target = config.get("target")
    predicates = []
    if target:
        if "ids" in target:
            parameters["target_ids"] = target["ids"]
            predicates.append(f"{_field('id', config)} IN $target_ids")
        if "where" in target:
            predicates.append(_condition(target["where"], config, parameters, "target_value"))
    score = _score(config, parameters)
    sql_order = _order(config["traversal"]["sql_order"], config, parameters, "sql")
    probe_order = _order(config.get("probe", {}).get("order", []), config, parameters, "probe")
    event_order = _order(config["evidence"]["event_order"], config, parameters, "event", event=True)
    return {"parameters": parameters, "target": " AND ".join(f"({predicate})" for predicate in predicates) or "false", "score": score, "sql_order": sql_order, "probe_order": probe_order, "event_order": event_order}


def query_parameters(resolved: dict, stage_index: int | None = None) -> dict:
    """Return static values used by the compiled query family.

    Execution adds frontier/row_limit and evidence endpoint/group parameters.
    """
    return copy.deepcopy(_context(_effective(resolved, stage_index))["parameters"])


def _relation_types(config: dict, mode: str) -> str:
    prefix = "HM_" if mode == "heat" else ""
    operations = config["edge_types"] or _BASE_TYPES
    names = [f"{prefix}{operation}_CPR" for operation in operations if operation in _BASE_TYPES]
    if config["edge_types"] is None or any(operation not in _BASE_TYPES for operation in operations):
        names.append(f"{prefix}DEFAULT")
    return "|".join(_quoted(name) for name in dict.fromkeys(names))


def _expansion(config: dict, context: dict, mode: str, *, probe: bool = False) -> str:
    label = _quoted(config["graph"]["node_label"])
    prop = _quoted(config["graph"]["id_property"])
    relation = f"[r:{_relation_types(config, mode)}]"
    if config["direction"] == "forward":
        pattern = f"(cur)-{relation}->(next:{label})"
    elif config["direction"] == "backward":
        pattern = f"(cur)<-{relation}-(next:{label})"
    else:
        pattern = f"(cur)-{relation}-(next:{label})"
    where = ["edge_max_ts >= $t0", "edge_min_ts <= $t1", "($edge_types IS NULL OR operation_base IN $edge_types)"]
    exclude_path = config["probe"]["exclude_path_nodes"] if probe else (
        config["traversal"]["simple_paths"] and config["traversal"]["path_filter_stage"] == "database"
    )
    if exclude_path:
        where.append(f"NOT next.{prop} IN coalesce(f.path_ids, [])")
    if probe:
        where.append(context["target"])
        if config["probe"]["exclude_visited"]:
            where.append(
                f"NOT any(v IN $visited_states WHERE v.id = next.{prop} AND "
                f"(v.mode IS NULL OR v.mode = {_field('mode', config)}))"
            )
    lines = [
        "UNWIND $frontier AS f",
        f"MATCH (cur:{label} {{{prop}: f.id}})",
        f"MATCH {pattern}",
        "WITH f, cur, next, r, coalesce(r.mints, r.timestamp_rec) AS edge_min_ts,",
        "     coalesce(r.maxts, r.timestamp_rec) AS edge_max_ts",
        *_operation_steps("r", "f, cur, next, r, edge_min_ts, edge_max_ts"),
        f"WITH f, cur, next, r, operation_base, edge_min_ts, edge_max_ts, {context['score']} AS score",
        "WHERE " + "\n  AND ".join(f"({item})" for item in where),
        "RETURN f.key AS frontier_key,",
        f"       next.{prop} AS node_id, properties(next) AS node_properties,",
        "       labels(next) AS labels, 'RiskHeatmapNode' IN labels(next) AS node_in_heat,",
        "       next.node_type AS node_type, next.node_uuid AS node_uuid, next.hash_id AS hash_id,",
        "       next.path AS path, next.cmd AS cmd,",
        "       next.src_addr AS src_addr, next.src_port AS src_port,",
        "       next.dst_addr AS dst_addr, next.dst_port AS dst_port,",
        "       next.riskBucket AS riskBucket, next.anomaly_score AS anomaly_score,",
        "       next.predicted_anomalous AS predicted_anomalous,",
        f"       cur.{prop} AS cur_id, startNode(r).{prop} AS rel_src_id, endNode(r).{prop} AS rel_dst_id,",
        "       operation_base AS operation_base, operation_base AS operation,",
        "       type(r) AS rel_type, r._id AS rel_id, elementId(r) AS rel_element_id,",
        "       edge_min_ts AS edge_min_ts, edge_max_ts AS edge_max_ts,",
        "       r.timestamp_rec AS timestamp_rec, r.event_uuid AS event_uuid,",
        "       coalesce(f.depth, 0) + 1 AS hop, score AS score",
    ]
    order = context["probe_order"] if probe else context["sql_order"]
    if order:
        lines.append(order)
    lines.append("LIMIT $row_limit")
    return "\n".join(lines) + "\n"


def _lookup(config: dict) -> str:
    label, prop = _quoted(config["graph"]["node_label"]), _quoted(config["graph"]["id_property"])
    return (
        "UNWIND $node_ids AS requested_id\n"
        f"MATCH (n:{label} {{{prop}: requested_id}})\n"
        f"RETURN n.{prop} AS node_id, properties(n) AS node_properties, labels(n) AS labels,\n"
        "       'RiskHeatmapNode' IN labels(n) AS node_in_heat\n"
    )


def _evidence(config: dict, context: dict) -> str:
    label, prop = _quoted(config["graph"]["node_label"]), _quoted(config["graph"]["id_property"])
    conditions = [
        "NOT type(e) STARTS WITH 'HM_'", "operation_base = $operation",
        "e.timestamp_rec >= $group_start", "e.timestamp_rec <= $group_end",
    ]
    if config["evidence"]["scope"] == "window_intersection":
        conditions.extend(["e.timestamp_rec >= $t0", "e.timestamp_rec <= $t1"])
    lines = [
        f"MATCH (a:{label} {{{prop}: $src_id}})",
        f"MATCH (b:{label} {{{prop}: $dst_id}})",
        "MATCH (a)-[e]->(b)",
        *_operation_steps("e", "a, b, e"),
        "WHERE " + "\n  AND ".join(f"({item})" for item in conditions),
        f"RETURN a.{prop} AS src, b.{prop} AS dst,",
        f"       a.{prop} AS rel_src_id, b.{prop} AS rel_dst_id,",
        "       a.node_uuid AS src_uuid, b.node_uuid AS dst_uuid,",
        "       operation_base AS operation, operation_base AS operation_base, operation_base AS evidence_type,",
        "       e._id AS edge_id, e._id AS rel_id, e.event_uuid AS event_uuid,",
        "       e.timestamp_rec AS timestamp_rec, type(e) AS rel_type, elementId(e) AS rel_element_id,",
        "       type(e) ENDS WITH '_CPR' AS is_cpr_representative,",
        "       $group_start AS group_start_ts, $group_end AS group_end_ts",
    ]
    if context["event_order"]:
        lines.append(context["event_order"])
    if config["evidence"]["per_group_row_limit"] is not None:
        lines.append("LIMIT $row_limit")
    return "\n".join(lines) + "\n"


def compile_queries(resolved: dict) -> dict[str, str]:
    """Compile all statements without connecting to the database or reading templates."""
    statements = {"node_lookup": _lookup(resolved)}
    indices = range(len(resolved["stages"])) if resolved["query"] == "Q3" else [None]
    for index in indices:
        config = _effective(resolved, index)
        context = _context(config)
        prefix = f"stage_{index}." if index is not None else ""
        for mode in ("normal", "heat"):
            statements[prefix + f"expand_{mode}"] = _expansion(config, context, mode)
            if config.get("target") is not None:
                statements[prefix + f"probe_{mode}"] = _expansion(config, context, mode, probe=True)
    statements["evidence"] = _evidence(resolved, _context(resolved))
    return statements
