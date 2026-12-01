from __future__ import annotations

import re
from typing import Any

from .models import DependencyEvent, Entity
from .node_scores import ScoreNormalizer


READ_OPS = {"READ", "OPEN"}
EXEC_OPS = {"EXECUTE", "EXEC", "MMAP_LOAD"}
WRITE_OPS = {
    "WRITE",
    "TRUNCATE",
    "MODIFY_FILE_ATTRIBUTES",
    "CHMOD",
    "RENAME",
    "LINK",
    "UNLINK",
    "CREATE_OBJECT",
}
NET_RECV_OPS = {"RECVFROM", "RECVMSG", "ACCEPT"}
NET_SEND_OPS = {"SENDTO", "SENDMSG", "CONNECT"}
PROC_CREATE_OPS = {"FORK", "CLONE"}
SELF_UPDATE_OPS = {"CHANGE_PRINCIPAL", "MODIFY_PROCESS"}
SIGNAL_OPS = {"SIGNAL"}


def operation_base(operation: str | None) -> str:
    value = str(operation or "").upper()
    if value.startswith("EVENT_"):
        value = value.removeprefix("EVENT_")
    return value


def row_to_entity(row: dict[str, Any], prefix: str) -> Entity:
    return Entity(
        index_id=str(row[f"{prefix}_id"]),
        node_type=str(row.get(f"{prefix}_type") or ""),
        path=row.get(f"{prefix}_path"),
        cmd=row.get(f"{prefix}_cmd"),
        src_addr=row.get(f"{prefix}_src_addr"),
        src_port=row.get(f"{prefix}_src_port"),
        dst_addr=row.get(f"{prefix}_dst_addr"),
        dst_port=row.get(f"{prefix}_dst_port"),
        anomaly_score=_optional_float(row.get(f"{prefix}_anomaly_score")),
        predicted_anomalous=_optional_bool(row.get(f"{prefix}_predicted_anomalous")),
        ground_truth_malicious=_optional_bool(row.get(f"{prefix}_ground_truth_malicious")),
        node_uuid=row.get(f"{prefix}_node_uuid"),
        hash_id=row.get(f"{prefix}_hash_id"),
    )


def abstract_key(entity: Entity) -> str:
    node_type = entity.type_key
    if node_type == "subject":
        value = entity.cmd or entity.path or entity.node_uuid or entity.hash_id or entity.index_id
        return f"subject:{_normalize_command(value)}"
    if node_type == "file":
        value = entity.path or entity.node_uuid or entity.hash_id or entity.index_id
        return f"file:{_normalize_path(value)}"
    if node_type == "netflow":
        return f"netflow:{_normalize_netflow(entity)}"
    return f"{node_type or 'node'}:{entity.node_uuid or entity.hash_id or entity.index_id}"


def normalize_event(row: dict[str, Any], normalizer: ScoreNormalizer) -> DependencyEvent | None:
    src = row_to_entity(row, "src")
    dst = row_to_entity(row, "dst")
    op = operation_base(row.get("operation"))
    subject = _first_of_type(src, dst, "subject")
    file_node = _first_of_type(src, dst, "file")
    netflow = _first_of_type(src, dst, "netflow")
    data_node = file_node or netflow

    actor: Entity | None = None
    obj: Entity | None = None
    flow_src: Entity | None = None
    flow_dst: Entity | None = None
    rel: str | None = None

    if op in READ_OPS and subject is not None and data_node is not None:
        actor, obj = subject, data_node
        flow_src, flow_dst = data_node, subject
        rel = "File Read" if data_node.type_key == "file" else "IP Read"
    elif op in EXEC_OPS and subject is not None and file_node is not None:
        actor, obj = subject, file_node
        flow_src, flow_dst = file_node, subject
        rel = "File Execute"
    elif op in EXEC_OPS:
        subjects = [entity for entity in (src, dst) if entity.type_key == "subject"]
        if len(subjects) == 2:
            actor, obj = src, dst
            flow_src, flow_dst = src, dst
            rel = "Pro Execute"
    elif op in WRITE_OPS and subject is not None and data_node is not None:
        actor, obj = subject, data_node
        flow_src, flow_dst = subject, data_node
        rel = "File Write" if data_node.type_key == "file" else "IP Write"
    elif op in NET_RECV_OPS and subject is not None and netflow is not None:
        actor, obj = subject, netflow
        flow_src, flow_dst = netflow, subject
        rel = "IP Read"
    elif op in NET_SEND_OPS and subject is not None and netflow is not None:
        actor, obj = subject, netflow
        flow_src, flow_dst = subject, netflow
        rel = "IP Write"
    elif op in PROC_CREATE_OPS:
        subjects = [entity for entity in (src, dst) if entity.type_key == "subject"]
        if len(subjects) == 2:
            actor, obj = src, dst
            flow_src, flow_dst = src, dst
            rel = "Pro Start"
    elif op in SELF_UPDATE_OPS and subject is not None:
        actor = obj = flow_src = flow_dst = subject
        rel = "Pro Update"
    elif op in SIGNAL_OPS:
        subjects = [entity for entity in (src, dst) if entity.type_key == "subject"]
        if len(subjects) == 2:
            actor, obj = src, dst
            flow_src, flow_dst = src, dst
            rel = "Pro Signal"

    if actor is None or obj is None or flow_src is None or flow_dst is None or rel is None:
        return None

    event_id = row.get("event_id")
    if event_id is None:
        event_id = row.get("_id")
    edge_score = normalizer.edge_score(src.anomaly_score, dst.anomaly_score)
    return DependencyEvent(
        event_id=str(event_id),
        event_uuid=_optional_str(row.get("event_uuid")),
        timestamp_rec=int(row["timestamp_rec"]),
        operation=str(row.get("operation") or ""),
        rel=rel,
        actor_id=actor.index_id,
        object_id=obj.index_id,
        flow_src_id=flow_src.index_id,
        flow_dst_id=flow_dst.index_id,
        stored_src_id=src.index_id,
        stored_dst_id=dst.index_id,
        actor_key=abstract_key(actor),
        object_key=abstract_key(obj),
        flow_src_key=abstract_key(flow_src),
        flow_dst_key=abstract_key(flow_dst),
        src_anomaly_score=src.anomaly_score,
        dst_anomaly_score=dst.anomaly_score,
        edge_score=edge_score,
        stored_src=src,
        stored_dst=dst,
    )


def causal_operations() -> tuple[str, ...]:
    bases = sorted(
        READ_OPS
        | EXEC_OPS
        | WRITE_OPS
        | NET_RECV_OPS
        | NET_SEND_OPS
        | PROC_CREATE_OPS
        | SELF_UPDATE_OPS
        | SIGNAL_OPS
    )
    return tuple(f"EVENT_{base}" for base in bases)


def _first_of_type(left: Entity, right: Entity, node_type: str) -> Entity | None:
    if left.type_key == node_type:
        return left
    if right.type_key == node_type:
        return right
    return None


def _normalize_command(value: str) -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    first = value.split()[0]
    return _normalize_path(first)


def _normalize_path(value: str) -> str:
    path = str(value or "").strip()
    path = re.sub(r"/home/[^/]+/", "/home/*/", path)
    path = re.sub(r"/usr/home/[^/]+/", "/usr/home/*/", path)
    return path


def _normalize_netflow(entity: Entity) -> str:
    src = f"{entity.src_addr}:{entity.src_port}"
    dst = f"{entity.dst_addr}:{entity.dst_port}"
    return f"{src}->{dst}"


def _optional_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _optional_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    return None


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)
