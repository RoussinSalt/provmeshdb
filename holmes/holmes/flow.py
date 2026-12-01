from __future__ import annotations

from .models import EventRecord, FlowEdge, NodeRecord


READ_OPS = {
    "EVENT_READ",
    "EVENT_OPEN",
    "EVENT_RECVFROM",
    "EVENT_RECVMSG",
    "EVENT_RECV",
    "EVENT_ACCEPT",
    "EVENT_EXECUTE",
    "EVENT_MMAP_LOAD",
    "EVENT_LOADLIBRARY",
}

WRITE_OPS = {
    "EVENT_WRITE",
    "EVENT_TRUNCATE",
    "EVENT_SENDTO",
    "EVENT_SENDMSG",
    "EVENT_SEND",
    "EVENT_CONNECT",
    "EVENT_UNLINK",
    "EVENT_RENAME",
    "EVENT_LINK",
    "EVENT_MODIFY_FILE_ATTRIBUTES",
}

PROC_OPS = {
    "EVENT_FORK",
    "EVENT_CLONE",
    "EVENT_CHANGE_PRINCIPAL",
    "EVENT_MODIFY_PROCESS",
    "EVENT_SIGNAL",
}


def normalize_operation(operation: str | None) -> str:
    if not operation:
        return "EVENT_UNKNOWN"
    value = operation.strip().upper()
    if value.startswith("HM_"):
        value = value[3:]
    if value.endswith("_CPR"):
        value = value[:-4]
    if not value.startswith("EVENT_"):
        value = f"EVENT_{value}"
    return value


def operation_from_relationship_type(rel_type: str | None) -> str:
    return normalize_operation(rel_type)


def flow_edges(event: EventRecord) -> tuple[FlowEdge, ...]:
    """Return information-flow edges implied by a raw provenance event."""

    op = normalize_operation(event.operation)
    src = event.src
    dst = event.dst

    if op in READ_OPS:
        subject = first_by_type(src, dst, "subject")
        obj = other_endpoint(src, dst, subject)
        if subject and obj:
            return (FlowEdge(obj.index_id, subject.index_id, op, "object_to_subject"),)
        return (FlowEdge(src.index_id, dst.index_id, op, "fallback_read_direction"),)

    if op in WRITE_OPS:
        subject = first_by_type(src, dst, "subject")
        obj = other_endpoint(src, dst, subject)
        if subject and obj:
            return (FlowEdge(subject.index_id, obj.index_id, op, "subject_to_object"),)
        return (FlowEdge(src.index_id, dst.index_id, op, "fallback_write_direction"),)

    if op in PROC_OPS:
        if src.normalized_type == "subject" and dst.normalized_type == "subject":
            return (FlowEdge(src.index_id, dst.index_id, op, "subject_to_subject"),)
        subjects = [node for node in (src, dst) if node.normalized_type == "subject"]
        if len(subjects) == 2:
            return (FlowEdge(subjects[0].index_id, subjects[1].index_id, op, "subject_to_subject"),)

    return ()


def first_by_type(src: NodeRecord, dst: NodeRecord, node_type: str) -> NodeRecord | None:
    expected = node_type.lower()
    if src.normalized_type == expected:
        return src
    if dst.normalized_type == expected:
        return dst
    return None


def other_endpoint(src: NodeRecord, dst: NodeRecord, node: NodeRecord | None) -> NodeRecord | None:
    if node is None:
        return None
    if src.index_id == node.index_id:
        return dst
    if dst.index_id == node.index_id:
        return src
    return None
