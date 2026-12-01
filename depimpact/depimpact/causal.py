from __future__ import annotations

from .models import CausalEvent


DEFAULT_REVERSE_OPS = {
    "EVENT_READ",
    "EVENT_OPEN",
    "EVENT_RECVFROM",
    "EVENT_RECVMSG",
    "EVENT_RECV",
    "EVENT_EXECUTE",
    "EVENT_MMAP",
    "EVENT_MMAP_LOAD",
    "EVENT_LOADLIBRARY",
}


DEFAULT_DIRECT_OPS = {
    "EVENT_WRITE",
    "EVENT_SENDTO",
    "EVENT_SENDMSG",
    "EVENT_SEND",
    "EVENT_FORK",
    "EVENT_CLONE",
    "EVENT_CONNECT",
    "EVENT_ACCEPT",
    "EVENT_CREATE_OBJECT",
    "EVENT_RENAME",
    "EVENT_LINK",
    "EVENT_UNLINK",
    "EVENT_TRUNCATE",
    "EVENT_MODIFY_FILE_ATTRIBUTES",
    "EVENT_CHANGE_PRINCIPAL",
    "EVENT_MODIFY_PROCESS",
    "EVENT_SIGNAL",
}


def normalize_operation(operation: str | None) -> str:
    if not operation:
        return "EVENT_UNKNOWN"
    op = operation.strip().upper()
    if not op.startswith("EVENT_"):
        op = "EVENT_" + op
    return op


def causal_endpoints(
    raw_src: int,
    raw_dst: int,
    operation: str | None,
    reverse_ops: set[str] | None = None,
) -> tuple[int, int, str]:
    op = normalize_operation(operation)
    reverse = set() if reverse_ops is None else reverse_ops
    if op in reverse:
        return raw_dst, raw_src, op
    return raw_src, raw_dst, op


def make_causal_event(
    *,
    event_id: object,
    raw_src: object,
    raw_dst: object,
    operation: str | None,
    timestamp_rec: object,
    event_uuid: object | None = None,
    reverse_ops: set[str] | None = None,
) -> CausalEvent:
    src = int(raw_src)
    dst = int(raw_dst)
    causal_src, causal_dst, op = causal_endpoints(src, dst, operation, reverse_ops)
    return CausalEvent(
        event_id=str(event_id),
        event_uuid=None if event_uuid is None else str(event_uuid),
        raw_src=src,
        raw_dst=dst,
        causal_src=causal_src,
        causal_dst=causal_dst,
        operation=op,
        timestamp_rec=int(timestamp_rec),
    )


def cypher_list_literal(values: set[str]) -> str:
    return "[" + ", ".join(repr(value) for value in sorted(values)) + "]"
