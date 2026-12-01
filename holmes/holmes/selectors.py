from __future__ import annotations

import fnmatch
import ipaddress
from typing import Any

from .models import EventRecord, NodeRecord


class SelectorEngine:
    def __init__(self, path_sets: dict[str, Any]) -> None:
        self.path_sets = path_sets

    def select(self, selectors: dict[str, Any], event: EventRecord) -> dict[str, NodeRecord] | None:
        if selectors.get("unavailable_property"):
            return None

        subject = self._resolve_subject(selectors, event)
        obj = self._resolve_object(selectors, event, subject)

        subject_type = selectors.get("subject_type")
        if subject_type and (subject is None or subject.normalized_type != str(subject_type).lower()):
            return None

        object_type = selectors.get("object_type")
        if object_type and (obj is None or obj.normalized_type != str(object_type).lower()):
            return None

        object_path_set = selectors.get("object_path_set")
        if object_path_set and not self.node_in_path_set(obj, str(object_path_set)):
            return None

        subject_path_set = selectors.get("subject_path_set")
        if subject_path_set and not self.node_in_path_set(subject, str(subject_path_set)):
            return None

        any_path_set = selectors.get("any_path_set")
        if any_path_set and not any(self.node_in_path_set(node, str(any_path_set)) for node in event.endpoints()):
            return None

        any_cmd_set = selectors.get("any_cmd_set")
        if any_cmd_set and not any(self.node_cmd_in_set(node, str(any_cmd_set)) for node in event.endpoints()):
            return None

        object_cmd_set = selectors.get("object_cmd_set")
        if object_cmd_set and not self.node_cmd_in_set(obj, str(object_cmd_set)):
            return None

        net_trust = selectors.get("net_trust")
        if net_trust and not self.net_trust_matches(obj, str(net_trust)):
            return None

        selected: dict[str, NodeRecord] = {
            "src": event.src,
            "dst": event.dst,
        }
        if subject is not None:
            selected["subject"] = subject
        if obj is not None:
            selected["object"] = obj
        return selected

    def _resolve_subject(self, selectors: dict[str, Any], event: EventRecord) -> NodeRecord | None:
        side = selectors.get("subject_side")
        if side == "src":
            return event.src
        if side == "dst":
            return event.dst
        return first_endpoint_by_type(event, str(selectors.get("subject_type") or "subject"))

    def _resolve_object(
        self,
        selectors: dict[str, Any],
        event: EventRecord,
        subject: NodeRecord | None,
    ) -> NodeRecord | None:
        side = selectors.get("object_side")
        if side == "src":
            return event.src
        if side == "dst":
            return event.dst

        object_type = selectors.get("object_type")
        if object_type:
            node = first_endpoint_by_type(event, str(object_type), exclude=subject)
            if node is not None:
                return node

        if selectors.get("net_trust"):
            node = first_endpoint_by_type(event, "netflow", exclude=subject)
            if node is not None:
                return node

        path_set = selectors.get("object_path_set")
        if path_set:
            for node in event.endpoints():
                if subject is not None and node.index_id == subject.index_id:
                    continue
                if self.node_in_path_set(node, str(path_set)):
                    return node

        for node in event.endpoints():
            if subject is None or node.index_id != subject.index_id:
                return node
        return None

    def node_in_path_set(self, node: NodeRecord | None, set_name: str) -> bool:
        if node is None:
            return False
        value = node.path or node.cmd or ""
        if not value:
            return False
        return any(path_matches(value, str(pattern)) for pattern in self.path_sets.get(set_name, []))

    def node_cmd_in_set(self, node: NodeRecord | None, set_name: str) -> bool:
        if node is None:
            return False
        value = node.cmd or node.path or ""
        if not value:
            return False
        base = value.rstrip("/").split("/")[-1]
        allowed = {
            item
            for pattern in self.path_sets.get(set_name, [])
            for item in (str(pattern), str(pattern).rstrip("/").split("/")[-1])
        }
        return value in allowed or base in allowed

    def net_trust_matches(self, node: NodeRecord | None, expected: str) -> bool:
        if node is None:
            return False
        ips = valid_node_ips(node)
        if not ips:
            return False
        expected = expected.lower()
        if expected == "untrusted":
            return any(not ip_in_cidrs(ip, self.path_sets.get("trusted_ip_cidrs", [])) for ip in ips)
        if expected == "internal":
            return any(ip_in_cidrs(ip, self.path_sets.get("internal_ip_cidrs", [])) for ip in ips)
        if expected == "trusted":
            return any(ip_in_cidrs(ip, self.path_sets.get("trusted_ip_cidrs", [])) for ip in ips)
        raise ValueError(f"Unknown net_trust selector: {expected}")


def first_endpoint_by_type(
    event: EventRecord,
    node_type: str,
    *,
    exclude: NodeRecord | None = None,
) -> NodeRecord | None:
    expected = node_type.lower()
    for node in event.endpoints():
        if exclude is not None and node.index_id == exclude.index_id:
            continue
        if node.normalized_type == expected:
            return node
    return None


def path_matches(value: str, pattern: str) -> bool:
    if any(char in pattern for char in "*?[]"):
        return fnmatch.fnmatch(value, pattern)
    return value == pattern or value.startswith(pattern)


def valid_node_ips(node: NodeRecord) -> tuple[str, ...]:
    values = []
    for raw in (node.src_addr, node.dst_addr):
        if not raw:
            continue
        try:
            ipaddress.ip_address(str(raw))
        except ValueError:
            continue
        values.append(str(raw))
    return tuple(values)


def ip_in_cidrs(ip: str, cidrs: Any) -> bool:
    address = ipaddress.ip_address(ip)
    for raw_cidr in cidrs or []:
        try:
            if address in ipaddress.ip_network(str(raw_cidr), strict=False):
                return True
        except ValueError:
            continue
    return False

