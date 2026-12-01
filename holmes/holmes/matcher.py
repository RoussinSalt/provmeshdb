from __future__ import annotations

from .flow import normalize_operation
from .models import EventRecord, TTPMatch, TTPRule
from .path_factor import PathFactorTracker
from .selectors import SelectorEngine


class TTPMatcher:
    def __init__(
        self,
        *,
        rules: list[TTPRule],
        selectors: SelectorEngine,
        path_factor: PathFactorTracker,
    ) -> None:
        self.rules = [rule for rule in rules if rule.enabled]
        self.selectors = selectors
        self.path_factor = path_factor

    def match_event(self, event: EventRecord) -> list[TTPMatch]:
        matches: list[TTPMatch] = []
        op = normalize_operation(event.operation)
        for rule in self.rules:
            if op not in rule.operations:
                continue
            selected = self.selectors.select(rule.selectors, event)
            if selected is None:
                continue
            entity_ids = tuple(dict.fromkeys(node.index_id for node in selected.values()))
            evidence = self.path_factor.prerequisite_evidence(
                event,
                rule.prerequisites,
                entity_ids=entity_ids,
            )
            if rule.prerequisites and not evidence:
                continue
            match_id = f"{event.event_id}:{rule.name.replace(' ', '_')}"
            matches.append(
                TTPMatch(
                    match_id=match_id,
                    rule_name=rule.name,
                    stage=rule.stage,
                    severity=rule.severity,
                    event=event,
                    entities={role: node.index_id for role, node in selected.items()},
                    prerequisite_evidence=evidence,
                )
            )
        return matches

