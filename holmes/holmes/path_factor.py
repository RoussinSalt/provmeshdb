from __future__ import annotations

from dataclasses import dataclass
from collections import defaultdict

from .flow import flow_edges
from .models import EventRecord, PrerequisiteEvidence, TTPMatch


@dataclass(frozen=True)
class PathState:
    match_id: str
    stage: str
    path_factor: int
    cover_subjects: tuple[str, ...]
    entity_id: str
    last_event_id: str
    reason: str


class PathFactorTracker:
    def __init__(
        self,
        *,
        path_thres: int = 3,
        max_states_per_stage: int = 4,
        max_ancestor_depth: int = 128,
    ) -> None:
        self.path_thres = int(path_thres)
        self.max_states_per_stage = int(max_states_per_stage)
        self.max_ancestor_depth = int(max_ancestor_depth)
        self.entity_states: dict[str, dict[str, list[PathState]]] = defaultdict(lambda: defaultdict(list))
        self.parent_subject: dict[str, str] = {}
        self.entity_types: dict[str, str] = {}

    def observe_event(self, event: EventRecord) -> None:
        self._remember_types(event)
        flows = flow_edges(event)
        for flow in flows:
            if flow.operation in {"EVENT_FORK", "EVENT_CLONE"}:
                if self.entity_types.get(flow.src_id) == "subject" and self.entity_types.get(flow.dst_id) == "subject":
                    self.parent_subject[flow.dst_id] = flow.src_id
            self._propagate(flow.src_id, flow.dst_id, event.event_id, flow.reason)

    def register_match(self, match: TTPMatch) -> None:
        subject = match.entities.get("subject")
        cover_subjects = (subject,) if subject else self._event_subjects(match.event)
        if not cover_subjects:
            cover_subjects = tuple()
        entity_ids = tuple(dict.fromkeys(match.entities.values()))
        for entity_id in entity_ids:
            state = PathState(
                match_id=match.match_id,
                stage=match.stage,
                path_factor=1,
                cover_subjects=cover_subjects,
                entity_id=entity_id,
                last_event_id=match.event.event_id,
                reason=f"match:{match.rule_name}",
            )
            self._store_state(entity_id, state)

    def prerequisite_evidence(
        self,
        event: EventRecord,
        required_stages: tuple[str, ...],
        *,
        entity_ids: tuple[str, ...],
    ) -> tuple[PrerequisiteEvidence, ...]:
        if not required_stages:
            return ()
        evidence: list[PrerequisiteEvidence] = []
        candidates = tuple(dict.fromkeys(entity_ids + (event.src.index_id, event.dst.index_id)))
        for stage in required_stages:
            best = self._best_state(stage, candidates)
            if best is None:
                return ()
            evidence.append(
                PrerequisiteEvidence(
                    match_id=best.match_id,
                    stage=stage,
                    path_factor=best.path_factor,
                    entity_id=best.entity_id,
                    last_event_id=best.last_event_id,
                    reason=best.reason,
                )
            )
        return tuple(evidence)

    def _propagate(self, src_id: str, dst_id: str, event_id: str, reason: str) -> None:
        by_stage = self.entity_states.get(src_id)
        if not by_stage:
            return
        for states in by_stage.values():
            for state in tuple(states):
                propagated = self._propagated_state(state, dst_id, event_id, reason)
                if propagated is not None:
                    self._store_state(dst_id, propagated)

    def _propagated_state(
        self,
        state: PathState,
        dst_id: str,
        event_id: str,
        reason: str,
    ) -> PathState | None:
        path_factor = state.path_factor
        cover_subjects = state.cover_subjects
        if self.entity_types.get(dst_id) == "subject":
            if not cover_subjects:
                cover_subjects = (dst_id,)
            elif not self._covered_by_existing_subject(dst_id, cover_subjects):
                path_factor += 1
                cover_subjects = tuple(dict.fromkeys((*cover_subjects, dst_id)))
        if path_factor > self.path_thres:
            return None
        return PathState(
            match_id=state.match_id,
            stage=state.stage,
            path_factor=path_factor,
            cover_subjects=cover_subjects,
            entity_id=dst_id,
            last_event_id=event_id,
            reason=reason,
        )

    def _covered_by_existing_subject(self, subject_id: str, cover_subjects: tuple[str, ...]) -> bool:
        if subject_id in cover_subjects:
            return True
        ancestors = self._ancestors(subject_id)
        if any(ancestor in cover_subjects for ancestor in ancestors):
            return True
        for cover in cover_subjects:
            if subject_id in self._ancestors(cover):
                return True
        return False

    def _ancestors(self, subject_id: str) -> set[str]:
        output: set[str] = set()
        current = subject_id
        for _ in range(self.max_ancestor_depth):
            parent = self.parent_subject.get(current)
            if parent is None or parent in output:
                break
            output.add(parent)
            current = parent
        return output

    def _store_state(self, entity_id: str, state: PathState) -> None:
        states = self.entity_states[entity_id][state.stage]
        for idx, existing in enumerate(states):
            if existing.match_id == state.match_id:
                if state.path_factor < existing.path_factor:
                    states[idx] = state
                break
        else:
            states.append(state)
        states.sort(key=lambda item: (item.path_factor, item.match_id, item.entity_id))
        del states[self.max_states_per_stage :]

    def _best_state(self, stage: str, entity_ids: tuple[str, ...]) -> PathState | None:
        best: PathState | None = None
        for entity_id in entity_ids:
            for state in self.entity_states.get(entity_id, {}).get(stage, ()):
                if state.path_factor > self.path_thres:
                    continue
                if best is None or (state.path_factor, state.match_id) < (best.path_factor, best.match_id):
                    best = state
        return best

    def _remember_types(self, event: EventRecord) -> None:
        self.entity_types[event.src.index_id] = event.src.normalized_type
        self.entity_types[event.dst.index_id] = event.dst.normalized_type

    @staticmethod
    def _event_subjects(event: EventRecord) -> tuple[str, ...]:
        subjects = []
        for node in event.endpoints():
            if node.normalized_type == "subject":
                subjects.append(node.index_id)
        return tuple(dict.fromkeys(subjects))

