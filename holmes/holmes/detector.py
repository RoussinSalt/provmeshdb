from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from .hsg import HSGBuilder
from .matcher import TTPMatcher
from .models import DetectionResult, EventRecord
from .path_factor import PathFactorTracker
from .rules import load_path_sets, load_ttp_rules
from .scorer import HolmesScorer
from .selectors import SelectorEngine


class HolmesDetector:
    def __init__(
        self,
        *,
        rules_path: str | Path | None = None,
        path_sets_path: str | Path | None = None,
        threshold: float,
        path_thres: int = 3,
        max_states_per_stage: int = 4,
        max_ancestor_depth: int = 128,
    ) -> None:
        self.path_factor = PathFactorTracker(
            path_thres=path_thres,
            max_states_per_stage=max_states_per_stage,
            max_ancestor_depth=max_ancestor_depth,
        )
        selectors = SelectorEngine(load_path_sets(path_sets_path))
        self.matcher = TTPMatcher(
            rules=load_ttp_rules(rules_path),
            selectors=selectors,
            path_factor=self.path_factor,
        )
        self.scorer = HolmesScorer(threshold=threshold)

    def detect(self, events: Iterable[EventRecord], *, hsg_id: str) -> DetectionResult:
        builder = HSGBuilder(hsg_id)
        event_count = 0
        for event in events:
            event_count += 1
            self.path_factor.observe_event(event)
            matches = self.matcher.match_event(event)
            for match in matches:
                builder.add_match(match)
                self.path_factor.register_match(match)
        hsg = builder.hsg
        alerts = self.scorer.alerts(hsg)
        return DetectionResult(
            hsg=hsg,
            alerts=alerts,
            event_count=event_count,
            match_count=len(hsg.matches),
        )
