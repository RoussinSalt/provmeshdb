from __future__ import annotations

import math

from .models import Alert, HSG, SEVERITY_VALUE, STAGE_ORDER, STAGE_WEIGHTS
from .hsg import connected_components


class HolmesScorer:
    def __init__(self, *, threshold: float) -> None:
        self.threshold = float(threshold)

    def score_component(self, hsg: HSG, match_ids: tuple[str, ...]) -> tuple[float, tuple[float, ...]]:
        values = {stage: 1.0 for stage in STAGE_ORDER}
        for match_id in match_ids:
            match = hsg.matches[match_id]
            value = SEVERITY_VALUE.get(match.severity.upper(), 1.0)
            values[match.stage] = max(values.get(match.stage, 1.0), value)
        threat_tuple = tuple(values[stage] for stage in STAGE_ORDER)
        log_score = 0.0
        for stage, value in zip(STAGE_ORDER, threat_tuple):
            log_score += STAGE_WEIGHTS[stage] * math.log(value)
        return math.exp(log_score), threat_tuple

    def alerts(self, hsg: HSG) -> tuple[Alert, ...]:
        output: list[Alert] = []
        for idx, (match_ids, edges) in enumerate(connected_components(hsg), start=1):
            score, threat_tuple = self.score_component(hsg, match_ids)
            if score >= self.threshold:
                output.append(
                    Alert(
                        hsg_id=hsg.hsg_id,
                        component_id=f"{hsg.hsg_id}:component:{idx}",
                        score=score,
                        threshold=self.threshold,
                        threat_tuple=threat_tuple,
                        match_ids=match_ids,
                        edge_count=len(edges),
                    )
                )
        output.sort(key=lambda item: item.score, reverse=True)
        return tuple(output)

