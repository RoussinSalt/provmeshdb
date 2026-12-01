#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nodoze.config import DEFAULT_CONFIG, cfg_get, load_config  # noqa: E402
from nodoze.output import write_result  # noqa: E402
from nodoze.runner import client_from_config, run_single_alert  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Run node-proxy NoDoze for one alert EVENT.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--event-id")
    parser.add_argument("--event-uuid")
    parser.add_argument("--event-rel-type", help="Concrete CPR relationship type, e.g. RECVFROM_CPR.")
    parser.add_argument("--event-operation", help="Operation used to infer CPR relationship type, e.g. EVENT_RECVFROM.")
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--run-id")
    args = parser.parse_args()

    config = load_config(args.config)
    out_dir = args.out_dir or Path(str(cfg_get(config, "output.dir", str(ROOT / "outputs"))))
    run_id = args.run_id or _default_run_id(args.event_id, args.event_uuid)

    client = client_from_config(config)
    try:
        result = run_single_alert(
            client=client,
            config=config,
            event_id=args.event_id,
            event_uuid=args.event_uuid,
            event_rel_type=args.event_rel_type,
            event_operation=args.event_operation,
        )
        path = write_result(result, out_dir, run_id=run_id)
    finally:
        client.close()

    print(f"wrote {path}")
    print(f"alert_score={result.alert_score:.6f}")
    detection = result.metadata.get("detection", {})
    if detection:
        print(f"attack_detected={detection.get('final_attack_detected')} threshold={detection.get('threshold')}")
        print(f"supplement_attempted={detection.get('supplement_attempted')}")
    print(f"paths={len(result.path_scores)} selected={len(result.selected_path_ids)}")
    print(f"graph_events={len(result.graph.events)} graph_nodes={len(result.graph.entities)}")


def _default_run_id(event_id: str | None, event_uuid: str | None) -> str:
    key = event_id or event_uuid or "unknown"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in str(key))
    return f"alert_{safe}_{stamp}"


if __name__ == "__main__":
    main()
