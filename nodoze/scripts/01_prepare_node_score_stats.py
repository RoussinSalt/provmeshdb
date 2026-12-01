#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nodoze.config import DEFAULT_CONFIG, load_config  # noqa: E402
from nodoze.node_scores import score_stats_to_dict  # noqa: E402
from nodoze.runner import client_from_config, prepare_score_stats  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Compute node score normalization stats.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--out", type=Path, default=(ROOT / "outputs/node_score_stats.json"))
    args = parser.parse_args()

    config = load_config(args.config)
    client = client_from_config(config)
    try:
        stats = prepare_score_stats(client, config)
    finally:
        client.close()

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(score_stats_to_dict(stats), indent=2, ensure_ascii=False))
    print(json.dumps(score_stats_to_dict(stats), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
