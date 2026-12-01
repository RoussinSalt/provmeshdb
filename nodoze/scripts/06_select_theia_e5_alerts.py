#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from time import perf_counter
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nodoze.node_scores import ScoreNormalizer, score_stats_to_dict  # noqa: E402
from nodoze.normalize import normalize_event  # noqa: E402
from nodoze.postgres_client import NoDozePostgresClient  # noqa: E402
from nodoze.runner import prepare_score_stats  # noqa: E402


DEFAULT_OUT = (ROOT / "outputs/theia_e5_nodoze_balanced_alert_events.json")
FIXED_SCORE_MAX = 5.0

ALERT_SPECS: tuple[dict[str, Any], ...] = (
    {
        "alert_name": "theia0515_firefox_writes_pts",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_ioc",
        "selection_kind": "ioc_terminal_write",
        "event_id": 94965815,
        "description": "Firefox ground-truth process writes /dev/pts/0, the bridge toward sshd injection witnesses.",
    },
    {
        "alert_name": "theia0515_firefox_writes_run_shm_lc",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_ioc",
        "selection_kind": "ioc_file_write",
        "event_id": 95094407,
        "description": "Firefox writes /run/shm/lc, a ground-truth malicious file in the TA51/E5 chain.",
    },
    {
        "alert_name": "theia0515_sshd_writes_bash_history",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_ioc",
        "selection_kind": "ioc_file_write",
        "event_id": 94926526,
        "description": "Injected sshd session writes /home/admin/.bash_history.",
    },
    {
        "alert_name": "theia0515_sshd_writes_dev_null",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_high_artifact",
        "selection_kind": "ioc_file_write",
        "event_id": 94880497,
        "description": "Injected sshd session writes /dev/null, a high-anomaly artifact on the witness path.",
    },
    {
        "alert_name": "theia0515_sshd_writes_utmp",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_ioc",
        "selection_kind": "login_artifact_write",
        "event_id": 94880429,
        "description": "Injected sshd session writes /run/utmp.",
    },
    {
        "alert_name": "theia0515_sshd_writes_wtmp",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_ioc",
        "selection_kind": "login_artifact_write",
        "event_id": 94880431,
        "description": "Injected sshd session writes /var/log/wtmp.",
    },
    {
        "alert_name": "theia0515_sshd_writes_lastlog",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_ioc",
        "selection_kind": "login_artifact_write",
        "event_id": 94880433,
        "description": "Injected sshd session writes /var/log/lastlog.",
    },
    {
        "alert_name": "theia0515_sshd_dns_connect",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_network_low_endpoint",
        "selection_kind": "network_connect",
        "event_id": 94926752,
        "description": "Injected sshd process opens a DNS netflow on the witness branch.",
    },
    {
        "alert_name": "theia0515_sshd_remote_ssh_write",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_network_low_endpoint",
        "selection_kind": "remote_ssh_netflow",
        "event_id": 94941137,
        "description": "Injected sshd process writes to a remote SSH netflow.",
    },
    {
        "alert_name": "theia0515_firefox_connects_www_nhra",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_ioc",
        "selection_kind": "external_c2_connect",
        "event_id": 94965893,
        "description": "Ground-truth Firefox process connects to the external www.nhra.com netflow witness.",
    },
    {
        "alert_name": "theia0515_bash_clones_dash",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_shell_branch",
        "selection_kind": "shell_clone",
        "event_id": 94883941,
        "description": "Shell branch on the witness path clones /bin/dash.",
    },
    {
        "alert_name": "theia0515_sshd_clones_bash",
        "case": "THEIA_E5_TA1_Firefox_to_SSHD",
        "label": "positive_attack_shell_branch",
        "selection_kind": "shell_clone",
        "event_id": 94880987,
        "description": "Injected sshd session clones an interactive bash.",
    },
    {
        "alert_name": "theia_high_xfrun4_clone",
        "case": "THEIA_E5_HIGH_ANOMALY_CONTROL",
        "label": "negative_high_anomaly_unrelated",
        "selection_kind": "high_anomaly_non_gt_process",
        "event_id": 122892479,
        "description": "High-anomaly xfrun4 daemon clone with no ground-truth malicious endpoint.",
    },
    {
        "alert_name": "theia_low_upstart_recvmsg_1",
        "case": "THEIA_E5_LOW_ANOMALY_CONTROL",
        "label": "negative_low_anomaly",
        "selection_kind": "low_anomaly_low_cpr_degree",
        "event_id": 13694686,
        "description": "Low-score upstart-udev-bridge RECVMSG control with low CPR degree.",
    },
    {
        "alert_name": "theia_low_upstart_recvmsg_2",
        "case": "THEIA_E5_LOW_ANOMALY_CONTROL",
        "label": "negative_low_anomaly",
        "selection_kind": "low_anomaly_low_cpr_degree",
        "event_id": 13698700,
        "description": "Second low-score upstart-udev-bridge RECVMSG control on the same low-degree benign branch.",
    },
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the THEIA-E5 NoDoze alert set from scored PostgreSQL.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=55434)
    parser.add_argument("--database", default="theia_e5_with_score")
    parser.add_argument("--user", default="postgres")
    parser.add_argument("--password", default="postgres")
    args = parser.parse_args()

    started = perf_counter()
    client = NoDozePostgresClient(
        host=args.host,
        port=args.port,
        database=args.database,
        user=args.user,
        password=args.password,
        incident_strategy="adjacency_store",
    )
    config = {
        "score": {
            "normalization": "fixed",
            "score_min": 0.0,
            "fixed_score_max": FIXED_SCORE_MAX,
            "missing_score": 0.0,
            "edge_formula": "noisy_or",
            "weighted_src": 1.0,
            "weighted_dst": 1.0,
        }
    }
    try:
        stats = prepare_score_stats(client, config)
        normalizer = ScoreNormalizer.from_config_and_stats(config, stats)
        selected = []
        for spec in ALERT_SPECS:
            row = client.get_event_by_id(spec["event_id"])
            if row is None:
                raise LookupError(f"missing Theia-E5 event_id={spec['event_id']}")
            event = normalize_event(row, normalizer)
            if event is None:
                raise ValueError(f"event_id={spec['event_id']} could not be normalized")
            selected.append(_event_payload(spec, row, event))
        timings = list(client.timings)
        timing_summary = client.timing_summary()
    finally:
        client.close()

    payload = {
        "score_projection": {
            "normalization": "fixed",
            "score_min": 0.0,
            "fixed_score_max": FIXED_SCORE_MAX,
            "edge_formula": "noisy_or",
        },
        "elapsed_ms": (perf_counter() - started) * 1000.0,
        "postgres_timing_summary": timing_summary,
        "postgres_timings": timings,
        "selected_events": selected,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {args.out}")
    for item in selected:
        print(
            f"{item['alert_name']:38s} event_id={item['event_id']:>9s} "
            f"label={item['label']} edge_score={item['edge_score']:.6f}"
        )


def _event_payload(spec: dict[str, Any], row: dict[str, Any], event: Any) -> dict[str, Any]:
    payload = {
        "alert_name": spec["alert_name"],
        "case": spec["case"],
        "label": spec["label"],
        "selection_kind": spec["selection_kind"],
        "event_id": event.event_id,
        "raw_event_id": event.event_id,
        "event_uuid": event.event_uuid,
        "timestamp_rec": event.timestamp_rec,
        "operation": event.operation,
        "rel": event.rel,
        "flow_src_id": event.flow_src_id,
        "flow_dst_id": event.flow_dst_id,
        "stored_src_id": event.stored_src_id,
        "stored_dst_id": event.stored_dst_id,
        "src_type": event.stored_src.node_type,
        "dst_type": event.stored_dst.node_type,
        "src_display": event.stored_src.display,
        "dst_display": event.stored_dst.display,
        "src_anomaly_score": event.src_anomaly_score,
        "dst_anomaly_score": event.dst_anomaly_score,
        "edge_score": event.edge_score,
        "node_proxy_event_score_fixed_0_5": event.edge_score,
        "src_predicted_anomalous": bool(row.get("src_predicted_anomalous")),
        "dst_predicted_anomalous": bool(row.get("dst_predicted_anomalous")),
        "src_ground_truth_malicious": bool(row.get("src_ground_truth_malicious")),
        "dst_ground_truth_malicious": bool(row.get("dst_ground_truth_malicious")),
        "src_node_uuid": row.get("src_node_uuid"),
        "dst_node_uuid": row.get("dst_node_uuid"),
        "description": spec["description"],
    }
    rel_type = _cpr_rel_type(event.operation)
    if rel_type:
        payload["cpr_rel_type"] = rel_type
    return payload


def _cpr_rel_type(operation: str) -> str:
    base = str(operation or "").upper()
    if base.startswith("EVENT_"):
        base = base.removeprefix("EVENT_")
    if base == "EXEC":
        base = "EXECUTE"
    if not base:
        return ""
    return f"{base}_CPR"


if __name__ == "__main__":
    main()
