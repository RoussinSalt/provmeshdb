#!/usr/bin/env python3
"""Construct the score-guided RHG as persistent numeric window components."""
from __future__ import annotations

import argparse
from array import array
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import time

from nodes_v2 import DEFAULT_BOUNDS

BASE = Path(__file__).resolve().parents[1]
ANCHOR_THRESHOLD = 4.006029987335205


def candidate(window, work, args):
    prefix = args.out_dir / 'windows' / window['key']
    subprocess.run([
        str(BASE / 'bin/rhg_candidates'), str(work / 'scores.f64'), window['file'], str(prefix),
        str(window['start_ns']), str(window['end_ns']), '5', '5', '10',
        args.risk_bounds, str(args.threshold), str(args.out_dir / 'seed_ids.txt'),
    ], check=True)
    return json.loads(Path(str(prefix) + '.expansion.json').read_text())


def write_ids(path, values):
    with path.open('wb') as output:
        array('I', sorted(values)).tofile(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw-dir', type=Path)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--candidate-workers', type=int, default=4)
    parser.add_argument('--window-minutes', type=float, default=15.0)
    parser.add_argument('--threshold', type=float, default=ANCHOR_THRESHOLD)
    parser.add_argument('--file-seed-min-score', type=float, default=7.0)
    parser.add_argument('--netflow-seed-min-score', type=float, default=6.0)
    parser.add_argument('--risk-bounds', default=DEFAULT_BOUNDS)
    args = parser.parse_args()
    started = time.perf_counter()
    out, work = args.out_dir, args.work_dir
    (out / 'windows').mkdir(parents=True, exist_ok=True)
    prepared_scores = json.loads((work / 'score_report.json').read_text())
    stage = time.perf_counter()
    subprocess.run([str(BASE / 'bin/rhg_partitions'), str(work / 'cre_view.bin'),
                    str(work / 'cre_windows'), str(int(args.window_minutes * 60 * 1000000000))], check=True)
    windows = json.loads((work / 'cre_windows/windows.json').read_text())
    partition_seconds = time.perf_counter() - stage
    manifest = [{'key': w['key'], 'start_ns': w['start_ns'], 'end_ns': w['end_ns'],
                 'prefix': str(out / 'windows' / w['key'])} for w in windows]
    (out / 'windows.json').write_text(json.dumps(manifest, indent=2) + '\n')
    with (out / 'windows.tsv').open('w') as target:
        for window in manifest:
            target.write('%s\t%d\t%d\t%s\n' % (window['key'], window['start_ns'],
                                               window['end_ns'], window['prefix']))
    all_nodes, all_anchors = set(), set()
    processing = []
    component_count = 0
    stage = time.perf_counter()
    iterator = iter(windows)
    pending = deque()
    with ThreadPoolExecutor(max_workers=args.candidate_workers) as executor:
        def submit_next():
            window = next(iterator, None)
            if window is not None:
                pending.append((window, executor.submit(candidate, window, work, args)))
        for _ in range(args.candidate_workers):
            submit_next()
        while pending:
            window, future = pending.popleft()
            detail = future.result()
            submit_next()
            all_anchors.update(detail['seeds'])
            for component in detail['components']:
                all_nodes.update(component['nodes'])
                component_count += 1
            processing.append({'window': window['key'], **{
                key: value for key, value in detail.items() if key not in ('seeds', 'components')}})
    write_ids(out / 'node_ids.bin', all_nodes)
    write_ids(out / 'anchor_ids.bin', all_anchors)
    subprocess.run([str(BASE / 'bin/rhg_collect'), str(out)], check=True)
    outputs = json.loads((out / 'selection_report.json').read_text())
    outputs.update(components=component_count, unique_nodes=len(all_nodes), unique_anchors=len(all_anchors))
    (work / 'cre_members.bin').replace(out / 'cre_members.bin')
    selection_seconds = time.perf_counter() - stage
    report = {
        'status': 'completed', 'output_format': 'binary', 'score_count': prepared_scores['score_count'],
        'seed_cache': str(out / 'seed_ids.txt'), 'seed_filter_count': prepared_scores['seed_filter_count'],
        'seed_type_counts': prepared_scores['seed_type_counts'],
        'dense_score_slots': prepared_scores['dense_score_slots'], 'window_count': len(windows),
        'parameters': {'backward_depth': 5, 'forward_depth': 5, 'neighbor_top_k': 10,
                       'window_minutes': args.window_minutes,
                       'risk_bounds': [float(value) for value in args.risk_bounds.split(',')],
                       'anchor_score_threshold': args.threshold,
                       'seed_minimum_scores': {'subject': args.threshold, 'file': args.file_seed_min_score,
                                               'netflow': args.netflow_seed_min_score},
                       'candidate_workers': args.candidate_workers},
        'files': {'node_ids': 'node_ids.bin', 'anchor_ids': 'anchor_ids.bin',
                  'selected_cre_bitmap': 'selected_cre_ids.bits', 'window_components': 'windows.json',
                  'raw_event_members': 'cre_members.bin'},
        'stage_seconds': {'prepare_scores_and_seeds': prepared_scores['elapsed_seconds'],
                          'partition_cre': partition_seconds, 'select_and_collect_rhg': selection_seconds},
        'processing': processing, 'outputs': outputs, 'elapsed_seconds': time.perf_counter() - started,
    }
    (out / 'rhg_report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('[rhg-v2] COMPLETED ' + json.dumps(outputs), flush=True)


if __name__ == '__main__':
    main()
