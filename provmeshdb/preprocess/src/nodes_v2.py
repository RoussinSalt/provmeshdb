#!/usr/bin/env python3
"""Build and run the native, logically lossless node CSV preparation stage."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BOUNDS = '0.0708610787987709,1.3771449327468872,3.196723699569702,5.078096866607666,5.445039749145508,5.815546989440918,10.987722396850586'

def build() -> Path:
    source = ROOT / 'src/nodes_native_v2.cpp'
    binary = ROOT / 'bin/nodes_native_v2'
    if not binary.exists() or binary.stat().st_mtime < max(source.stat().st_mtime, (ROOT / 'src/csv_output.h').stat().st_mtime):
        binary.parent.mkdir(parents=True, exist_ok=True)
        temp = binary.with_suffix(f'.{os.getpid()}.tmp')
        try:
            subprocess.run(['g++', '-O3', '-march=native', '-std=c++17', '-pthread', str(source), '-o', str(temp)], check=True)
            temp.replace(binary)
        finally:
            temp.unlink(missing_ok=True)
    return binary

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw-dir', type=Path, default=Path('data'))
    parser.add_argument('--score-updates', type=Path)
    parser.add_argument('--heatmap-nodes', type=Path)
    parser.add_argument('--heatmap-edges', type=Path)
    parser.add_argument('--heatmap-node-ids', type=Path)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--metadata-out', type=Path)
    parser.add_argument('--threads', type=int, default=4)
    parser.add_argument('--output-mode', choices=['buffered', 'direct'], default='buffered')
    parser.add_argument('--output-buffer-bytes', type=int, default=4*1024*1024)
    parser.add_argument('--keep-input-cache', action='store_true')
    parser.add_argument('--risk-bounds', default=DEFAULT_BOUNDS)
    parser.add_argument('--node-id-col', default='neo4j_id:ID(TraceNode)')
    parser.add_argument('--label-col', default=':LABEL')
    parser.add_argument('--score-col', default='anomaly_score:double')
    parser.add_argument('--has-score-col', default='has_intermediate_score:boolean')
    parser.add_argument('--file-nodes', type=Path)
    parser.add_argument('--netflow-nodes', type=Path)
    parser.add_argument('--subject-nodes', type=Path)
    parser.add_argument('--overwrite', action='store_true')
    parser.add_argument('--allow-missing-heatmap-nodes', action='store_true')
    args = parser.parse_args()
    if args.score_updates is None:
        args.score_updates = args.raw_dir / 'node_scores.csv'
    binary = build()
    command = [str(binary)]
    for key, value in vars(args).items():
        if value is None or value is False:
            continue
        command.append('--' + key.replace('_', '-'))
        if value is not True:
            command.append(str(value))
    started = time.perf_counter()
    subprocess.run(command, check=True)
    path = args.out_dir / 'node_report.json'
    report = json.loads(path.read_text())
    report['risk_bounds'] = [float(value) for value in args.risk_bounds.split(',')]
    report['wrapper_elapsed_seconds'] = time.perf_counter() - started
    report['implementation'] = 'native bounded node CSV streaming with RHG membership; no Neo4j import'
    report['metadata_path'] = str(args.metadata_out) if args.metadata_out is not None else None
    temp = path.with_suffix('.json.tmp')
    temp.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    temp.replace(path)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
