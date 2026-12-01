#!/usr/bin/env python3
"""Build the CRE view and score-guided RHGs, then prepare Neo4j import CSVs."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import threading
import time

from src.nodes_v2 import DEFAULT_BOUNDS

ROOT = Path(__file__).resolve().parent
RAW = Path('data')
RHG_PYTHON = Path(os.environ.get('PROVMESH_RHG_PYTHON', sys.executable))


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def atomic_json(path, value):
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    os.replace(temp, path)


def memory_info():
    result = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        key, value = line.split(':', 1)
        fields = value.split()
        if fields and fields[0].isdigit():
            result[key] = int(fields[0]) * (1024 if len(fields) > 1 and fields[1] == 'kB' else 1)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw-dir', type=Path, default=RAW)
    parser.add_argument('--window-minutes', type=float, default=15.0)
    parser.add_argument('--threshold', type=float, default=4.006029987335205)
    parser.add_argument('--file-seed-min-score', type=float, default=7.0)
    parser.add_argument('--netflow-seed-min-score', type=float, default=6.0)
    parser.add_argument('--risk-bounds', default=DEFAULT_BOUNDS)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--scan-threads', type=int, default=8)
    parser.add_argument('--cre-threads', type=int, default=16)
    parser.add_argument('--node-threads', type=int, default=4)
    parser.add_argument('--cache-mode', choices=['ram', 'disk'], default='ram')
    parser.add_argument('--event-cache-mode', choices=['ram', 'off'], default='ram')
    parser.add_argument('--candidate-workers', type=int, default=4)
    parser.add_argument('--output-mode', choices=['direct', 'buffered'], default='direct')
    parser.add_argument('--output-buffer-bytes', type=int, default=16 * 1024**2)
    parser.add_argument('--memory-reserve-gib', type=float, default=8.0)
    parser.add_argument('--rhg-python', type=Path, default=RHG_PYTHON)
    parser.add_argument('--no-fsync', action='store_true')
    args = parser.parse_args()
    args.raw_dir = args.raw_dir.resolve()
    if min(args.scan_threads, args.cre_threads, args.node_threads, args.candidate_workers) < 1:
        parser.error('Thread counts must be positive.')
    if (args.cache_mode == 'ram' or args.event_cache_mode == 'ram') and not hasattr(os, 'memfd_create'):
        parser.error('RAM cache needs Linux memfd_create; select --cache-mode disk explicitly.')
    if args.memory_reserve_gib < 0:
        parser.error('--memory-reserve-gib cannot be negative.')
    if args.output_buffer_bytes < 4096 or args.output_buffer_bytes % 4096:
        parser.error('--output-buffer-bytes must be a positive multiple of 4096.')
    original_event_bytes = (args.raw_dir / 'events.csv').stat().st_size
    initial_memory = memory_info()
    workspace_estimate = min(34 * 1024**3, int(original_event_bytes * 0.55) + 256 * 1024**2)
    required_memory = original_event_bytes + workspace_estimate + int(args.memory_reserve_gib * 1024**3)
    if args.event_cache_mode == 'ram' and initial_memory['MemAvailable'] < required_memory:
        parser.error(f'Insufficient available RAM for full event text cache: need {required_memory / 1024**3:.2f}GiB, '
                     f'available {initial_memory["MemAvailable"] / 1024**3:.2f}GiB. Use --event-cache-mode off explicitly.')
    output = (args.output_dir or ROOT / 'results' / datetime.now(timezone.utc).strftime('full_%Y%m%dT%H%M%SZ')).resolve()
    if output.exists() and any(output.iterdir()):
        parser.error(f'Refusing to overwrite nonempty run directory: {output}')
    for name in ['rhg', 'prepared', 'work/shared', 'logs']:
        (output / name).mkdir(parents=True, exist_ok=True)
    (output / 'prepared/module3_cpr_report.json').symlink_to('cre_report.json')
    names = ['events.csv', 'file_nodes.csv', 'netflow_nodes.csv', 'subject_nodes.csv', 'node_scores.csv']
    sources = [args.raw_dir / name for name in names]
    inputs = []
    for path in sources:
        info = path.stat()
        inputs.append({'path': str(path), 'bytes': info.st_size, 'mtime_ns': info.st_mtime_ns})
    atomic_json(output / 'input_manifest.json', inputs)
    cache_fds = [os.memfd_create(f'provmesh-v2-raw-{i}', flags=os.MFD_CLOEXEC) for i in range(args.scan_threads)] if args.cache_mode == 'ram' else []
    fd_numbers = tuple(cache_fds)
    event_cache_fd = os.memfd_create('provmesh-v2-event-bytes', flags=os.MFD_CLOEXEC) if args.event_cache_mode == 'ram' else None
    if event_cache_fd is not None:
        cache_fds.append(event_cache_fd)
    inherited_fds = tuple(cache_fds)
    lock = threading.Lock()
    report = {
        'status': 'running', 'started_utc': utc_now(), 'output_dir': str(output),
        'scope': 'Raw CSV and final entity scores -> numeric CRE -> binary RHG -> fused final node/relationship CSVs.',
        'excluded': ['compilation', 'detector training/inference', 'post-run validation', 'Neo4j import', 'optional DOT/lookup exports'],
        'reuses_existing_rhg': False, 'reuses_existing_event_partitions': False,
        'cache_mode': args.cache_mode, 'raw_cache_ephemeral': args.cache_mode == 'ram',
        'event_text_cache_mode': args.event_cache_mode, 'output_mode': args.output_mode,
        'output_buffer_bytes': args.output_buffer_bytes,
        'original_event_bytes': original_event_bytes,
        'memory_budget': {'initial_available_bytes': initial_memory['MemAvailable'], 'estimated_workspace_bytes': workspace_estimate,
                          'required_available_bytes_with_reserve': required_memory, 'reserve_gib': args.memory_reserve_gib},
        'threads': {'scan': args.scan_threads, 'cre': args.cre_threads, 'nodes': args.node_threads, 'candidate_prefetch': args.candidate_workers},
        'platform': platform.platform(), 'python': sys.version, 'stages': {},
    }
    report_path = output / 'summary.json'
    atomic_json(report_path, report)
    environment = os.environ.copy()
    environment.update(PYTHONDONTWRITEBYTECODE='1', OPENBLAS_NUM_THREADS='1', MKL_NUM_THREADS='1')
    started = time.perf_counter()
    active_processes = {}
    monitor_stop = threading.Event()
    memory_abort = threading.Event()
    memory_observations = {'minimum_available_bytes': initial_memory['MemAvailable'], 'peak_shmem_bytes': initial_memory.get('Shmem', 0),
                           'initial_swap_free_bytes': initial_memory.get('SwapFree', 0), 'minimum_swap_free_bytes': initial_memory.get('SwapFree', 0),
                           'guard_triggered': False, 'guard_floor_bytes': 2 * 1024**3}

    def terminate_active():
        with lock:
            processes = list(active_processes.values())
        for process in processes:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    def monitor_memory():
        while not monitor_stop.wait(0.5):
            values = memory_info()
            memory_observations['minimum_available_bytes'] = min(memory_observations['minimum_available_bytes'], values['MemAvailable'])
            memory_observations['peak_shmem_bytes'] = max(memory_observations['peak_shmem_bytes'], values.get('Shmem', 0))
            memory_observations['minimum_swap_free_bytes'] = min(memory_observations['minimum_swap_free_bytes'], values.get('SwapFree', 0))
            if values['MemAvailable'] < memory_observations['guard_floor_bytes']:
                memory_observations['guard_triggered'] = True
                memory_abort.set()
                terminate_active()
                return

    monitor = threading.Thread(target=monitor_memory, daemon=True)
    monitor.start()

    def close_parent_cache(keep_event_cache=False):
        with lock:
            for fd in cache_fds[:]:
                if keep_event_cache and fd == event_cache_fd:
                    continue
                os.close(fd)
                cache_fds.remove(fd)

    def stage(name, command, inherited=(), transfer_cache=False, keep_event_cache=False):
        if memory_abort.is_set():
            raise MemoryError('Available-memory safety floor was reached.')
        t = time.perf_counter()
        start_utc = utc_now()
        print(f'[{start_utc}] START {name}', flush=True)
        with (output / 'logs' / f'{name}.log').open('w') as log:
            process = subprocess.Popen([str(v) for v in command], cwd=ROOT, env=environment,
                                       stdout=log, stderr=subprocess.STDOUT, pass_fds=tuple(inherited), start_new_session=True)
            with lock:
                active_processes[name] = process
            # The monitor may have fired between the initial check and Popen.
            if memory_abort.is_set():
                terminate_active()
            if transfer_cache:
                # The child now owns these descriptors and releases them after
                # copying the cache into its working arrays.
                close_parent_cache(keep_event_cache)
            try:
                while True:
                    try:
                        _, wait_status, usage = os.wait4(process.pid, 0)
                        break
                    except InterruptedError:
                        continue
                code = os.waitstatus_to_exitcode(wait_status)
                process.returncode = code
            except BaseException:
                # Keep cancellation scoped to this stage's own process group,
                # and reap it before removing it from the active registry.
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                while True:
                    try:
                        _, stopped_status, _ = os.wait4(process.pid, 0)
                        process.returncode = os.waitstatus_to_exitcode(stopped_status)
                        break
                    except InterruptedError:
                        continue
                    except ChildProcessError:
                        break
                raise
            finally:
                with lock:
                    active_processes.pop(name, None)
        elapsed = time.perf_counter() - t
        with lock:
            report['stages'][name] = {'started_utc': start_utc, 'finished_utc': utc_now(),
                                      'wall_seconds': elapsed, 'exit_code': code,
                                      'resources': {'user_cpu_seconds': usage.ru_utime, 'system_cpu_seconds': usage.ru_stime,
                                                    'max_rss_kib': usage.ru_maxrss, 'physical_read_bytes': usage.ru_inblock * 512,
                                                    'physical_write_bytes': usage.ru_oublock * 512},
                                      'command': [str(v) for v in command]}
            atomic_json(report_path, report)
        print(f'[{utc_now()}] END {name} seconds={elapsed:.3f} exit_code={code}', flush=True)
        if code:
            raise RuntimeError(f'{name} failed; inspect logs/{name}.log')

    try:
        window_config = output / 'work/shared/windows.tsv'
        window_config.write_text('')
        scan_command = [ROOT / 'bin/scan_shared', args.raw_dir / 'events.csv',
                        window_config, output / 'work/shared', args.scan_threads]
        if fd_numbers:
            scan_command += ['--cache-fds', ','.join(map(str, fd_numbers))]
        if event_cache_fd is not None:
            scan_command += ['--event-cache-fd', event_cache_fd]
        with ThreadPoolExecutor(max_workers=1) as preparer:
            prepared_scores = preparer.submit(stage, 'scores_and_seeds',
                [ROOT / 'bin/rhg_prepare', args.raw_dir, output / 'work/shared', output / 'rhg',
                 args.threshold, args.file_seed_min_score, args.netflow_seed_min_score])
            try:
                stage('shared_event_scan', scan_command, inherited=inherited_fds)
                scan_info = json.loads((output / 'work/shared/scan_report.json').read_text())
                with lock:
                    report['shared_scan'] = scan_info
                stage('cre_numeric', [ROOT / 'bin/cre_native_v2', '--prepare-only', '--events', args.raw_dir / 'events.csv',
                              '--shared-work', output / 'work/shared', '--out-dir', output / 'prepared',
                              '--threads', args.cre_threads, '--output-mode', args.output_mode,
                              '--output-buffer-bytes', args.output_buffer_bytes], inherited_fds, bool(inherited_fds), True)
                prepared_scores.result()
            except BaseException:
                terminate_active()
                raise
        rhg_command = [args.rhg_python, ROOT / 'src/rhg_v2.py', '--raw-dir', args.raw_dir,
                       '--out-dir', output / 'rhg', '--work-dir', output / 'work/shared',
                       '--candidate-workers', args.candidate_workers,
                       '--window-minutes', args.window_minutes, '--threshold', args.threshold,
                       '--file-seed-min-score', args.file_seed_min_score,
                       '--netflow-seed-min-score', args.netflow_seed_min_score,
                       '--risk-bounds', args.risk_bounds]
        stage('rhg_structure', rhg_command)
        parallel_start = time.perf_counter()
        writer_command = [ROOT / 'bin/cre_native_v2', '--write-prepared',
                          '--events', args.raw_dir / 'events.csv', '--shared-work', output / 'work/shared',
                          '--selected-cre-bits', output / 'rhg/selected_cre_ids.bits',
                          '--out-dir', output / 'prepared', '--threads', args.cre_threads,
                          '--output-mode', args.output_mode, '--output-buffer-bytes', args.output_buffer_bytes]
        writer_fds = (event_cache_fd,) if event_cache_fd is not None else ()
        with ThreadPoolExecutor(max_workers=2) as executor:
            jobs = [
                executor.submit(stage, 'relationships_csv', writer_command, writer_fds, bool(writer_fds)),
                executor.submit(stage, 'nodes_csv', [sys.executable, ROOT / 'src/nodes_v2.py',
                                '--raw-dir', args.raw_dir, '--heatmap-node-ids', output / 'rhg/node_ids.bin',
                                '--out-dir', output / 'prepared', '--threads', args.node_threads,
                                '--risk-bounds', args.risk_bounds,
                                '--output-mode', args.output_mode, '--output-buffer-bytes', args.output_buffer_bytes]),
            ]
            try:
                for job in as_completed(jobs):
                    job.result()
            except BaseException:
                terminate_active()
                raise
        report['final_csv_parallel_wall_seconds'] = time.perf_counter() - parallel_start
        report['csv_closed_wall_seconds'] = time.perf_counter() - started
        sync_start = time.perf_counter()
        csv_files = sorted((output / 'prepared').glob('*.csv')) + sorted((output / 'rhg').glob('*.csv'))
        binary_files = sorted((output / 'rhg').rglob('*.bin')) + sorted((output / 'rhg').glob('*.bits'))
        rhg_manifests = sorted((output / 'rhg').rglob('*.json')) + sorted((output / 'rhg').glob('*.tsv')) + [output / 'rhg/seed_ids.txt']
        for path in csv_files + binary_files + rhg_manifests:
            if not args.no_fsync:
                with path.open('rb') as f:
                    os.fsync(f.fileno())
        report.update(status='completed', finished_utc=utc_now(),
                      preprocessing_wall_seconds=time.perf_counter() - started,
                      output_sync_seconds=time.perf_counter() - sync_start,
                      fsync_outputs=not args.no_fsync,
                      csv_files=len(csv_files), csv_bytes=sum(p.stat().st_size for p in csv_files),
                      prepared_csv_files=len(list((output / 'prepared').glob('*.csv'))),
                      rhg_binary_files=len(binary_files), rhg_binary_bytes=sum(path.stat().st_size for path in binary_files),
                      neo4j_import_performed=False)
        for path, before in zip(sources, inputs):
            after = path.stat()
            if after.st_size != before['bytes'] or after.st_mtime_ns != before['mtime_ns']:
                raise RuntimeError(f'Source changed while processing: {path}')
    except BaseException as error:
        terminate_active()
        report.update(status='failed', finished_utc=utc_now(), elapsed_seconds=time.perf_counter() - started, error=repr(error))
        report['memory_observations'] = memory_observations
        atomic_json(report_path, report)
        raise
    finally:
        close_parent_cache()
        monitor_stop.set()
        monitor.join()
        report['memory_observations'] = memory_observations
    atomic_json(report_path, report)
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()
