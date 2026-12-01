#!/usr/bin/env python3
"""Build all V2 native helpers, including changes to the shared binary ABI."""
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parent
headers = list((ROOT / 'src').glob('*.h'))
newest_header = max((p.stat().st_mtime_ns for p in headers), default=0)
(ROOT / 'bin').mkdir(exist_ok=True)
for source in sorted((ROOT / 'src').glob('*.cpp')):
    binary = ROOT / 'bin' / source.stem
    if binary.exists() and binary.stat().st_mtime_ns >= max(source.stat().st_mtime_ns, newest_header):
        print('Current:', binary.name, flush=True)
        continue
    command = ['g++', '-O3', '-DNDEBUG', '-march=native', '-std=c++17', '-fopenmp', '-pthread', str(source), '-o', str(binary)]
    start = time.perf_counter()
    subprocess.run(command, check=True)
    print('Built:', binary.name, 'seconds', round(time.perf_counter() - start, 3), flush=True)
