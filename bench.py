"""Usage: python3 bench.py <program> <runs> <n> [<n> ...]

For each n and run, calls `<program> setup|prove|verify <n> <folder>` as three
separate processes and records the wall time and peak memory of each one.
"""
import csv
import os
import platform
import sys
import tempfile
import time
from pathlib import Path

program, runs, *sizes = sys.argv[1:]
Path("bench-results").mkdir(exist_ok=True)
output = f"bench-results/{Path(program).name}-{time.strftime('%Y%m%d-%H%M%S')}.csv"
# The operating system reports peak memory in kilobytes on Linux, bytes on macOS.
memory_unit = 1024 if platform.system() == "Linux" else 1

with open(output, "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow(["n", "run", "phase", "time_ns", "peak_memory_bytes"])
    for n in sizes:
        for run in range(1, int(runs) + 1):
            # A fresh directory for the keys and proofs of this run.
            with tempfile.TemporaryDirectory(dir="bench-results") as folder:
                for phase in ["setup", "prove", "verify"]:
                    print(f"N={n}, run {run}/{runs}: {phase}", flush=True)
                    start = time.perf_counter_ns()
                    pid = os.posix_spawn(program, [program, phase, n, folder], os.environ)
                    # wait4 waits for the process to end and returns its resource usage.
                    _, status, usage = os.wait4(pid, 0)
                    elapsed = time.perf_counter_ns() - start
                    if status != 0:
                        sys.exit(f"{phase} failed for N={n}")
                    writer.writerow([n, run, phase, elapsed, usage.ru_maxrss * memory_unit])

print(f"Results written to {output}")
