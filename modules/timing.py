"""
GUARDIAN -- timing of long steps (version 19).

step(name) logs, for one step: wall time, CPU time, resident memory before and after, and the number and total duration of
garbage-collector runs during it, one line per step on stderr (the cycle log). Added to find the cause of the 1 h 56 min
flaws.cloud export in the first v18 cycle: wall time far above CPU time points to waiting (disk, swap); CPU time dominated by
garbage collection points to the collector.

Wall time here comes from two clocks. The monotonic clock (time.perf_counter) does not advance while the whole virtual
machine is paused, for example while the host laptop sleeps, but the wall clock (time.time) jumps forward on resume. A
"paused" figure well above zero therefore means the machine was not running during the step. That, not the code, explains
the v18 slowdown: the export re-ran in 35 s, and the guest's own clocks show at least 86 minutes of that day missing.
"""

import gc
import os
import sys
import time
from contextlib import contextmanager

PAUSE_WARN_SECONDS = 5.0
_gc = {"runs": 0, "seconds": 0.0, "gen2": 0, "_start": 0.0}


def _gc_callback(phase, info):
    if phase == "start":
        _gc["_start"] = time.perf_counter()
    else:
        _gc["runs"] += 1
        _gc["seconds"] += time.perf_counter() - _gc["_start"]
        if info.get("generation") == 2:
            _gc["gen2"] += 1


if _gc_callback not in gc.callbacks:
    gc.callbacks.append(_gc_callback)


def rss_mb() -> float:
    """Resident memory of this process in MB (Linux /proc); 0 where unavailable."""
    try:
        with open("/proc/self/status", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        pass
    return 0.0


def gc_snapshot() -> dict:
    return {"runs": _gc["runs"], "seconds": _gc["seconds"], "gen2": _gc["gen2"]}


@contextmanager
def step(name: str, out=None):
    out = out or sys.stderr
    g0, w0, c0, m0, t0 = gc_snapshot(), time.perf_counter(), time.process_time(), rss_mb(), time.time()
    tracked0 = len(gc.get_objects())
    try:
        yield
    finally:
        g1 = gc_snapshot()
        running, clock = time.perf_counter() - w0, time.time() - t0
        paused = clock - running
        print(f"[timing] {name}: wall {running:.1f}s, cpu {time.process_time() - c0:.1f}s, "
              f"wall clock {clock:.1f}s{f' (machine paused {paused:.0f}s)' if paused > PAUSE_WARN_SECONDS else ''}, "
              f"gc {g1['runs'] - g0['runs']} runs ({g1['gen2'] - g0['gen2']} full) {g1['seconds'] - g0['seconds']:.1f}s, "
              f"rss {m0:.0f}->{rss_mb():.0f} MB, tracked objects {tracked0:,}, pid {os.getpid()}", file=out, flush=True)


BENCHMARK_ROUNDS = 6_000_000      # about 0.65 s per repeat on the author's VM
BENCHMARK_REPEATS = 5
BENCHMARK_SLOWER_WARN = 1.3       # end-of-cycle median this many times the start median: the machine slowed down


def _workload(rounds: int) -> str:
    import hashlib
    digest, table = hashlib.sha256(), {}
    for i in range(rounds):
        key = f"event-{i % 5000}"
        table[key] = table.get(key, 0) + i
        if i % 64 == 0:
            digest.update(key.encode())
    digest.update(str(sorted(table.items())[:10]).encode())
    return digest.hexdigest()[:16]


def cpu_benchmark(rounds: int = BENCHMARK_ROUNDS, repeats: int = BENCHMARK_REPEATS) -> dict:
    """A fixed, deterministic CPU workload (hashing and dictionary work, like the export loop), timed `repeats` times.

    Version 20. In the second v19 cycle every CPU-bound step ran 1.5 to 2.8 times slower than in the first with the same
    work done, and the cause could only be inferred afterwards. The cycle times this at its start and end and keeps the
    figures in cycle_results.json. The first v20 version ran 400,000 rounds once (0.04 to 0.07 s), which was too short to
    mean anything; this one runs about 3 s in all and reports the median with the spread, so one noisy repeat cannot
    decide the result. The digest proves every repeat did the same work.
    """
    from statistics import median
    times, cpu, digests = [], [], set()
    for _ in range(max(1, repeats)):
        w0, c0 = time.perf_counter(), time.process_time()
        digests.add(_workload(rounds))
        times.append(time.perf_counter() - w0)
        cpu.append(time.process_time() - c0)
    return {"seconds": round(median(times), 3), "cpu_seconds": round(median(cpu), 3),
            "min_seconds": round(min(times), 3), "max_seconds": round(max(times), 3),
            "spread": round(max(times) / min(times), 2) if min(times) else None,
            "rounds": rounds, "repeats": len(times), "digest": digests.pop() if len(digests) == 1 else "MISMATCH"}
