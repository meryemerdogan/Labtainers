#!/usr/bin/env python3
"""
Processing cost of the monitor and the detectors, for the technical report:

    python3 labs/slow-scan/tests/overhead.py

Input: the 20 recorded runs in tests/evaluation, and a synthetic fast scan of
9999 closed ports at 150 connections per second, the load of the manual's fast
scan. For each component it prints the CPU time per connection attempt, the
attempts it can process per second, and the peak memory of its state.

The detectors are measured with parsing. The monitor is measured from the
decoded packet to the log line, so the capture itself (scapy or tcpdump) is not
included. CPU times depend on the machine: compare the orders of magnitude.
"""
import csv
import os
import platform
import statistics
import sys
import time
import tracemalloc

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, 'evaluation')
sys.path.insert(0, os.path.join(HERE, '..', 'victim', '_system', 'usr', 'bin'))
import detector  # type: ignore  # noqa: E402
import monitor  # type: ignore  # noqa: E402
import trw_detector  # type: ignore  # noqa: E402

ATTACKER, VICTIM = '172.20.0.10', '172.20.0.30'
THRESHOLD = 12
REPEATS = 3  # the median is printed; repetitions differ by about 1%
FAST_PORTS, FAST_RATE = 9999, 150


def recorded():
    """The log lines of every recorded run."""
    with open(os.path.join(DATA, 'runs.csv'), newline='') as f:
        names = [row['run'] for row in csv.DictReader(f)]
    logs = []
    for name in names:
        with open(os.path.join(DATA, name + '.conn'), encoding='utf-8') as f:
            logs.append(f.read().splitlines())
    return logs


def fast_scan():
    start = detector.parse_ts('2026-12-22T12:00:00')
    return [['%s src=%s sport=%d dst=%s dport=%d result=FAIL'
             % (detector.fmt_ts(start + i // FAST_RATE), ATTACKER, 20000 + i, VICTIM, i + 1)
             for i in range(FAST_PORTS)]]


def packets(lines):
    """The SYN and the victim's answer behind each log line."""
    result = []
    for e in map(detector.parse_line, lines):
        result.append((e.t, e.src, e.sport, e.dst, e.dport, monitor.SYN))
        if e.result != 'TIMEOUT':
            flags = monitor.ACK | (monitor.SYN if e.result == 'OK' else monitor.RST)
            result.append((e.t, e.dst, e.dport, e.src, e.sport, flags))
    return result


def run_detector(mode):
    def run(lines):
        state = detector.new_state(mode, threshold=THRESHOLD)
        for line in lines:
            detector.update(state, detector.parse_line(line))
        return state
    return run


def run_trw(lines):
    state = trw_detector.State()
    for line in lines:
        trw_detector.update(state, detector.parse_line(line))
    return state


def run_monitor(pkts):
    tracker = monitor.ConnTracker(VICTIM)
    for p in pkts:
        tracker.packet(*p)
    return tracker


def measure(run, inputs, attempts):
    """Median CPU seconds per attempt, and the largest peak memory over the inputs."""
    times = []
    for _ in range(REPEATS):
        start = time.process_time()
        for data in inputs:
            run(data)
        times.append(time.process_time() - start)
    peak = 0
    for data in inputs:
        tracemalloc.start()
        state = run(data)
        peak = max(peak, tracemalloc.get_traced_memory()[1])
        tracemalloc.stop()
        del state
    return statistics.median(times) / attempts, peak


def main():
    print('Python %s on %s %s, median of %d repetitions' % (
        platform.python_version(), platform.system(), platform.machine(), REPEATS))
    for title, logs in (('recorded runs', recorded()), ('fast scan of %d ports' % FAST_PORTS, fast_scan())):
        attempts = sum(map(len, logs))
        print('\n%s: %d attempts' % (title, attempts))
        for name, run, inputs in (('monitor', run_monitor, [packets(log) for log in logs]),
                                  ('baseline', run_detector('baseline'), logs),
                                  ('proposed', run_detector('proposed'), logs),
                                  ('trw', run_trw, logs)):
            seconds, peak = measure(run, inputs, attempts)
            print('%-9s %8.1f us per attempt %8.0f attempts/s  peak memory %7.0f KiB  CPU at %d/s: %.2f%%' % (
                name, 1e6 * seconds, 1 / seconds, peak / 1024, FAST_RATE, 100 * seconds * FAST_RATE))


if __name__ == '__main__':
    main()
