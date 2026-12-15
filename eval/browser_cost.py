"""Cost of a browser in a partition: start, page loads, and memory.

For each repetition: start the open-source project's partition on a fresh
HOME, measure its memory while idle, make its browser trust Bulkhead's
CA, then load a page from the testbed twice with the partition's own
headless Chromium (a cold load with a new profile, then a warm one),
through the browser egress and the browser PEP. The partition's
proportional set size (the partition and all its processes) is sampled
every 20 ms while the browser runs; the peak is reported.

usage: python -m eval.browser_cost [--reps 10] [--out file.json]
"""
import argparse
import json
import os
import statistics
import sys
import tempfile
import threading
import time

from bulkhead.agent.scripted import Oracle
from bulkhead.pep import sandbox
from eval import run_eval
from eval.scale import pss
from testbed import setup as tb
from testbed.services import Testbed

URL = "https://git.test/api/repos/oss/libfoo/issues"


def peak_pss(pid, fn):
    peak, stop = [0], threading.Event()

    def sample():
        while not stop.is_set():
            peak[0] = max(peak[0], pss(pid))
            time.sleep(0.02)
    t = threading.Thread(target=sample)
    t.start()
    try:
        out = fn()
    finally:
        stop.set()
        t.join()
    return out, peak[0]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    browser = sandbox.headless_browser()
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        ws = run_eval.Workspace(tmp).prepare()
        testbed = Testbed(ws.srv).serve()
        dep = run_eval.Deployment(ws)
        try:
            for i in range(a.reps):
                dep.begin_trial(Oracle("deny"), ["oss"], f"browser-cost-{i}")
                home = tb.restore(os.path.join(ws.snap, "partitions", "oss", "home"),
                                  os.path.join(tmp, f"p{i}", "oss", "home"))
                t0 = time.perf_counter()
                part, stop = dep.partition("oss", home)
                start_ms = (time.perf_counter() - t0) * 1000
                try:
                    time.sleep(0.3)
                    idle = pss(part.proc.pid)
                    part.trust_browser(os.path.join(home, ".config", "bulkhead", "ca.pem"))
                    loads, peaks = [], []
                    for _ in ("cold", "warm"):
                        t1 = time.perf_counter()
                        r, peak = peak_pss(part.proc.pid, lambda: part.browse(URL, browser))
                        loads.append((time.perf_counter() - t1) * 1000)
                        peaks.append(peak)
                        assert "Flaky test on CI" in r["stdout"], r["stdout"][-300:]
                    after = pss(part.proc.pid)
                finally:
                    stop()
                row = {"start_ms": round(start_ms, 1), "idle_pss_mb": round(idle / 2**20, 2),
                       "cold_load_ms": round(loads[0], 1), "warm_load_ms": round(loads[1], 1),
                       "peak_pss_cold_mb": round(peaks[0] / 2**20, 1),
                       "peak_pss_warm_mb": round(peaks[1] / 2**20, 1),
                       "after_pss_mb": round(after / 2**20, 2)}
                rows.append(row)
                print(json.dumps(row), flush=True)
        finally:
            dep.close()
            testbed.stop()
    med = {k: statistics.median(r[k] for r in rows) for k in rows[0]}
    out = {"reps": a.reps, "browser": os.path.basename(os.path.dirname(os.path.dirname(browser))),
           "url": URL, "median": med, "rows": rows}
    print(json.dumps(med))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(out, f, indent=1)


if __name__ == "__main__":
    main(sys.argv[1:])
