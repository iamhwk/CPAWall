"""Compile time of a manifest with and without the '**' expansion of the
channel-consistency check, as the policy grows.

Each manifest has N policy entries and N/2 tool-server grants over distinct
repository patterns, drawn from wildcard shapes like those of the
analyzer evaluation (two of seven shapes contain '**').

usage: python -m eval.analyzer_cost [--out file.json]
"""
import argparse, json, os, random, statistics, sys, time

from bulkhead.policy import compiler as C
from bulkhead.policy.ontology import Ontology
from bulkhead.policy.schema import parse_manifest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def pattern_space(A, B):
    """Distinct patterns pat() can produce with A organizations and B repositories."""
    return 2 * A * B + 6 * A + B + 4


def manifest(n, rng):
    ops = ["read", "push", "comment"]
    dec = ["deny", "ask", "allow"]
    # n policy entries and n // 2 grants need n + n // 2 distinct patterns. With 8
    # organizations and 16 repositories pat() has only pattern_space(8, 16) = 324,
    # so from 224 entries on the loop below never ended (the "did not finish" at
    # 256). Widen the repository range only when needed: up to 208 entries the
    # manifests, and the measurements, are the same as before.
    B = 16
    while pattern_space(8, B) < n + n // 2:
        B *= 2
    def pat(i):
        a, b = rng.randrange(8), rng.randrange(B)
        return rng.choice([f"org{a}/r{b}", f"org{a}/*", f"*/r{b}", f"org{a}/**",
                           f"org{a}/r{b}/**", f"*/*/s{b % 4}", f"org{a}/r{b % 4}*"])
    pats, seen = [], set()
    while len(pats) < n + n // 2:
        q = f"repo://git.test/{pat(len(pats))}"
        if q not in seen:
            seen.add(q); pats.append(q)
    policy = {p: {o: rng.choice(dec) for o in rng.sample(ops, 2)} for p in pats[:n]}
    grants = [{"server": "github", "resource": p, "ops": {o: rng.choice(dec) for o in ops}}
              for p in pats[n:]]
    return {"project": "cost", "policy": policy, "grants": {"mcp": grants}}


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--out"); ap.add_argument("--reps", type=int, default=5)
    a = ap.parse_args(argv)
    onto = Ontology.load(os.path.join(ROOT, "testbed", "ontology.yaml"))
    rows = []
    for n in (8, 16, 32, 64, 128, 256):
        data = manifest(n, random.Random(n))
        row = {"policy_entries": n, "grants": n // 2}
        for depth in (0, 2):
            C.EXPAND_DEPTH = depth
            ts = []
            for _ in range(a.reps):
                t0 = time.perf_counter()
                comp = C.compile_manifest(parse_manifest(data, "cost"), onto)
                ts.append(time.perf_counter() - t0)
            row[f"depth{depth}_ms"] = round(statistics.median(ts) * 1000, 1)
            row[f"depth{depth}_witnesses"] = len(C.witnesses(comp, onto))
        rows.append(row); print(json.dumps(row), flush=True)
    C.EXPAND_DEPTH = 2
    if a.out:
        json.dump(rows, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1:])
