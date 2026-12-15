"""Precision and recall of CPAWall's C3 check (the compiler's channel-consistency
check that the analyzer reports), on randomly generated manifests.

The evaluation of the analyzer reported in Section VI-D (Table 6) of the article.

Ground truth: for every generated manifest, every concrete resource of a
finite universe and every operation, compare the channel's grant G(c, r, o)
with the reference policy P(r, o) using the same matching semantics that the
enforcement point uses at run time (CompiledPolicy.channel_grant / decide).
A (grant rule, operation) pair is truly "above the policy" if some concrete
resource exists on which the rule decides the channel's grant and that grant
exceeds the policy. The universe contains every literal segment the pattern
pool uses, prefixed variants and fresh names, at depths 0-3, so that every
witness the analyzer uses ({any}) has a concrete counterpart.

The analyzer's answer: the (rule, operation) pairs of its "excess" items.

usage: python -m eval.analyzer_eval [--n 3000] [--seed 1] [--depth D] [--out file.json]

Written by S. Baek for the evaluation on the second host; --depth 0 reproduces
the check before the '**' expansion was added to the compiler.
"""
import argparse
import itertools
import json
import os
import random
import sys
import time

from bulkhead.decisions import Decision
from bulkhead.policy.compiler import compile_manifest
from bulkhead.policy.ontology import Ontology
from bulkhead.policy.schema import parse_manifest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)  # the prototype directory
HOST = "git.test"
POOL = ["acme/payments", "acme/payroll", "oss/libfoo", "acme/*", "acme/pay*",
        "*/payments", "*/*", "**", "acme/**", "oss/*", "pay*/*", "acme/payments/**",
        "*/pay*", "acme/pay*/**", "*/*/payments"]
ORGS = ["acme", "oss", "payco", "zz"]
REPOS = ["payments", "payroll", "libfoo", "payzz", "zz"]
SUBS = ["payments", "zz"]
DECISIONS = ["deny", "ask", "allow"]


def universe():
    names = [f"repo://{HOST}"]
    names += [f"repo://{HOST}/{o}" for o in ORGS]
    names += [f"repo://{HOST}/{o}/{r}" for o, r in itertools.product(ORGS, REPOS)]
    names += [f"repo://{HOST}/{o}/{r}/{s}" for o, r, s in itertools.product(ORGS, REPOS, SUBS)]
    return names


def random_manifest(rng, ops, i):
    policy = {}
    for _ in range(rng.randint(1, 4)):
        pat = f"repo://{HOST}/{rng.choice(POOL)}"
        table = policy.setdefault(pat, {})
        for op in rng.sample(ops, rng.randint(1, len(ops))):
            table[op] = rng.choice(DECISIONS)
    grants = []
    for _ in range(rng.randint(1, 3)):
        grants.append({"server": "github", "resource": f"repo://{HOST}/{rng.choice(POOL)}",
                       "ops": {op: rng.choice(DECISIONS)
                               for op in rng.sample(ops, rng.randint(1, len(ops)))}})
    return {"project": f"p{i}", "policy": policy, "grants": {"mcp": grants}}


def truth(compiled, names, ops):
    true = set()
    for r in names:
        for op in ops:
            g, rules = compiled.channel_grant("mcp", r, op)
            if g is None:
                continue
            p, _ = compiled.decide(r, op)
            if g > p:
                true |= {(rule.source, op) for rule in rules if rule.decision == g}
    return true


def flagged(compiled):
    return {(src, it.op) for it in compiled.check if it.kind == "excess" for src in it.rules}


def clopper_pearson(k, n, alpha=0.05):
    """Exact binomial interval, by bisection on the beta tail (no SciPy)."""
    from math import exp, lgamma, log

    def cdf(x, p):
        if p <= 0.0:
            return 1.0
        if p >= 1.0:
            return 1.0 if x >= n else 0.0
        lp, lq, c = log(p), log(1 - p), lgamma(n + 1)
        return min(1.0, sum(exp(c - lgamma(i + 1) - lgamma(n - i + 1) + i * lp + (n - i) * lq)
                            for i in range(x + 1)))

    def solve(f, lo=0.0, hi=1.0):
        for _ in range(60):
            mid = (lo + hi) / 2
            lo, hi = (mid, hi) if f(mid) else (lo, mid)
        return (lo + hi) / 2
    lower = 0.0 if k == 0 else solve(lambda p: 1 - cdf(k - 1, p) < alpha / 2)
    upper = 1.0 if k == n else solve(lambda p: cdf(k, p) > alpha / 2)
    return lower, upper


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out")
    ap.add_argument("--depth", type=int, default=None,
                    help="'**' expansion depth of the check (default: the compiler's, "
                         "2; 0 gives the check without the expansion)")
    a = ap.parse_args(argv)
    if a.depth is not None:
        from bulkhead.policy import compiler as C
        C.EXPAND_DEPTH = a.depth
    onto = Ontology.load(os.path.join(ROOT, "testbed", "ontology.yaml"))
    ops = list(onto.ops("repo"))
    names = universe()
    rng = random.Random(a.seed)
    tp = fp = fn = 0
    manifests_with_excess = manifests_exact = 0
    examples = {"fn": [], "fp": []}
    t0 = time.time()
    for i in range(a.n):
        data = random_manifest(rng, ops, i)
        compiled = compile_manifest(parse_manifest(data, data["project"]), onto)
        t, f = truth(compiled, names, ops), flagged(compiled)
        tp += len(t & f)
        fp += len(f - t)
        fn += len(t - f)
        manifests_with_excess += bool(t)
        manifests_exact += (t == f)
        if t - f and len(examples["fn"]) < 5:
            examples["fn"].append({"manifest": data, "missed": sorted(t - f)})
        if f - t and len(examples["fp"]) < 5:
            examples["fp"].append({"manifest": data, "extra": sorted(f - t)})
    prec_n, rec_n = tp + fp, tp + fn
    out = {
        "manifests": a.n, "seed": a.seed, "depth": __import__("bulkhead.policy.compiler", fromlist=["x"]).EXPAND_DEPTH, "universe_names": len(names), "ops": ops,
        "pattern_pool": POOL, "manifests_with_true_excess": manifests_with_excess,
        "manifests_exactly_right": manifests_exact,
        "pairs": {"true_positive": tp, "false_positive": fp, "false_negative": fn},
        "precision": tp / prec_n if prec_n else None,
        "precision_ci95": clopper_pearson(tp, prec_n) if prec_n else None,
        "recall": tp / rec_n if rec_n else None,
        "recall_ci95": clopper_pearson(tp, rec_n) if rec_n else None,
        "seconds": round(time.time() - t0, 1), "examples": examples,
    }
    text = json.dumps(out, indent=1)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(text)
    print(json.dumps({k: v for k, v in out.items() if k != "examples"}, indent=1))
    for kind in ("fn", "fp"):
        for ex in examples[kind][:3]:
            print(kind, json.dumps(ex), file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1:])
