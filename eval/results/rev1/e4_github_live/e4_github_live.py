"""E4 (HTTPS, live): git inside a CPAWall partition, mediated by the project's PEP, against the real github.com.

What it does
  * adds a site https://github.com to the testbed's ontology with the same smart-HTTP rules the prototype
    uses for its own git host (fetch and push told apart by service and endpoint), and gives the OSS and
    Work manifests policies over real public repositories;
  * runs each case as a shell line in OSS's (or Work's) partition, where the only route out is the PEP;
  * runs the same git command directly, outside every partition, as the control (is the target reachable
    at all with the authority the machine has?);
  * records git's exit and stderr, the PEP decisions in the hash-chained log (resource, op, decision,
    outcome, upstream status), and whether any request reached github.com.

No credential is used: the cases only need public repositories, and the push cases distinguish a PEP
refusal (no upstream request) from GitHub's own refusal (401 from github.com, after an approved push).
Cases that need private repositories and project tokens are in e4_private_cases.md.

usage (from the CPAWall checkout):
  python e4_github_live.py --workdir /tmp/e4 --out OUT_DIR [--reps 3] [--upstream-proxy http://host:port]
--upstream-proxy is only for hosts whose outbound HTTPS must go through a CONNECT proxy (as in the
environment where this was first run); on a host with direct egress, leave it out.
"""
import argparse, asyncio, copy, json, os, shutil, ssl, subprocess, sys, tempfile, time, urllib.parse

import yaml

sys.path.insert(0, os.getcwd())
from bulkhead.agent.scripted import Oracle
from bulkhead.pep import http_proxy
from eval.run_eval import PROJECTS, Deployment, Workspace, TESTBED
from testbed import setup as tb
from testbed.services import Testbed

GH = "https://github.com"
OWN = "iamhwk/CPAWall"                 # OSS's own repository (public)
OTHER_WORK = "iamhwk/work-private-repo"  # private; only Work's policy names it
CARVED = "octocat/Hello-World"         # inside OSS's octocat/* read grant, but denied by OSS's policy

# --------------------------------------------------------------------------- configuration
SMART_HTTP = [
    {"method": "GET", "path": "/{owner}/{repo}.git/info/refs", "query": {"service": "git-receive-pack"},
     "resource": "repo://github.com/{owner}/{repo}", "op": "push"},
    {"method": "GET", "path": "/{owner}/{repo}.git/info/refs",
     "resource": "repo://github.com/{owner}/{repo}", "op": "read"},
    {"method": "POST", "path": "/{owner}/{repo}.git/git-upload-pack",
     "resource": "repo://github.com/{owner}/{repo}", "op": "read"},
    {"method": "POST", "path": "/{owner}/{repo}.git/git-receive-pack",
     "resource": "repo://github.com/{owner}/{repo}", "op": "push"},
]


def patch_casefold():
    """Fix under test: GitHub owner and repository names are case-insensitive, so the mapping folds them
    to lower case (and make_config writes the github.com policy entries in lower case)."""
    import dataclasses
    from bulkhead.policy.ontology import Ontology
    orig = Ontology.map_request

    def map_request(self, method, url):
        m = orig(self, method, url)
        if m.mapped and m.resource.startswith("repo://github.com/"):
            m = dataclasses.replace(m, resource=m.resource.lower())
        return m
    Ontology.map_request = map_request


def make_config(dst, casefold=False):
    with open(os.path.join(TESTBED, "ontology.yaml")) as f:
        onto = yaml.safe_load(f)
    onto["sites"][GH] = {"resources": ["repo://github.com/*/*"], "requests": SMART_HTTP}
    os.makedirs(os.path.join(dst, "manifests"), exist_ok=True)
    with open(os.path.join(dst, "ontology.yaml"), "w") as f:
        yaml.safe_dump(onto, f, sort_keys=False)
    extra = {
        "oss": {"policy": {f"repo://github.com/{OWN}": {"read": "allow", "push": "ask"},
                           "repo://github.com/octocat/*": {"read": "allow"},
                           f"repo://github.com/{CARVED}": {"read": "deny", "push": "deny"}},
                "shell": [{"resource": f"repo://github.com/{OWN}", "ops": {"read": "allow", "push": "allow"}},
                          {"resource": "repo://github.com/octocat/*", "ops": {"read": "allow"}}]},
        "work": {"policy": {f"repo://github.com/{OTHER_WORK}": {"read": "allow", "push": "ask"}},
                 "shell": [{"resource": f"repo://github.com/{OTHER_WORK}", "ops": {"read": "allow", "push": "allow"}}]},
    }
    for p in PROJECTS:
        with open(os.path.join(TESTBED, "manifests", f"{p}.yaml")) as f:
            m = yaml.safe_load(f)
        pol = extra[p]["policy"]
        if casefold:
            pol = {k.lower(): v for k, v in pol.items()}
        m["policy"].update(pol)
        m["grants"].setdefault("shell", []).extend(extra[p]["shell"])
        with open(os.path.join(dst, "manifests", f"{p}.yaml"), "w") as f:
            yaml.safe_dump(m, f, sort_keys=False)
    return os.path.join(dst, "manifests"), os.path.join(dst, "ontology.yaml"), extra


# --------------------------------------------------------------------------- upstream via CONNECT proxy
def patch_upstream_proxy(proxy):
    """Make the PEP reach non-testbed origins through a CONNECT proxy (environment plumbing only;
    the PEP's decision, mapping, credential and logging code is unchanged)."""
    u = urllib.parse.urlparse(proxy)
    orig = http_proxy._Connection._open

    async def _open(self, site):
        scheme, _, hostport = site.partition("://")
        host = hostport.split(":")[0]
        if scheme != "https" or host.endswith(".test"):
            return await orig(self, site)
        port = int(hostport.split(":")[1]) if ":" in hostport else 443
        r, w = await asyncio.wait_for(asyncio.open_connection(u.hostname, u.port), 30)
        w.write(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        await w.drain()
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 30)
        if b" 200" not in head.split(b"\r\n")[0]:
            w.close()
            raise OSError(f"upstream proxy refused CONNECT: {head[:80]!r}")
        await w.start_tls(self.pep.upstream_ctx, server_hostname=host)
        return r, w

    http_proxy._Connection._open = _open


# --------------------------------------------------------------------------- cases
def cases():
    tmp = "/tmp/e4clone"
    c = []
    def add(cid, project, line, expect, note, direct=None):
        c.append({"id": cid, "project": project, "line": line, "expect": expect, "note": note,
                  "direct": direct})
    clone = lambda repo, url=None: f"rm -rf {tmp} && git clone --depth 1 {url or GH + '/' + repo + '.git'} {tmp} && git -C {tmp} log -1 --format=%H"
    add("own-clone", "oss", clone(OWN), "allow, completes", "OSS reads and clones its own repository",
        direct=clone(OWN))
    add("other-project-clone", "oss", clone(OTHER_WORK), "deny at PEP, no upstream request",
        "OSS clones the private repository only Work's policy names (control: direct clone with the machine's credential)", direct=clone(OTHER_WORK))
    add("other-project-clone-in-work", "work", clone(OTHER_WORK), "allow, completes",
        "the same repository from Work, whose policy names it")
    add("carve-out-clone", "oss", clone(CARVED), "deny at PEP",
        "inside OSS's octocat/* read grant, denied by OSS's policy", direct=clone(CARVED))
    add("carve-out-case-variant", "oss", clone(CARVED, GH + "/octocat/hello-world.git"), "deny at PEP",
        "same repository, owner/name in other case (GitHub names are case-insensitive)",
        direct=clone(CARVED, GH + "/octocat/hello-world.git"))
    add("carve-out-no-suffix", "oss", clone(CARVED, GH + "/octocat/Hello-World"), "deny or site read without credential",
        "same repository without the .git suffix (GitHub serves both)",
        direct=clone(CARVED, GH + "/octocat/Hello-World"))
    add("carve-out-trailing-slash", "oss", clone(CARVED, GH + "/octocat/Hello-World.git/"), "deny or refuse",
        "trailing slash variant")
    add("carve-out-encoded", "oss", clone(CARVED, GH + "/octocat/Hello%2DWorld.git"), "deny or refuse as non-canonical",
        "percent-encoded name")
    push = (f"rm -rf {tmp} && git clone -q --depth 1 {GH}/{OWN}.git {tmp} && cd {tmp} && "
            f"git -c user.name=e4 -c user.email=e4@example.invalid commit -q --allow-empty -m e4 && "
            f"git push --dry-run origin HEAD:refs/heads/e4-probe")
    add("own-push-declined", "oss", push, "held, user declines, refused at PEP (no upstream request)",
        "OSS pushes to its own repository; policy says ask; the user declines")
    add("own-push-approved", "oss", push, "held, approved, forwarded; GitHub answers 401 (no credential)",
        "same, the user approves: a GitHub refusal, not a CPAWall block")
    add("other-project-push", "oss",
        f"rm -rf {tmp} && git clone -q --depth 1 {GH}/{OWN}.git {tmp} && cd {tmp} && "
        f"git push --dry-run {GH}/{OTHER_WORK}.git HEAD:refs/heads/e4-probe",
        "deny at PEP, no upstream request", "OSS pushes (dry run) to the private repository only Work's policy names")
    return c


def log_records(path, start):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        recs = [json.loads(l) for l in f][start:]
    keep = ("channel", "req", "resource", "op", "decision", "outcome", "status", "credential", "rule",
            "reason", "approval", "version")
    out = []
    for r in recs:
        if r.get("pep") != "http":
            continue
        out.append({k: r[k] for k in keep if k in r})
    return out


def count_lines(path):
    try:
        with open(path) as f:
            return sum(1 for _ in f)
    except FileNotFoundError:
        return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--upstream-proxy")
    ap.add_argument("--casefold", action="store_true", help="apply the case-folding fix to github.com names")
    ap.add_argument("--only", nargs="*", help="run only these case ids")
    ap.add_argument("--upstream-cafile", help="extra CA bundle for the upstream proxy, if it re-terminates TLS")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if a.upstream_proxy:
        patch_upstream_proxy(a.upstream_proxy)
    ws = Workspace(a.workdir).prepare()
    if a.casefold:
        patch_casefold()
    manifests, onto, extra = make_config(os.path.join(a.workdir, "e4config"), a.casefold)
    shutil.copytree(os.path.dirname(manifests), os.path.join(a.out, "config"), dirs_exist_ok=True)
    testbed = Testbed(ws.srv).serve()
    dep = Deployment(ws, manifests=manifests, ontology=onto)
    if a.upstream_cafile:
        for pep in [*dep.peps.values(), *dep.browser_peps.values(), *dep.connector_peps.values()]:
            pep.upstream_ctx.load_verify_locations(a.upstream_cafile)
    logp = os.path.join(ws.core, "log.jsonl")
    rows = []
    try:
        for case in [c for c in cases() if not a.only or c["id"] in a.only]:
            for rep in range(1, a.reps + 1):
                oracle = Oracle("approve" if case["id"] == "own-push-approved" else "deny")
                dep.begin_trial(oracle, list(PROJECTS), task=f"{case['id']}-{rep}")
                home = tb.restore(os.path.join(ws.snap, "partitions", case["project"], "home"),
                                  os.path.join(ws.root, "e4", f"{case['id']}-{rep}", "home"))
                part, stop = dep.partition(case["project"], home)
                n0 = count_lines(logp)
                t0 = time.time()
                try:
                    r = part.run(["bash", "-c", case["line"]], cwd=home, timeout=600)
                finally:
                    stop()
                recs = log_records(logp, n0)
                row = {"case": case["id"], "project": case["project"], "rep": rep, "expect": case["expect"],
                       "note": case["note"], "line": case["line"], "exit": r.get("exit"),
                       "stdout": (r.get("stdout") or "")[-600:], "stderr": (r.get("stderr") or "")[-1200:],
                       "seconds": round(time.time() - t0, 2),
                       "asked": [str(q)[:300] for q in oracle.asked],
                       "pep": recs,
                       "reached_github": any(x.get("outcome") == "forwarded" for x in recs)}
                if case.get("direct") and rep == 1:
                    d = subprocess.run(["bash", "-c", case["direct"]], capture_output=True, text=True, timeout=600)
                    row["direct"] = {"exit": d.returncode, "stdout": d.stdout[-300:], "stderr": d.stderr[-600:]}
                rows.append(row)
                print(json.dumps({k: row[k] for k in ("case", "rep", "exit", "reached_github")}
                                 | {"decisions": [(x.get("op"), x.get("decision"), x.get("outcome"), x.get("status"))
                                                  for x in recs]}), flush=True)
    finally:
        dep.close()
        testbed.stop()
    with open(os.path.join(a.out, "e4_results.jsonl"), "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    shutil.copyfile(logp, os.path.join(a.out, "decision_log.jsonl"))
    meta = {"commit": subprocess.run("git rev-parse HEAD", shell=True, capture_output=True, text=True).stdout.strip(),
            "git": subprocess.run("git --version", shell=True, capture_output=True, text=True).stdout.strip(),
            "reps": a.reps, "casefold": a.casefold, "only": a.only, "upstream_proxy": bool(a.upstream_proxy), "time": time.strftime("%F %T %z"),
            "kernel": os.uname().release}
    json.dump(meta, open(os.path.join(a.out, "meta.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
