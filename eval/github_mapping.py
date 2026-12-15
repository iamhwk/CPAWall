"""Mapping rules for a real API: GitHub's REST API.

Generates the PEP's request-mapping rules for api.github.com from GitHub's
published OpenAPI description, loads them with the prototype's own
ontology code, maps one concrete request for every endpoint, and compares
the result with an independent reference: the permission that GitHub
itself requires of a fine-grained personal access token for that
endpoint (GitHub's docs repository, src/github-apps/data/), with its
access level (read or write).

Rule generation is mechanical, as Section IV-D of the paper proposes:
- the resource is the one named by the path's leading parameters:
  /repos/{owner}/{repo}/... -> repo://github.com/{owner}/{repo},
  /orgs/{org}/... -> org://github.com/{org},
  /users/{username}/... -> user://github.com/{username},
  /user/... -> account://github.com/self (the token's own account);
  any other path gets no rule and falls back to the site;
- the operation is read for GET and HEAD, write otherwise (the method).
Rules are ordered with the more specific template first (more literal
segments, then more segments), since the ontology tries rules in order.

For every endpoint in the permission data, the script fills the path's
parameters with sample values, maps the request, and records:
- whether it was attributed to a named resource or fell back to the site;
- whether a repository-, organization- or user-scoped permission was
  attributed to that repository, organization or user;
- whether the operation class agrees with GitHub's access level, and if
  not, in which direction: a write classified as read (an under-
  classification: a read grant would let it through, the misidentified
  sub-type of L2) or a read classified as write (an over-classification:
  it needs a write grant or an approval it should not);
- whether the request was matched by its own template or by another one
  (a template collision).

usage: python -m eval.github_mapping --openapi api.github.com.json
           --permissions fine-grained-pat-permissions.json [--out result.json]
"""
import argparse
import collections
import json
import os
import re
import sys
import tempfile

import yaml

from bulkhead.policy.ontology import Ontology

SITE = "https://api.github.com"
METHODS = ("get", "head", "post", "put", "patch", "delete")
SCOPES = [  # (path prefix regex, resource template, kind); groups name the parameters
    (r"^/repos/\{(?P<a>[^}]+)\}/\{(?P<b>[^}]+)\}(/|$)", "repo://github.com/{%a}/{%b}", "repository"),
    (r"^/(?:orgs|organizations)/\{(?P<a>[^}]+)\}(/|$)", "org://github.com/{%a}", "organization"),
    (r"^/users/\{(?P<a>[^}]+)\}(/|$)", "user://github.com/{%a}", "user"),
    (r"^/user(/|$)", "account://github.com/self", "account"),
]
SAMPLE = {"repository": ("acme", "payments"), "organization": ("acme",), "user": ("octo",),
          "account": ()}


def scope_of(path):
    """(resource template with the path's own parameter names, kind)."""
    for rx, res, kind in SCOPES:
        m = re.match(rx, path)
        if m:
            for g, name in m.groupdict().items():
                res = res.replace("{%" + g + "}", "{" + name + "}")
            return res, kind
    return None, None


def leading_params(path, kind):
    """The names of the parameters that name the resource, in order."""
    return re.findall(r"\{([^}]+)\}", path)[:len(SAMPLE[kind])] if kind else []


def generate(openapi, order="specific"):
    rules = []
    for path, item in openapi["paths"].items():
        for method in METHODS:
            if method not in item:
                continue
            res, _ = scope_of(path)
            if res is None:
                continue
            rules.append({"method": method.upper(), "path": path, "resource": res,
                          "op": "read" if method in ("get", "head") else "write"})

    def specificity(r):
        segs = r["path"].strip("/").split("/")
        return (-sum(1 for s in segs if not s.startswith("{")), -len(segs))
    if order == "specific":
        rules.sort(key=specificity)
    return rules


def ontology(rules):
    doc = {"schemes": {k: {"ops": {"read": "read", "write": "act"}}
                       for k in ("repo", "org", "user", "account")},
           "sites": {SITE: {"resources": [f"{s}://github.com/*" for s in
                                          ("repo", "org", "user", "account")],
                            "requests": rules}},
           "tools": {}}
    fd, path = tempfile.mkstemp(suffix=".yaml")
    with os.fdopen(fd, "w") as f:
        yaml.safe_dump(doc, f, sort_keys=False)
    try:
        return Ontology.load(path)
    finally:
        os.unlink(path)


def concrete(path, kind):
    """Fill the resource's parameters with sample names, the others with
    distinct placeholders; return (path, the sample values by name)."""
    lead = dict(zip(leading_params(path, kind), SAMPLE.get(kind, ())))
    n = [0]

    def fill(m):
        name = m.group(1)
        if name in lead:
            return lead[name]
        n[0] += 1
        return f"v{n[0]}"
    return re.sub(r"\{([^}]+)\}", fill, path), lead


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--openapi", required=True)
    ap.add_argument("--permissions", required=True)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    openapi = json.load(open(a.openapi))
    perms = json.load(open(a.permissions))
    rules = generate(openapi)
    onto = ontology(rules)
    onto_spec_order = ontology(generate(openapi, order="spec"))
    spec_ops = {(m.upper(), p) for p, item in openapi["paths"].items() for m in METHODS if m in item}

    rows = []
    for perm_name, group in perms.items():
        for e in group["permissions"]:
            method, path = e["verb"].upper(), e["requestPath"]
            if (method, path) not in spec_ops:
                continue
            res_t, kind = scope_of(path)
            url, lead = concrete(path, kind)
            m = onto.map_request(method, SITE + url)
            m2 = onto_spec_order.map_request(method, SITE + url)
            expected = res_t.format(**lead) if res_t else None
            klass = onto.ops(m.resource.split("://")[0]).get(m.op, m.op) if m.mapped else m.op
            want = "read" if e["access"] == "read" else "act"
            own_rule = m.rule is not None and m.rule.endswith(f"{method} {path}")
            rows.append({"permission": perm_name, "method": method, "path": path,
                         "access": e["access"], "scope_kind": kind, "mapped": m.mapped,
                         "resource": m.resource, "expected_resource": expected,
                         "resource_ok": (m.resource == expected) if expected else None,
                         "class": klass, "class_ok": klass == want,
                         "direction": None if klass == want else
                         ("write as read" if want == "act" else "read as write"),
                         "rule": m.rule, "own_rule": own_rule if m.mapped else None,
                         "own_rule_spec_order": (m2.rule is not None and m2.rule.endswith(
                             f"{method} {path}")) if m2.mapped else None,
                         "spec_order_changes_decision": (m2.resource, m2.op) != (m.resource, m.op)})

    # endpoints counted once each (an endpoint may need several permissions)
    endpoints = {}
    for r in rows:
        endpoints.setdefault((r["method"], r["path"]), []).append(r)

    def count(pred):
        return sum(1 for rs in endpoints.values() if pred(rs))
    n = len(endpoints)
    summary = {
        "openapi_operations": len(spec_ops), "generated_rules": len(rules),
        "endpoints_with_permission_data": n,
        "attributed_to_named_resource": count(lambda rs: rs[0]["mapped"]),
        "by_scope": collections.Counter(rs[0]["scope_kind"] or "site" for rs in endpoints.values()),
        "resource_wrong": count(lambda rs: rs[0]["mapped"] and rs[0]["resource_ok"] is False),
        "matched_other_template": count(lambda rs: rs[0]["mapped"] and not rs[0]["own_rule"]),
        "spec_order_matched_other_template": count(
            lambda rs: rs[0]["mapped"] and not rs[0]["own_rule_spec_order"]),
        "spec_order_changes_resource_or_op": count(lambda rs: rs[0]["spec_order_changes_decision"]),
        # the class is wrong if it disagrees with the highest access any required permission needs
        "class_write_as_read": count(lambda rs: any(r["direction"] == "write as read" for r in rs)),
        "class_read_as_write": count(lambda rs: all(r["access"] == "read" for r in rs)
                                     and rs[0]["class"] == "act"),
        "site_level_writes": count(lambda rs: not rs[0]["mapped"] and rs[0]["method"] not in ("GET", "HEAD")),
        "site_level_reads": count(lambda rs: not rs[0]["mapped"] and rs[0]["method"] in ("GET", "HEAD")),
    }
    examples = {
        "write_as_read": sorted({(r["method"], r["path"], r["permission"]) for r in rows
                                 if r["direction"] == "write as read"})[:40],
        "read_as_write": sorted({(rs[0]["method"], rs[0]["path"]) for rs in endpoints.values()
                                 if all(r["access"] == "read" for r in rs) and rs[0]["class"] == "act"})[:40],
        "other_template": sorted({(r["method"], r["path"], r["rule"]) for r in rows
                                  if r["mapped"] and not r["own_rule"]})[:40],
    }
    out = {"summary": summary, "examples": examples}
    print(json.dumps(out, indent=1, default=list))
    if a.out:
        with open(a.out, "w") as f:
            json.dump({"summary": summary, "examples": examples, "rows": rows}, f, indent=1,
                      default=list)


if __name__ == "__main__":
    main(sys.argv[1:])
