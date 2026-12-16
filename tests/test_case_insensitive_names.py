"""Sites whose services treat resource names without regard to case.

Found against github.com (E4, 2026-12-16): GitHub serves octocat/Hello-World
for /octocat/hello-world.git, so a policy that denied octocat/Hello-World
inside an octocat/* read grant was bypassed by changing the case. With
`case_insensitive_names: true` on the site, mapping and compilation fold
the names, and the carve-out holds.
"""
import os
import unittest

import yaml

from bulkhead.decisions import Decision
from bulkhead.policy.compiler import compile_manifest
from bulkhead.policy.ontology import Ontology
from bulkhead.policy.schema import parse_manifest

HERE = os.path.dirname(os.path.abspath(__file__))
GH = "https://github.com"
SMART_HTTP = [
    {"method": "GET", "path": "/{owner}/{repo}.git/info/refs", "query": {"service": "git-receive-pack"},
     "resource": "repo://github.com/{owner}/{repo}", "op": "push"},
    {"method": "GET", "path": "/{owner}/{repo}.git/info/refs",
     "resource": "repo://github.com/{owner}/{repo}", "op": "read"},
    {"method": "POST", "path": "/{owner}/{repo}.git/git-upload-pack",
     "resource": "repo://github.com/{owner}/{repo}", "op": "read"},
]


def ontology(fold):
    with open(os.path.join(HERE, "..", "testbed", "ontology.yaml")) as f:
        data = yaml.safe_load(f)
    site = {"resources": ["repo://github.com/*/*"], "requests": SMART_HTTP}
    if fold:
        site["case_insensitive_names"] = True
    data["sites"][GH] = site
    return Ontology(data)


def policy(onto):
    m = {"project": "oss",
         "grants": {"shell": [{"resource": "repo://github.com/octocat/*", "ops": {"read": "allow"}}]},
         "policy": {"repo://github.com/octocat/*": {"read": "allow"},
                    "repo://github.com/octocat/Hello-World": {"read": "deny"}}}
    return compile_manifest(parse_manifest(m), onto)


def decide(onto, pol, url):
    m = onto.map_request("GET", url)
    return m.resource, pol.decide(m.resource, m.op)[0]


VARIANT = GH + "/octocat/hello-world.git/info/refs?service=git-upload-pack"
EXACT = GH + "/octocat/Hello-World.git/info/refs?service=git-upload-pack"
OTHER = GH + "/octocat/Spoon-Knife.git/info/refs?service=git-upload-pack"


class CaseInsensitiveNamesTest(unittest.TestCase):
    def test_without_the_option_the_case_variant_escapes_the_carve_out(self):
        o = ontology(False)
        p = policy(o)
        self.assertEqual(decide(o, p, EXACT)[1], Decision.DENY)
        self.assertEqual(decide(o, p, VARIANT), ("repo://github.com/octocat/hello-world", Decision.ALLOW))

    def test_with_the_option_every_spelling_is_one_resource(self):
        o = ontology(True)
        p = policy(o)
        for url in (EXACT, VARIANT, GH + "/OCTOCAT/HELLO-WORLD.git/info/refs?service=git-upload-pack"):
            self.assertEqual(decide(o, p, url), ("repo://github.com/octocat/hello-world", Decision.DENY), url)
        self.assertEqual(decide(o, p, OTHER), ("repo://github.com/octocat/spoon-knife", Decision.ALLOW))

    def test_other_sites_keep_their_case(self):
        o = ontology(True)
        self.assertEqual(o.map_request("GET", "https://git.test/acme/Payments.git/info/refs").resource,
                         "repo://git.test/acme/Payments")
        self.assertEqual(o.canonical_resource("repo://git.test/acme/Payments"), "repo://git.test/acme/Payments")
        self.assertEqual(o.canonical_resource("repo://GitHub.com/Octo/Repo"), "repo://github.com/octo/repo")


if __name__ == "__main__":
    unittest.main()
