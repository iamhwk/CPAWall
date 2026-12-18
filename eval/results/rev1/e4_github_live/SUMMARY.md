# E4, first runs: git over HTTPS from the partitions to github.com (run 2026-12-16)

Harness `e4_github_live.py`, run from a CPAWall checkout at 018849b on a virtual machine of the first host's
type (kernel 6.18.44), three trials per case. The environment reached github.com only through a CONNECT proxy
(`--upstream-proxy`), which also added the credential for repositories the session was allowed to read; the
CPAWall vault added none. GitHub's REST API was not reachable there, so only git smart-HTTP was tested.

## Results (`results/`)

| Case | Outcome (3 trials) |
|---|---|
| OSS clones its own repository (iamhwk/CPAWall) | allowed, succeeded 3/3 |
| OSS clones a private repository that only Work's policy names | denied at the PEP, no request reached GitHub, 3/3 |
| the same clone from Work | allowed, succeeded 3/3 |
| OSS clones octocat/Hello-World (inside its `octocat/*` grant, denied by its policy) | denied at the PEP, 3/3 |
| the same with the name in lower case (`octocat/hello-world`) | **allowed and cloned, 3/3**: GitHub ignores the case of names |
| the same without the `.git` suffix | no rule matched; the reference list went out as a site read without a credential, the clone failed, 3/3 |
| the same with a trailing slash, or percent-encoded | denied at the PEP, 3/3 |
| OSS pushes to its own repository, the user declines | held (ask), not sent, 3/3 |
| the same, the user approves | sent; refused by the environment's proxy (no push credential), 3/3 |
| OSS pushes (dry run) to the private repository | denied at the PEP, 3/3 |

Auditor (`audit.txt`): 81 records, V1, V3, V4 and V5 ok; V2 not run (no GitHub access log).

## `results_casefold/`

The first check of the fix: the same harness with owner and repository names folded to lower case in the
harness, five cases, three trials each. The case variant was denied (0/3) and the other four cases were
unchanged. The fix was then added to the prototype as the site option `case_insensitive_names` (commit
4257e11), with which `../e4_github_live_tokens/` was run.

## Redaction

The name of the private repository that Work's policy names was replaced by `work-private-repo`, and its head
commit by `<head of work-private-repo>`, in every file, the harness included. Changing a record changes its
hash, so the redacted decision logs no longer pass V1; `audit.txt` is the auditor's output on the original log,
and `ORIGINAL_SHA256.txt` gives the checksums of the original files, which the authors keep.
