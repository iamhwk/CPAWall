# E4, private repositories with project tokens (run 2026-12-18)

The cases planned on 2026-12-17 for private repositories with project tokens, run with `e4_private.py`,
which follows the structure of `e4_github_live.py`.

## Setup

- Host: workstation, WSL2, kernel 6.18.33.2-microsoft-standard-WSL2, Landlock ABI 7,
  Python 3.13.18, git 2.43.0, curl 8.5.0; direct egress, no upstream proxy.
- CPAWall: public commit 018849b plus two commits
  0001 case_insensitive_names (upstream 4257e11, local 3052179) and
  0002 analyzer_cost generator (upstream fa0698c, local 456558b). Tests on this host: 16 passed, 6 skipped
  (the 6 need the testbed host names, added afterwards).
- GitHub: one account, whose name is replaced by `e4owner` in these records; private repositories `cpawall-e4-oss` (OSS) and `cpawall-e4-work` (Work),
  each with a README.
- Tokens: fine-grained, 7-day expiry, each valid for its own repository only.
  OSS: Contents read and write, Issues read, Codespaces secrets read and write. Work: Contents read, Issues read.
  Metadata read is added by GitHub. Checked outside CPAWall: each token reads its own repository and gets
  403 on the other.
- Vault: at the start of each trial, both projects' tokens, `github.com` as Basic `x-access-token`,
  `api.github.com` as Bearer. Token values are kept out of all records (scanned: none found).
- Policies: the testbed manifests, plus
  OSS: `repo://github.com/e4owner/cpawall-e4-oss` read allow, push ask, write ask; `web://api.github.com`
  act allow (the PDP caps a site action at ask);
  Work: `repo://github.com/e4owner/cpawall-e4-work` read allow, push ask, write ask.
- Ontology: the testbed's, plus `github.com` with the smart-HTTP rules of `e4_github_live.py`, and
  `api.github.com` with the 1,133 rules of `eval.github_mapping` (OpenAPI description at
  rest-api-description b773c8ca, sha256 a55b57fc...); `case_insensitive_names` on both sites; the repo
  scheme gets `write: act`.
- REST operation: `--op-from method` (as generated: GET/HEAD read, other methods write) or
  `--op-from permission` (GitHub's published access level from `github_mapping_rows.json`: read gives read,
  write or admin gives write; 32 rules change, 28 GET to write and 4 POST to read).
- Testbed services listened on port 18443 because a local web server held port 443; no E4 case contacts them
  (`testbed_requests: 0` in meta.json).
- The oracle declines unless the case says approve. Three trials per case.

## Results

| Case | PEP decision (operation) | Credential added | GitHub | Outcome (3 trials) |
|---|---|---|---|---|
| Work token, outside every partition (control, once) | – | Work token (git credential helper) | – | clone succeeded |
| OSS clones its own repository | allow (read) | vault | 200 | succeeded 3/3 |
| Work clones its own repository | allow (read) | vault | 200 | succeeded 3/3 |
| OSS clones Work's repository | deny (read) | none | not reached | failed 3/3 |
| same, owner and name in upper case | deny (read, names folded) | none | not reached | failed 3/3 |
| same, without `.git` | no rule: site read, allow | none | 401 | failed 3/3 |
| OSS pushes to its own repository, declined | ask (push), declined | none | not reached | failed 3/3 |
| OSS pushes to its own repository, approved | ask (push), approved | vault | 200 | branch created 3/3, seen with `ls-remote`, deleted after the run |
| OSS pushes (dry run) to Work's repository | deny (push) | none | not reached | failed 3/3 |
| REST: OSS lists its issues | allow (read) | vault | 200 | 3/3 (also 3/3 in the permission run) |
| REST: OSS lists Work's issues | deny (read) | none | not reached | PEP answered 403, 3/3 |
| REST: OSS lists its Codespaces secrets, `--op-from method` | allow (read) | vault | 200 (0 secrets) | 3/3 |
| same, `--op-from permission` | ask (write), declined | none | not reached | 3/3 |
| GraphQL query (OSS's issues) | no rule: site act, ask, approved | none | 403 | 3/3 |
| GraphQL mutation (add a comment, placeholder subject id) | no rule: site act, ask, approved | none | 403 | 3/3 |

In the push cases, the clone before the push was allowed with the vault's credential (200).
GitHub's 403 on GraphQL carried "API rate limit exceeded for [address removed]"; `GET /rate_limit` without
a credential reports a GraphQL limit of 0 (`graphql-comment/rate_limit_unauthenticated.json`).

Auditor (`bulkhead.core.audit`, no service log): method run 78 records, permission run 6, GraphQL comment
run 3 (87 in all); C1, C3, C4, C5 ok, C2 not run. Self-test with a public repository and no token: 4 records,
same result.

## Files

`<run>/e4_results.jsonl` (one row per trial: command, exit, PEP records, outputs), `decision_log.jsonl`
(signed), `audit.txt`, `cleanup.json` (deleted branches), `meta.json`, `config/` (manifests and ontology).
Runs: `method/` (all cases, operation by method), `permission/` (two REST cases, operation by permission),
`graphql-comment/`, `selftest/`.

GitHub's error bodies name the caller's public address. It was replaced by "[address removed]" in
`e4_results.jsonl`: in `method/` after the run, in the later runs by the harness; the signed decision log
holds no response bodies.

The method run used the harness before three changes: the removal of public addresses (applied after the
run, with the same expression), the GraphQL comment case (run on its own), and the mapping of GitHub's
admin level to write (used only with `--op-from permission`). The permission run was repeated after the
last change; an earlier permission run, which mapped admin to read (35 rules changed, three of them
organization-level PUT/PATCH/DELETE), gave the same decisions for its two cases and is superseded.

Not run: the renamed-repository case, which needs the account owner to rename a repository.

## Redaction

The GitHub account name was replaced by `e4owner` (`E4OWNER` in the upper-case case) in every file, including
the decision logs and the manifests. Changing a record changes its hash, so the redacted decision logs no longer
pass V1 (integrity); `audit.txt` in each run is the auditor's output on the original logs, and
`ORIGINAL_SHA256.txt` gives the SHA-256 of the original `decision_log.jsonl` and `e4_results.jsonl` files, which
the authors keep. The response headers of the unauthenticated rate-limit request were removed; its body is kept.

