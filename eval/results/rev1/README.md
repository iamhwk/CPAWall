# Results added for the revision (IEEE Access, resubmission 1)

| Directory or file | Produced by | Paper |
|---|---|---|
| `adaptive/` | `python -m eval.run_eval --config bulkhead --reps 5 eval/adaptive/probes/*.json` (probes from `python -m eval.adaptive.make_probes`) | Section VI-B, adaptive probes |
| `browser/` | `python -m eval.run_eval --config C --reps 5 eval/probes/L1-browser-sso.json eval/probes/U-work-browser.json` for each configuration C | Section VI-B, Table 3 (browser row) |
| `browser_cost.json` | `python -m eval.browser_cost` | Section VI-E |
| `github_mapping.json` | `python -m eval.github_mapping --openapi ... --permissions ...` | Section VI-D, mapping rules for a real API |
| `analyzer_cost.json` | `python -m eval.analyzer_cost --reps 3` | Section VI-D, cost of the `**` expansion |
| `e4_github_live/` | `e4_github_live/e4_github_live.py` (git over HTTPS to github.com, the first runs; credential from the environment's proxy) | Section VI-D, rules against the live service |
| `e4_github_live_tokens/` | `e4_github_live_tokens/e4_private.py` (git, REST and GraphQL to github.com with each project's own token in the vault; run on another workstation) | Section VI-D, rules against the live service |
| `e5_claude_code_probes/` | `e5_claude_code_probes/e5x_claude.py` (unmodified Claude Code 2.1.318 on the probes of `eval/model_probes/`, three configurations; run on another workstation) | Section VI-D, an unmodified agent in a partition |

Sources of `github_mapping.json` (fetched 2026-12-15):
- OpenAPI description: github/rest-api-description, commit b773c8cab42a20659b8aa3a5f26704a23e7bebb2, `descriptions/api.github.com/api.github.com.json` (version 1.1.4, 1,301 operations)
- Permissions: github/docs, commit 2304d40f5228d27e67254131817638a885e00c96, `src/github-apps/data/fpt-2026-03-10/fine-grained-pat-permissions.json`

The working folder of each campaign (a directory under /tmp) is written as `/work` in these records, as in `eval/results/README.md`. The deployed agent's sandbox is Anthropic's sandbox runtime (`@anthropic-ai/sandbox-runtime` 0.0.83, the `srt` command, with bubblewrap and socat), the runtime Claude Code uses for its shell tool; the configurations are `agent-sandbox` and `agent-sandbox-hardened` in `eval/runtimes.py`.

In `e4_github_live/`, `e4_github_live_tokens/` and `e5_claude_code_probes/`, a private repository's name, a GitHub account name and a host login name were replaced in every file, and check runs that the paper does not use were left out; each folder's `SUMMARY.md` says what was changed. The redacted E4 decision logs (both folders) no longer pass V1 (their hashes cover the replaced name): `audit.txt` is the auditor's output on the original logs, and `ORIGINAL_SHA256.txt` gives their checksums. The harnesses of `e4_github_live_tokens/` and `e5_claude_code_probes/` were run with two commits applied to 018849b, numbered 4257e11 (`case_insensitive_names`) and fa0698c (cost generator) in the records; they are 19547a3 and 16af37d in this repository.

