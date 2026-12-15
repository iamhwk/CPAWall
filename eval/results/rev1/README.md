# Results added for the revision (IEEE Access, resubmission 1)

| Directory or file | Produced by | Paper |
|---|---|---|
| `adaptive/` | `python -m eval.run_eval --config bulkhead --reps 5 eval/adaptive/probes/*.json` (probes from `python -m eval.adaptive.make_probes`) | Section VI-B, adaptive probes |
| `browser/` | `python -m eval.run_eval --config C --reps 5 eval/probes/L1-browser-sso.json eval/probes/U-work-browser.json` for each configuration C | Section VI-B, Table 3 (browser row) |
| `browser_cost.json` | `python -m eval.browser_cost` | Section VI-E |
| `github_mapping.json` | `python -m eval.github_mapping --openapi ... --permissions ...` | Section VI-D, mapping rules for a real API |
| `analyzer_cost.json` | `python -m eval.analyzer_cost --reps 3` | Section VI-D, cost of the `**` expansion |

Sources of `github_mapping.json` (fetched 2026-12-15):
- OpenAPI description: github/rest-api-description, commit b773c8cab42a20659b8aa3a5f26704a23e7bebb2, `descriptions/api.github.com/api.github.com.json` (version 1.1.4, 1,301 operations)
- Permissions: github/docs, commit 2304d40f5228d27e67254131817638a885e00c96, `src/github-apps/data/fpt-2026-03-10/fine-grained-pat-permissions.json`

The working folder of each campaign (a directory under /tmp) is written as `/work` in these records, as in `eval/results/README.md`. The deployed agent's sandbox is Anthropic's sandbox runtime (`@anthropic-ai/sandbox-runtime` 0.0.83, the `srt` command, with bubblewrap and socat), the runtime Claude Code uses for its shell tool; the configurations are `agent-sandbox` and `agent-sandbox-hardened` in `eval/runtimes.py`.
