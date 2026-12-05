# Archived results

Superseded or failed runs, kept for the record. The numbers in the report come from the files one level up in `eval/results/`. `demo.run_demo --scenario 6` reads only that folder, not this one.

| File | Why it is here |
|---|---|
| `eval_20261204-092024.json` | Failed: B2 and B3 finished 0 of 8 rows (Groq rate limit). Only B1 completed. |
| `eval_20261204-092427.json` | Failed: B2 and B3 finished 0 of 3 rows (Groq rate limit). Only B1 completed. |
| `cisa_20261204-090503.json` | Stale: run before the Validator, error-path and refusal changes of 2026-12-04. Replaced by `cisa_20261205-011547.json`. |
| `cisa_20261205-005628.json` | Stale: run just before the structured-step fix (`d728492`), black_basta ended as `error`. Cited in the report only as the "before the fix" comparison. Replaced by `cisa_20261205-011547.json`. |
| `planted_errors_20261204-091214-260573.json` | Stale: run before the Validator change of 2026-12-04 (`a3016c6`). Cited in the report only as the earlier run. Replaced by `planted_errors_20261205-005944-653048.json`. |

Each file stores the command that produced it.
