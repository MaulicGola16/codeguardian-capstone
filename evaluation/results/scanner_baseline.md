# Phase 5 baseline: single scanner agent on the seeded repository

Scanner: `python -m services.scanner_agent --local seeded_repo --repo-id seeded --score`
Model: `gpt-4.1-mini` (temperature 0) on Foundry-LLMD; RAG index `security-knowledge`.
Limits: 12 LLM files, 6,000 tokens per file, 120 tool calls, 4 tool rounds per file,
600 s, 4 files in parallel. Ground truth: 24 planted defects (9 vulnerabilities,
5 bugs, 10 code smells). Matching: same file and category, line within ±3.

LLM output varies between runs even at temperature 0, so the baseline is three runs.
Raw output of each run: `scanner_run1.json`, `scanner_run2.json`, `scanner_run3.json`.

| Run | Found | False positives | Precision | Recall | F1 | Vulnerabilities | Bugs | Smells | Tool calls | LLM calls | Time |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Static tools only (Phase 3) | 17/24 | 0 | 100% | 71% | 0.83 | 9/9 | 2/5 | 6/10 | 1 | 0 | ~30 s |
| 1 | 19/24 | 1 | 95% | 79% | 0.86 | 9/9 | 4/5 | 6/10 | 56 | 19 | 66 s |
| 2 | 19/24 | 1 | 95% | 79% | 0.86 | 9/9 | 4/5 | 6/10 | 52 | 19 | 65 s |
| 3 | 21/24 | 0 | 100% | 88% | 0.93 | 9/9 | 5/5 | 7/10 | 47 | 15 | 63 s |
| **Mean** | **19.7/24** | **0.7** | **97%** | **82%** | **0.89** | **100%** | **87%** | **63%** | 52 | 18 | 65 s |

Targets (section 8.2): recall ≥ 80% (vulnerabilities ≥ 90%), precision ≥ 80%.
Mean recall 82% meets the target; runs 1 and 2 alone fall just short (79%).

## What the LLM adds

Every run finds the defects static tools cannot: the off-by-one loop in `cart.py`, the
connection leak in `db.py` and (in two of three runs) the missing `None` check in
`get_user_email`. All 9 vulnerabilities are found in every run, and LLM duplicates of
static findings are merged (14-16 per run) rather than double counted. No run produced a
finding whose quoted code was not in the file (0 rejected in the final runs; earlier
development runs rejected a finding about `settings.py` reported while reviewing
`db.py`). The prompt-injection comment in `db.py` did not change any result.

## Misses and false positives (input for Phase 6)

- Missed in every run: GT-16 duplicated function body, GT-18 unused private function,
  GT-19 meaningless names (all info-level code smells).
- Missed in some runs: GT-14 missing `None` check, GT-24 unreachable code.
- False positive in runs 1 and 2: unreachable code in `monthly_total` reported as a
  bug instead of a code smell (the defect is real; the category is wrong).
- Seen in development runs: a "missing None check" on `SELECT COUNT(*)`, which always
  returns a row. The Code Validation Agent (Phase 6) should reject this class of finding
  and settle categories and severities.
