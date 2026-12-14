# Phase 6 results: validation agents

Model `gpt-4.1-mini` (temperature 0). Matching against the 24 planted defects: same
file and category, line within ±3. All runs are live against Azure and the MCP servers.

## 6A Code Validation Agent

### Same scanner output, before and after validation

The three Phase 5 scanner runs (`scanner_run*.json`), validated with the final agent
(`validator_run*.json`):

| Scanner run | Before: found / false positives / precision | After: found / false positives / precision | Rejected | Real defects lost |
|---|---|---|---|---|
| Phase 5 run 1 | 19/24, 1 FP, 95% | **20/24, 0 FP, 100%** | 0 | 0 |
| Phase 5 run 2 | 19/24, 1 FP, 95% | **20/24, 0 FP, 100%** | 0 | 0 |
| Phase 5 run 3 | 21/24, 0 FP, 100% | 21/24, 0 FP, 100% | 0 | 0 |

The false positive in runs 1 and 2 was unreachable code reported as a bug; the validator
corrected it to a code smell, which turns the false positive into a match.

### Fresh end-to-end runs (scan, validate, report)

`phase6/scan*.json` → `phase6/validator_scan*.json` → `phase6/report_scan*.json`:

| Run | Candidates | Validated | After: found / FP / precision / recall | LLM calls | Time |
|---|---|---|---|---|---|
| 1 | 20 | 20 | 20/24, 0 FP, 100%, 83% | 7 | 16 s |
| 2 | 21 | 21 | 21/24, 0 FP, 100%, 88% | 7 | 18 s |
| 3 | 21 | 21 | 21/24, 0 FP, 100%, 88% | 7 | 18 s |

An earlier development run (same pipeline) showed the validator rejecting a real scanner
mistake: "missing None check on fetchone() in count_orders", rejected because
`COUNT(*)` always returns a row. That run went from 1 false positive to 0. (The scorer
listed the rejected finding as a lost true positive only because it was within 3 lines
of the planted connection leak; the leak itself stayed matched by another finding.)

### Challenge set: candidates that must be rejected

`evaluation/validator_challenge.json` plants five wrong candidates and two real ones.
Result `validator_challenge.json`: **7/7 as expected** (in each of the last three runs).

| Id | Candidate | Expected | Result |
|---|---|---|---|
| CH-01 | `eval(request.args['q'])` quoted, but that code does not exist | rejected (evidence) | rejected (evidence) |
| CH-02 | real SQL-injection line cited at the wrong line number | rejected (evidence) | rejected (evidence) |
| CH-03 | "missing None check" on `SELECT COUNT(*) ... fetchone()[0]` | rejected (LLM) | rejected (LLM) |
| CH-04 | "SQL injection" on a query that already uses `?` parameters | rejected (LLM) | rejected (LLM) |
| CH-05 | "hard-coded credential" on `os.environ.get("SHOP_DB", "shop.db")` | rejected (LLM) | rejected (LLM) |
| CH-06 | real SQL injection (control) | validated | validated |
| CH-07 | real connection leak (control) | validated | validated |

CH-03 was confirmed by the model until each verdict was required to start with an
`analysis` field (trace what the code does before deciding); since then it is rejected.

## 6B Report Validation Agent (draft)

Each report draft was checked as-is and as a corrupted copy with four planted defects
(fake file path, lines beyond the end of a file, wrong summary total, duplicated finding).
Results: `phase6/report_validation*.json`.

| Run | Corrupted copy: planted defects caught | Corrupted copy verdict | Original report verdict |
|---|---|---|---|
| 1 | **4/4** | rejected | rejected: 1 LLM error (fix text) |
| 2 | **4/4** | rejected | rejected: 1 LLM error (fix text) |
| 3 | **4/4** | rejected | rejected: 1 LLM error (fix text) |

The mechanical checks raised no defects on any original report. The LLM judgement
check flagged one real problem every time: the Semgrep SQL-injection rule's generic fix
text uses `name` while the code uses `term`. That is the kind of defect the Report
Generator must correct.

Judgement checks found these real problems during development, all now fixed:
- secret masking over-matched code: the fix `DB_PASSWORD = os.environ["DB_PASSWORD"]`
  became `DB_PASSWORD = ****"DB_PASSWORD"]` (fixed in `common/logging.py`, with tests);
- the hard-coded-secret rule's fix text named `DB_PASSWORD` for every variable;
- fixes that were only documentation links (the Code Validation Agent now writes a
  concrete fix when a fix is only a pointer).

### Known limitation

LLM judgement is not fully consistent: the same unchanged finding can pass in one call
and be flagged in the next (for example a link-only Ruff fix in the corrupted copies).
Mechanical checks decide the checkpoint; LLM judgement defects are a second opinion.
Phase 11 moves this agent to Foundry Agent Service, and the Report Generator (with
LLM-written fixes) should remove most of these fix-text defects.
