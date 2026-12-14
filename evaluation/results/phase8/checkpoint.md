# Phase 8 checkpoint: LangGraph orchestrator via the API

## 1. Full scan from one API call

`POST /scans` → 202 `scan-4ac09bc1d486`; status **completed** after 127 s; 3 parallel scan branches reviewed 7 files; validation {'candidates': 21, 'validated': 21, 'rejected': 0, 'suppressed': 0, 'unverified': 0, 'llm_calls': 27}; report approved on attempt 1; 21 findings (11 blocking); stored at `file:///C:/Users/Administrator/Desktop/CodeGuardian%20Capstone/.state/reports/scan-4ac09bc1d486.json`.

## 2. Deliberately broken report

`scan-f2497030b7d9`: status **failed**, report rebuilt 1 time(s), published report: none.

Defects found in the last attempt:

- `summary_mismatch` : summary total is 8, but the report lists 5
- `path_not_found` semgrep-59a29618b2: shop/payments_v2.py does not exist

Errors: report rejected after 1 rebuild(s)

## 3. PR mode: pause for human review, resume with an override

`scan-aeda8e940f32`: paused with status **awaiting_review** (next: ['human_review']); gate said **block** (3 blocking finding(s); worst severity is critical.).

`POST /scans/scan-aeda8e940f32/review` → 202; final status **completed**, decision **approve**, override by lead@example.com.

## Checks

- PASS: full scan completes and stores a report
- PASS: scan fans out over parallel branches
- PASS: broken report loops back once
- PASS: then fails safely without publishing
- PASS: PR scan pauses at human_review
- PASS: review resumes the run and records the override
