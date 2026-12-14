# Phase 10 checkpoint: pull request gate on `MaulicGola16/codeguardian-pr-demo`

## PR #1 Add product search (feature/product-search)

- Webhook: `accepted`, scan `pr-MaulicGola16-codeguardian-pr-demo-1-2a229d46d742`, orchestrator status **awaiting_review**
- Gate decision: **block** (1 blocking finding(s); worst severity is major.)
- GitHub commit status `CodeGuardian AI`: **failure** (block: 1 major)
- GitHub review by MaulicGola16: **COMMENTED** https://github.com/MaulicGola16/codeguardian-pr-demo/pull/1

```
**CodeGuardian AI: request changes** (posted as a comment: GitHub does not allow this review on your own pull request)

### CodeGuardian AI: Blocked

Findings: 1 major.

- 1 blocking finding(s); worst severity is major.

**Blocking findings**
- **major** vulnerability: Possible SQL injection vector through string-based query construction (CWE-89) — `shop/db.py:20`
```

## PR #2 Document how to run the shop (docs/running)

- Webhook: `accepted`, scan `pr-MaulicGola16-codeguardian-pr-demo-2-3f0b91b61290`, orchestrator status **completed**
- Gate decision: **approve** (No findings.)
- GitHub commit status `CodeGuardian AI`: **success** (approve: no findings)
- GitHub review by MaulicGola16: **COMMENTED** https://github.com/MaulicGola16/codeguardian-pr-demo/pull/2

```
**CodeGuardian AI: approve** (posted as a comment: GitHub does not allow this review on your own pull request)

### CodeGuardian AI: Approved

Findings: no findings.

- No findings.
```

## Checks

- PASS: PR #1 (SQL injection) is blocked
- PASS: PR #1 lists the finding with its line on GitHub
- PASS: PR #2 (documentation) is approved

## Branch protection

Ruleset on `main` (active): pull request required, required status check `CodeGuardian AI` (any source), no bypass. Read back from the GitHub API: PR #1 `mergeable_state=blocked`, PR #2 `mergeable_state=clean`.
