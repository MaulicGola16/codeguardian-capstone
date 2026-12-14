# CodeGuardian AI

An agentic AI code reviewer on Microsoft Azure. It scans Python repositories,
finds vulnerabilities, bugs, code smells and errors, writes a review-ready report,
and gates every pull request: a PR is approved only when it has no blocking findings.

**Design rule:** static analysers find the evidence, the LLM explains and validates
it, and plain code makes the merge decision.

- Architecture overview: [`docs/codeguardian-architecture.html`](docs/codeguardian-architecture.html)
- Architecture explained (presenter guide): [`docs/CodeGuardian AI architecture explained.docx`](docs/)
- Project brief: `CodeGuardian_AI_Capstone_Project_Document 1.docx`

## Build status

| Phase | What | Status |
|---|---|---|
| 1 | Azure foundation | Not started (needs subscription details) |
| 2 | Repository, environment, shared schema | **Done** |
| 3 | MCP servers (repo, analysis, GitHub) | Not started |
| 4 | RAG knowledge base | Not started |
| 5-7 | Scanner, validation agents, memory | Not started |
| 8-9 | LangGraph orchestration, A2A services | Not started |
| 10 | Pull request gate | Gate policy done; webhook not started |
| 11-14 | Foundry/MAF, deployment, evaluation, demo | Evaluation scoring done |

## Repository layout

```
common/                   shared package used by every service
  models.py               Finding schema, severity, fingerprint
  config.py               settings from environment / .env (Appendix B)
  logging.py              JSON logs with secret masking and scan_id
services/
  pr_gate_agent/policy.py deterministic approve / block decision (section 4.4)
evaluation/
  seeded_repo/            deliberately vulnerable test code (scan input only)
  ground_truth.csv        every planted defect: file, line, category, severity, CWE
  evaluate.py             precision, recall and F1 against the ground truth
tests/                    pytest suite
docs/                     architecture page and presenter guide
```

Folders for the MCP servers, RAG, agents, orchestrator and infrastructure are added
as each phase starts (layout from Appendix A of the guide).

## Local setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env   # then fill in values; never commit .env
pytest
ruff check .
```

Optional: `pre-commit install` adds Ruff and Gitleaks checks to every commit.

## Scoring a scan against the seeded repository

```powershell
python -m evaluation.evaluate path\to\findings.json --strict
```

`findings.json` is a list of Finding objects (or a report with a `findings` key).
Targets from the guide: recall at least 80% (vulnerabilities at least 90%) and
precision at least 80%.
