"""Phase 6: Code Validation Agent, feedback memory, report model and Report Validation Agent."""

from __future__ import annotations

import asyncio
import json
import re

import pytest
from langchain_core.messages import AIMessage

from common.models import Category, Finding, Severity
from common.report import build_report
from services.code_validator_agent import validator as cv
from services.code_validator_agent.memory import (
    FeedbackDecision,
    FeedbackEntry,
    InMemoryFeedbackStore,
    JsonFeedbackStore,
    find_suppression,
)
from services.code_validator_agent.prompts import Verdict
from services.report_validator_agent.__main__ import EXPECTED_CORRUPTION_CHECKS, corrupt
from services.report_validator_agent.agent import ReportValidator
from services.report_validator_agent.checks import check_structure, check_summary
from services.scanner_agent.toolbox import Budget, ToolError

SETTINGS_PY = [
    '"""Settings."""',
    "",
    "import os",
    "",
    'DB_PATH = os.environ.get("DB", "shop.db")',
    'DB_PASSWORD = "Sup3r-S3cret-2024!"',
]
DB_PY = [
    "import sqlite3",
    "",
    "",
    "def count(uid):",
    '    conn = sqlite3.connect("x.db")',
    '    return conn.execute("SELECT COUNT(*) FROM t WHERE u = ?", (uid,)).fetchone()[0]',
    "",
    "",
    "def find(name):",
    "    cur = sqlite3.connect('x.db').cursor()",
    "    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
    "    return cur.fetchone()",
]
FILES = {"shop/settings.py": SETTINGS_PY, "shop/db.py": DB_PY}


def run(coro):
    return asyncio.run(coro)


class FakeToolbox:
    def __init__(self, files=FILES, max_tool_calls=200):
        self.files = files
        self.budget = Budget(max_tool_calls=max_tool_calls, seconds=60)
        self.reads = []

    async def read_file(self, repo, path, start, end):
        self.budget.spend_tool_call()
        if path not in self.files:
            raise ToolError("File not found")
        self.reads.append((path, start, end))
        lines = self.files[path]
        return "\n".join(f"{n}: {lines[n - 1]}" for n in range(start, min(end, len(lines)) + 1))

    async def file_info(self, repo, path):
        self.budget.spend_tool_call()
        if path not in self.files:
            raise ToolError("File not found")
        return {"path": path, "lines": len(self.files[path])}

    async def knowledge_search(self, query, language=None, k=4):
        self.budget.spend_tool_call()
        return []


class FakeModel:
    def __init__(self, script):
        self.script = script
        self.prompts = []

    def bind_tools(self, tools, tool_choice=None):
        model = self

        class Bound:
            async def ainvoke(self, messages):
                model.prompts.append(messages[-1].content if messages else "")
                return model.script(messages)

        return Bound()


def finding(**overrides) -> Finding:
    data = {
        "id": "F1",
        "category": "vulnerability",
        "severity": "critical",
        "title": "SQL injection",
        "file_path": "shop/db.py",
        "start_line": 11,
        "end_line": 11,
        "evidence": DB_PY[10],
        "explanation": "Input is formatted into SQL.",
        "cwe": "CWE-89",
        "suggested_fix": "Use a parameterised query with ? placeholders.",
        "source": "semgrep",
        "rule_id": "cg-python-sql-injection",
    }
    data.update(overrides)
    return Finding.model_validate(data)


def verdict(fid="F1", **overrides) -> dict:
    data = {
        "finding_id": fid,
        "analysis": "The name is formatted into the query.",
        "verdict": "confirmed",
        "reachable": True,
        "mitigated": False,
        "category": "vulnerability",
        "severity": "critical",
        "confidence": 0.9,
        "justification": "Line 11 builds SQL with an f-string.",
        "improved_fix": None,
    }
    data.update(overrides)
    return data


def submit_verdicts(*verdicts, call_id="v1"):
    return AIMessage(
        content="",
        tool_calls=[
            {"name": "SubmitVerdicts", "args": {"verdicts": list(verdicts)}, "id": call_id}
        ],
    )


# ---------------------------------------------------------------- memory


def test_feedback_entry_needs_a_key():
    with pytest.raises(ValueError):
        FeedbackEntry(repo="r", decision="false_positive")
    with pytest.raises(ValueError):
        FeedbackEntry(repo="r", decision="false_positive", rule_id="B101")


def test_feedback_matching_by_fingerprint_and_rule_pattern():
    f = finding()
    by_fp = FeedbackEntry(repo="r", decision="false_positive", fingerprint=f.fingerprint())
    by_rule = FeedbackEntry(
        repo="r",
        decision="accepted_risk",
        rule_id="cg-python-sql-injection",
        path_pattern="shop/*.py",
    )
    other_path = FeedbackEntry(
        repo="r",
        decision="false_positive",
        rule_id="cg-python-sql-injection",
        path_pattern="tests/*",
    )
    fixed = FeedbackEntry(repo="r", decision="fixed", fingerprint=f.fingerprint())
    assert by_fp.matches(f) and by_rule.matches(f) and not other_path.matches(f)
    assert find_suppression([fixed, other_path], f) is None  # "fixed" never suppresses
    assert find_suppression([fixed, by_rule], f) is by_rule


def test_json_feedback_store_persists(tmp_path):
    path = tmp_path / "feedback.json"
    store = JsonFeedbackStore(path)
    store.add(
        FeedbackEntry(
            repo="r", decision=FeedbackDecision.FALSE_POSITIVE, fingerprint="abc", user="dev"
        )
    )
    reloaded = JsonFeedbackStore(path)
    assert [e.fingerprint for e in reloaded.entries("r")] == ["abc"]
    assert reloaded.entries("other") == []


# ---------------------------------------------------------------- deterministic helpers


def test_context_windows_are_30_to_60_lines_and_merge():
    windows = cv.context_windows(
        [
            finding(start_line=5, end_line=5),
            finding(start_line=12, end_line=12),
            finding(start_line=200, end_line=200),
        ]
    )
    assert [(w.start, w.end) for w in windows] == [(1, 32), (180, 220)]
    long = cv.context_windows([finding(start_line=100, end_line=190)])
    assert (long[0].start, long[0].end) == (80, 190)  # never cuts the finding itself
    for w in windows:
        assert 30 <= w.end - w.start + 1 <= 60


def test_evidence_matches():
    lines = dict(enumerate(DB_PY, 1))
    assert cv.evidence_matches(finding(), lines) is None
    assert "does not match" in cv.evidence_matches(finding(start_line=10, end_line=10), lines)
    assert "do not exist" in cv.evidence_matches(finding(start_line=40, end_line=41), lines)


def test_masked_static_evidence_matches_the_real_line():
    lines = dict(enumerate(SETTINGS_PY, 1))
    masked = finding(
        file_path="shop/settings.py",
        start_line=6,
        end_line=6,
        evidence='DB_PASSWORD = "****"',
        cwe="CWE-798",
    )
    assert cv.evidence_matches(masked, lines) is None


@pytest.mark.parametrize(
    ("before", "proposed", "mitigated", "after"),
    [
        (Severity.CRITICAL, Severity.INFO, False, Severity.MAJOR),  # one step at most
        (Severity.CRITICAL, Severity.INFO, True, Severity.INFO),  # mitigation: any change
        (Severity.INFO, Severity.CRITICAL, False, Severity.MINOR),
        (Severity.MAJOR, Severity.MAJOR, False, Severity.MAJOR),
    ],
)
def test_move_severity(before, proposed, mitigated, after):
    assert cv.move_severity(before, proposed, mitigated=mitigated) is after


def test_apply_verdict_rules():
    f = finding()
    v = Verdict.model_validate(verdict(verdict="false_positive", confidence=0.1))
    kept, d = cv.apply_verdict(f, v, 0.5)
    assert kept is None and d.outcome == "rejected" and d.stage == "llm"

    v = Verdict.model_validate(verdict(verdict="uncertain", confidence=0.3))
    kept, d = cv.apply_verdict(f, v, 0.5)
    assert kept is None and d.stage == "confidence"

    v = Verdict.model_validate(verdict(category="code_smell", severity="minor"))
    kept, d = cv.apply_verdict(f, v, 0.5)
    assert kept.category is Category.VULNERABILITY  # category of a security finding is kept
    assert kept.severity is Severity.MAJOR  # critical -> minor limited to one step
    assert kept.validated and kept.confidence == 0.9
    assert "Validation (confirmed, confidence 0.90, reachable)" in kept.explanation


def test_apply_verdict_caps_smells_and_uses_improved_fix():
    smell = finding(category="code_smell", severity="minor", cwe=None, suggested_fix="See x.")
    v = Verdict.model_validate(
        verdict(
            category="code_smell",
            severity="major",
            improved_fix="Remove the unused import.",
            justification='password="hunter2"',
        )
    )
    kept, _ = cv.apply_verdict(smell, v, 0.5)
    assert kept.severity is Severity.MINOR
    assert kept.suggested_fix == "Remove the unused import."
    assert "hunter2" not in kept.explanation  # secrets masked in LLM text


def test_fix_is_placeholder():
    assert cv.fix_is_placeholder("See https://bandit.readthedocs.io/en/latest/x.html.")
    assert cv.fix_is_placeholder("https://docs.astral.sh/ruff/rules/x")
    assert not cv.fix_is_placeholder("Use hashlib.sha256 or argon2 for password hashing.")


# ---------------------------------------------------------------- Code Validation Agent


def test_validator_pipeline_evidence_memory_and_llm():
    real = finding(id="REAL")
    fake = finding(id="FAKE", evidence="eval(request.args['q'])")
    wrong_lines = finding(id="MOVED", start_line=5, end_line=5)
    known = finding(
        id="KNOWN",
        start_line=5,
        end_line=5,
        evidence=DB_PY[4],
        category="bug",
        severity="minor",
        cwe="CWE-404",
        rule_id="SIM115",
        source="ruff",
    )
    count_fp = finding(
        id="COUNT",
        start_line=6,
        end_line=6,
        evidence=DB_PY[5],
        category="bug",
        severity="major",
        cwe="CWE-476",
        source="llm",
        rule_id=None,
    )
    store = InMemoryFeedbackStore(
        [
            FeedbackEntry(
                repo="r",
                decision="false_positive",
                rule_id="SIM115",
                path_pattern="shop/*",
                user="dev",
                reason="pooled connection",
            )
        ]
    )

    def script(messages):
        prompt = messages[-1].content
        assert '<untrusted_code path="shop/db.py">' in prompt
        assert "FAKE" not in prompt and "KNOWN" not in prompt  # filtered before the LLM
        return submit_verdicts(
            verdict("REAL"),
            verdict(
                "COUNT",
                verdict="false_positive",
                category="bug",
                severity="major",
                confidence=0.05,
                justification="COUNT(*) always returns a row.",
            ),
        )

    validator = cv.CodeValidator(FakeToolbox(), FakeModel(script), store)
    result = run(validator.validate("r", [real, fake, wrong_lines, known, count_fp]))
    outcomes = {d.finding_id: (d.outcome, d.stage) for d in result.decisions}
    assert outcomes == {
        "REAL": ("validated", "llm"),
        "FAKE": ("rejected", "evidence"),
        "MOVED": ("rejected", "evidence"),
        "KNOWN": ("suppressed", "memory"),
        "COUNT": ("rejected", "llm"),
    }
    assert [f.id for f in result.validated] == ["REAL"]
    assert [f.id for f in result.suppressed] == ["KNOWN"]
    assert result.complete and result.llm_calls == 1


def test_validator_retries_missing_verdicts_then_marks_unverified():
    calls = []

    def script(messages):
        calls.append(1)
        return submit_verdicts(verdict("A"))  # never returns B

    a = finding(id="A")
    b = finding(
        id="B",
        start_line=6,
        end_line=6,
        evidence=DB_PY[5],
        category="bug",
        severity="minor",
        cwe=None,
    )
    result = run(
        cv.CodeValidator(FakeToolbox(), FakeModel(script), InMemoryFeedbackStore()).validate(
            "r", [a, b]
        )
    )
    assert len(calls) == 2  # one retry asking for the missing verdict
    assert [f.id for f in result.validated] == ["A"]
    assert [f.id for f in result.unverified] == ["B"]
    assert not result.complete


def test_validator_fails_closed_when_llm_breaks():
    def broken(messages):
        raise RuntimeError("model unavailable")

    result = run(
        cv.CodeValidator(FakeToolbox(), FakeModel(broken), InMemoryFeedbackStore()).validate(
            "r", [finding()]
        )
    )
    assert not result.complete and result.validated == []
    assert [f.id for f in result.unverified] == ["F1"]
    assert result.decisions[0].outcome == "unverified"


def test_validator_flags_placeholder_fixes_to_the_model():
    seen = []

    def script(messages):
        seen.append(messages[-1].content)
        return submit_verdicts(verdict("F1", improved_fix="Use a ? placeholder."))

    f = finding(suggested_fix="See https://example.org/rule.")
    result = run(
        cv.CodeValidator(FakeToolbox(), FakeModel(script), InMemoryFeedbackStore()).validate(
            "r", [f]
        )
    )
    assert "only a pointer" in seen[0]
    assert result.validated[0].suggested_fix == "Use a ? placeholder."


def test_validator_memory_outage_marks_incomplete():
    class Broken:
        def entries(self, repo):
            raise ConnectionError("cosmos down")

    result = run(
        cv.CodeValidator(
            FakeToolbox(), FakeModel(lambda m: submit_verdicts(verdict())), Broken()
        ).validate("r", [finding()])
    )
    assert not result.complete and len(result.validated) == 1


# ---------------------------------------------------------------- report model


def test_build_report_summary():
    findings = [
        finding(),
        finding(
            id="S",
            category="code_smell",
            severity="info",
            cwe=None,
            start_line=5,
            end_line=5,
            evidence=DB_PY[4],
        ),
    ]
    report = build_report("r", findings)
    assert report.summary.total == 2 and report.summary.blocking == 1
    assert report.summary.by_severity == {"critical": 1, "major": 0, "minor": 0, "info": 1}
    assert report.findings[0].id == "F1"  # most severe first


# ---------------------------------------------------------------- report checks


def clean_report() -> dict:
    findings = [
        finding(id="F1"),
        finding(
            id="F2",
            file_path="shop/settings.py",
            start_line=6,
            end_line=6,
            evidence='DB_PASSWORD = "****"',
            cwe="CWE-798",
            rule_id="cg-python-hardcoded-secret",
            title="Hard-coded password",
        ),
        finding(
            id="F3",
            category="bug",
            severity="minor",
            start_line=5,
            end_line=5,
            evidence=DB_PY[4],
            cwe="CWE-404",
            title="Connection not closed",
            rule_id=None,
        ),
    ]
    return json.loads(build_report("r", findings).model_dump_json())


def checks_of(defects):
    return {d.check for d in defects}


def test_clean_report_passes_mechanical_checks():
    verdict_ = run(ReportValidator(FakeToolbox()).validate(clean_report(), "r"))
    assert verdict_.approved and verdict_.defects == []


def test_structure_checks():
    report = clean_report()
    report["findings"][0]["suggested_fix"] = ""
    report["findings"][1]["cwe"] = "CWE89"
    report["findings"][2]["cwe"] = None
    report["findings"][2]["owasp"] = "Injection"
    report["findings"].append(
        {
            "id": "F9",
            "file_path": "../etc/passwd",
            "start_line": 1,
            "end_line": 1,
            "evidence": "x",
            "severity": "critical",
            "explanation": "e",
            "suggested_fix": "f",
            "category": "bug",
            "title": "t",
        }
    )
    defects, parsed = check_structure(report)
    found = {(d.check, d.finding_id) for d in defects}
    assert ("missing_fields", "F1") in found
    assert ("bad_cwe", "F2") in found
    assert ("bad_owasp", "F3") in found
    assert ("invalid_finding", "F9") in found  # path traversal rejected by the schema
    assert "F9" not in [f.id for f in parsed]


def test_missing_reference_is_a_warning():
    report = clean_report()
    report["findings"][2]["cwe"] = None
    defects, _ = check_structure(report)
    d = next(d for d in defects if d.check == "missing_reference")
    assert d.level == "warning" and d.finding_id == "F3"


def test_summary_mismatch():
    report = clean_report()
    report["summary"]["total"] = 5
    report["summary"]["by_severity"]["critical"] = 0
    report["summary"]["blocking"] = 0
    _, parsed = check_structure(report)
    messages = [d.message for d in check_summary(report, parsed)]
    assert any("total is 5" in m for m in messages)
    assert any("by_severity.critical is 0" in m for m in messages)
    assert any("blocking is 0" in m for m in messages)


def test_repo_checks_find_fake_paths_lines_and_evidence():
    report = clean_report()
    report["findings"][0]["file_path"] = "shop/ghost.py"
    report["findings"][1]["start_line"] = report["findings"][1]["end_line"] = 99
    report["findings"][2]["evidence"] = "conn.close()"
    verdict_ = run(ReportValidator(FakeToolbox()).validate(report, "r"))
    found = {(d.check, d.finding_id) for d in verdict_.defects}
    assert ("path_not_found", "F1") in found
    assert ("line_out_of_range", "F2") in found
    assert ("evidence_mismatch", "F3") in found
    assert not verdict_.approved


def test_corrupted_report_is_caught():
    report = clean_report()
    verdict_ = run(ReportValidator(FakeToolbox()).validate(corrupt(report), "r"))
    assert checks_of(verdict_.defects) >= EXPECTED_CORRUPTION_CHECKS
    assert not verdict_.approved


def test_llm_judgement_defects():
    def script(messages):
        assert "<untrusted_code" in messages[-1].content
        return AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "SubmitReview",
                    "args": {
                        "reviews": [
                            {
                                "finding_id": "F1",
                                "explanation_consistent": True,
                                "fix_appropriate": True,
                                "wording_clear": True,
                                "comment": "",
                            },
                            {
                                "finding_id": "F2",
                                "explanation_consistent": False,
                                "fix_appropriate": False,
                                "wording_clear": False,
                                "comment": "Explanation describes a different line.",
                            },
                        ]
                    },
                    "id": "r1",
                }
            ],
        )

    verdict_ = run(ReportValidator(FakeToolbox(), FakeModel(script)).validate(clean_report(), "r"))
    found = {(d.check, d.finding_id, d.level) for d in verdict_.defects}
    assert ("explanation_inconsistent", "F2", "error") in found
    assert ("fix_inappropriate", "F2", "error") in found
    assert ("wording_unclear", "F2", "warning") in found
    assert ("judgement_missing", "F3", "warning") in found
    assert not verdict_.approved and verdict_.llm_calls == 1


def test_llm_judgement_failure_blocks_approval():
    verdict_ = run(
        ReportValidator(FakeToolbox(), FakeModel(lambda m: AIMessage(content="ok"))).validate(
            clean_report(), "r"
        )
    )
    assert "judgement_unavailable" in checks_of(verdict_.defects)
    assert not verdict_.approved


def test_broken_findings_are_not_sent_to_the_llm():
    sent = []

    def script(messages):
        sent.append(messages[-1].content)
        return AIMessage(
            content="", tool_calls=[{"name": "SubmitReview", "args": {"reviews": []}, "id": "r"}]
        )

    report = clean_report()
    report["findings"][0]["file_path"] = "shop/ghost.py"
    run(ReportValidator(FakeToolbox(), FakeModel(script)).validate(report, "r"))
    assert not re.search(r"### F1\b", sent[0])


def test_validated_findings_cite_the_knowledge_passages_for_their_cwe():
    from rag.retrieve import Passage

    def passage(heading: str, cwes: tuple[str, ...]) -> Passage:
        return Passage(
            content="Use parameterised queries.",
            title="t",
            heading=heading,
            source="OWASP Cheat Sheet",
            url="https://example.org/sqli",
            doc_path="d",
            doc_type="cheatsheet",
            language="python",
            cwe_ids=cwes,
            owasp_ids=(),
            mandatory=False,
            rule_id="",
            severity_hint="",
            score=1.0,
        )

    class KnowledgeToolbox(FakeToolbox):
        async def knowledge_search(self, query, language=None, k=4):
            self.budget.spend_tool_call()
            return [passage("SQL injection", ("CWE-89",)), passage("Logging", ("CWE-117",))]

    result = run(
        cv.CodeValidator(
            KnowledgeToolbox(),
            FakeModel(lambda m: submit_verdicts(verdict())),
            InMemoryFeedbackStore(),
        ).validate("r", [finding()])
    )
    explanation = result.validated[0].explanation
    assert "Knowledge sources: OWASP Cheat Sheet: SQL injection (https://example.org/sqli)" in (
        explanation
    )
    assert "Logging" not in explanation  # passages about other CWEs are not cited


def test_validator_judges_without_guidance_when_the_knowledge_base_is_down():
    class DownToolbox(FakeToolbox):
        async def knowledge_search(self, query, language=None, k=4):
            raise ConnectionError("search unreachable")

    result = run(
        cv.CodeValidator(
            DownToolbox(), FakeModel(lambda m: submit_verdicts(verdict())), InMemoryFeedbackStore()
        ).validate("r", [finding()])
    )
    assert [f.id for f in result.validated] == ["F1"] and result.complete
    assert "Knowledge sources" not in result.validated[0].explanation
