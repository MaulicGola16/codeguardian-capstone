"""HTML report rendering (Phase 14): sections, escaping, secret masking."""

from __future__ import annotations

from common.report import build_report
from common.report_html import render_html, risk_rating

SECTIONS = [
    "1. Executive summary",
    "2. Scope and method",
    "3. Findings overview",
    "4. Detailed findings",
    "5. Suppressed findings",
    "6. Dependency and secret scan",
    "7. Code quality",
    "8. Recommendations",
    "9. Validation record",
    "Appendix",
]


def report_dict(findings, **extra) -> dict:
    return {**build_report("demo", findings).model_dump(mode="json"), **extra}


def test_every_section_of_the_specification_is_rendered(make_finding):
    page = render_html(report_dict([make_finding()]))
    positions = [page.index(s) for s in SECTIONS]
    assert positions == sorted(positions)
    assert page.startswith("<!DOCTYPE html>") and "<script" not in page


def test_values_are_escaped(make_finding):
    f = make_finding(title="<img src=x onerror=alert(1)>", evidence="<script>x()</script>")
    page = render_html(report_dict([f]))
    assert "<img src=x" not in page and "<script>x()" not in page
    assert "&lt;img src=x onerror=alert(1)&gt;" in page


def test_secrets_are_masked_in_evidence_and_raw_json(make_finding):
    key = "ghp_" + "A" * 36
    f = make_finding(
        id="CG-SECRET",
        title="A credential is hard-coded in source",
        evidence=f'TOKEN = "{key}"',
        cwe="CWE-798",
        source="gitleaks",
    )
    page = render_html(report_dict([f]))
    assert key not in page
    assert "Secrets (masked)" in page and "gh*_****" in page


def test_recommendations_order_blocking_first(make_finding):
    crit = make_finding(id="CG-CRIT")
    smell = make_finding(id="CG-SMELL", category="code_smell", severity="minor")
    page = render_html(report_dict([smell, crit]))
    plan = page[page.index("8. Recommendations") :]
    assert plan.index("CG-CRIT") < plan.index("Fix next") < plan.index("CG-SMELL")


def test_scope_and_validation_record_when_present(make_finding):
    page = render_html(
        report_dict(
            [make_finding()],
            scope={
                "files_total": 9,
                "source_files": 7,
                "scanned_files": None,
                "reviewed_by_llm": ["shop/db.py"],
                "skipped": [{"path": "big.py", "reason": "too large"}],
                "static_tools": [{"tool": "semgrep", "status": "ok", "findings": 3}],
                "limits": {"max_files": 200},
            },
            validation={
                "code_validation": {"candidates": 3, "validated": 2, "rejected": 1},
                "report_validation": {"status": "approved", "rebuilds": 1, "defects": []},
            },
            config={"model": "gpt-4.1-mini"},
        )
    )
    assert "big.py" in page and "too large" in page and "semgrep" in page
    assert "<b>approved</b> after 1 rebuild(s)" in page
    assert "gpt-4.1-mini" in page


def test_risk_rating(make_finding):
    assert risk_rating([]) == "none"
    assert risk_rating([make_finding().model_dump(mode="json")]) == "high"
    major = make_finding(severity="major").model_dump(mode="json")
    assert risk_rating([major]) == "medium"
    smell = make_finding(category="code_smell", severity="critical").model_dump(mode="json")
    assert risk_rating([smell]) == "low"
