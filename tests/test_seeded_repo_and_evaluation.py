from collections import Counter
from pathlib import Path

import pytest

from common.models import Category, Finding
from evaluation.evaluate import load_ground_truth, score

SEEDED = Path(__file__).resolve().parents[1] / "evaluation" / "seeded_repo"
TRUTH = load_ground_truth()


@pytest.mark.parametrize("t", TRUTH, ids=lambda t: t.id)
def test_ground_truth_line_points_at_the_defect(t):
    lines = (SEEDED / t.file).read_text(encoding="utf-8").splitlines()
    assert t.snippet in lines[t.line - 1]


def test_seeded_repo_has_the_minimum_defects_from_the_guide():
    cwes = Counter(t.cwe for t in TRUTH)
    cats = Counter(t.category for t in TRUTH)
    assert cwes["CWE-89"] + cwes["CWE-78"] >= 4  # SQL or command injection
    assert cwes["CWE-798"] >= 2  # hard-coded secrets
    assert cwes["CWE-502"] + cwes["CWE-327"] + cwes["CWE-328"] >= 2  # deserialisation / crypto
    assert cwes["CWE-1395"] >= 1  # vulnerable dependency
    assert cats[Category.BUG] >= 5
    assert cats[Category.CODE_SMELL] >= 10


def test_ground_truth_ids_are_unique():
    assert len({t.id for t in TRUTH}) == len(TRUTH)


def _finding_for(t, **overrides) -> Finding:
    data = {
        "id": f"F-{t.id}",
        "category": t.category,
        "severity": t.severity,
        "title": t.title,
        "file_path": t.file,
        "start_line": t.line,
        "end_line": t.line,
        "evidence": t.snippet,
        "explanation": "test",
        "suggested_fix": "test",
    }
    data.update(overrides)
    return Finding.model_validate(data)


def test_perfect_findings_score_full_marks():
    s = score([_finding_for(t) for t in TRUTH], TRUTH)
    assert (s.precision, s.recall, s.f1) == (1.0, 1.0, 1.0)
    assert s.meets_targets()


def test_line_tolerance_and_category_matching():
    t = TRUTH[0]
    near = _finding_for(t, start_line=t.line + 2, end_line=t.line + 2)
    far = _finding_for(t, id="far", start_line=t.line + 9, end_line=t.line + 9)
    wrong_kind = _finding_for(t, id="kind", category="code_smell", severity="info")
    s = score([near, far, wrong_kind], [t])
    assert s.matched == {t.id: near.id}
    assert {f.id for f in s.false_positives} == {"far", "kind"}


def test_duplicate_findings_count_once():
    t = TRUTH[0]
    s = score([_finding_for(t), _finding_for(t, id="dup", confidence=0.1)], [t])
    assert s.tp == 1 and s.fp == 1 and s.precision == 0.5


def test_no_findings_scores_zero():
    s = score([], TRUTH)
    assert s.recall == 0.0 and s.precision == 0.0 and not s.meets_targets()
