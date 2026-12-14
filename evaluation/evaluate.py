"""Score scanner output against the seeded ground truth (project guide, section 8.2).

Usage:
    python -m evaluation.evaluate findings.json [--tolerance 3] [--any-category] [--strict]

findings.json is either a list of Finding objects or a report with a "findings" key.
A finding matches a planted defect when it is in the same file, its line range
(widened by the tolerance) covers the defect's line, and the category agrees.
Each planted defect can be matched once; extra findings count as false positives.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from common.models import Category, Finding

DEFAULT_GROUND_TRUTH = Path(__file__).with_name("ground_truth.csv")

# Targets from the project guide, section 1.6 and 8.2
TARGET_RECALL = 0.80
TARGET_VULN_RECALL = 0.90
TARGET_PRECISION = 0.80


@dataclass(frozen=True)
class Truth:
    id: str
    file: str
    line: int
    category: Category
    severity: str
    cwe: str
    title: str
    snippet: str


@dataclass
class Score:
    matched: dict[str, str] = field(default_factory=dict)  # truth id -> finding id
    missed: list[Truth] = field(default_factory=list)
    false_positives: list[Finding] = field(default_factory=list)
    truth: list[Truth] = field(default_factory=list)

    @property
    def tp(self) -> int:
        return len(self.matched)

    @property
    def fp(self) -> int:
        return len(self.false_positives)

    @property
    def fn(self) -> int:
        return len(self.missed)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    def recall_for(self, category: Category) -> float:
        ids = [t.id for t in self.truth if t.category is category]
        return sum(1 for i in ids if i in self.matched) / len(ids) if ids else 0.0

    def meets_targets(self) -> bool:
        return (
            self.recall >= TARGET_RECALL
            and self.recall_for(Category.VULNERABILITY) >= TARGET_VULN_RECALL
            and self.precision >= TARGET_PRECISION
        )


def load_ground_truth(path: Path = DEFAULT_GROUND_TRUTH) -> list[Truth]:
    with path.open(newline="", encoding="utf-8") as fh:
        return [
            Truth(
                id=row["id"],
                file=row["file"],
                line=int(row["line"]),
                category=Category(row["category"]),
                severity=row["severity"],
                cwe=row["cwe"],
                title=row["title"],
                snippet=row["snippet"],
            )
            for row in csv.DictReader(fh)
        ]


def load_findings(path: Path) -> list[Finding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data["findings"] if isinstance(data, dict) else data
    return [Finding.model_validate(item) for item in items]


def score(
    findings: list[Finding],
    truth: list[Truth],
    *,
    tolerance: int = 3,
    match_category: bool = True,
) -> Score:
    result = Score(truth=list(truth))
    open_truth = {t.id: t for t in truth}
    # Strongest findings claim a defect first, so a duplicate weak one becomes the false positive.
    ordered = sorted(findings, key=lambda f: (-f.severity.rank, -f.confidence, f.id))
    for finding in ordered:
        candidates = [
            t
            for t in open_truth.values()
            if t.file == finding.file_path
            and finding.start_line - tolerance <= t.line <= finding.end_line + tolerance
            and (not match_category or t.category is finding.category)
        ]
        if not candidates:
            result.false_positives.append(finding)
            continue
        best = min(candidates, key=lambda t: abs(t.line - finding.start_line))
        result.matched[best.id] = finding.id
        del open_truth[best.id]
    result.missed = sorted(open_truth.values(), key=lambda t: t.id)
    return result


def format_report(s: Score) -> str:
    lines = [
        f"Matched {s.tp} of {s.tp + s.fn} planted defects; {s.fp} false positive(s).",
        f"Precision {s.precision:.0%}  Recall {s.recall:.0%}  F1 {s.f1:.2f}",
        "Recall by category: "
        + ", ".join(
            f"{c.value} {s.recall_for(c):.0%}"
            for c in Category
            if any(t.category is c for t in s.truth)
        ),
        f"Targets met: {'yes' if s.meets_targets() else 'no'} "
        f"(recall >= {TARGET_RECALL:.0%}, vulnerability recall >= {TARGET_VULN_RECALL:.0%}, "
        f"precision >= {TARGET_PRECISION:.0%})",
    ]
    if s.missed:
        lines.append("Missed:")
        lines += [f"  {t.id} {t.file}:{t.line} {t.category.value} - {t.title}" for t in s.missed]
    if s.false_positives:
        lines.append("False positives:")
        lines += [
            f"  {f.id} {f.file_path}:{f.start_line} {f.category.value} - {f.title}"
            for f in s.false_positives
        ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("findings", type=Path)
    parser.add_argument("--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH)
    parser.add_argument("--tolerance", type=int, default=3, help="lines of slack either side")
    parser.add_argument("--any-category", action="store_true", help="match on location only")
    parser.add_argument("--strict", action="store_true", help="exit 1 if targets are not met")
    args = parser.parse_args(argv)

    s = score(
        load_findings(args.findings),
        load_ground_truth(args.ground_truth),
        tolerance=args.tolerance,
        match_category=not args.any_category,
    )
    print(format_report(s))
    return 1 if args.strict and not s.meets_targets() else 0


if __name__ == "__main__":
    sys.exit(main())
