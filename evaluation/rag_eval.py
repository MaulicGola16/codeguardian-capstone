"""Retrieval test for the RAG knowledge base (Phase 4 checkpoint).

    python -m evaluation.rag_eval                 # uses the configured Azure index
    python -m evaluation.rag_eval --k 5 --out evaluation/results/rag_retrieval_results.csv

A question passes when at least one of the top-k passages comes from one of the expected
documents and, if an expected CWE is given, is tagged with one of those CWEs. The
checkpoint is at least 9 of 10 questions passing.
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from rag.retrieve import DEFAULT_K, Passage

HERE = Path(__file__).parent
QUESTIONS = HERE / "rag_questions.csv"
RESULTS = HERE / "results" / "rag_retrieval_results.csv"
TARGET = 9


@dataclass(frozen=True)
class Question:
    id: str
    question: str
    language: str | None
    expected_docs: frozenset[str]
    expected_cwe: frozenset[str]


@dataclass(frozen=True)
class QuestionResult:
    question: Question
    passed: bool
    hit_rank: int | None
    top_citation: str
    hit_citation: str
    returned: int


def load_questions(path: Path = QUESTIONS) -> list[Question]:
    with path.open(encoding="utf-8", newline="") as f:
        return [
            Question(
                id=row["id"],
                question=row["question"],
                language=row["language"] or None,
                expected_docs=frozenset(d for d in row["expected_docs"].split("|") if d),
                expected_cwe=frozenset(c for c in row["expected_cwe"].split("|") if c),
            )
            for row in csv.DictReader(f)
        ]


def is_hit(passage: Passage, q: Question) -> bool:
    if passage.doc_path not in q.expected_docs:
        return False
    return not q.expected_cwe or bool(q.expected_cwe & set(passage.cwe_ids))


def evaluate(
    questions: list[Question],
    search: Callable[[str, str | None, int], list[Passage]],
    k: int = DEFAULT_K,
) -> list[QuestionResult]:
    results = []
    for q in questions:
        passages = search(q.question, q.language, k)
        rank = next((i for i, p in enumerate(passages, 1) if is_hit(p, q)), None)
        results.append(
            QuestionResult(
                question=q,
                passed=rank is not None,
                hit_rank=rank,
                top_citation=passages[0].citation if passages else "",
                hit_citation=passages[rank - 1].citation if rank else "",
                returned=len(passages),
            )
        )
    return results


def write_results(results: list[QuestionResult], path: Path, k: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(
            ["id", "question", "language", "k", "passed", "hit_rank", "hit_source", "top_source"]
        )
        for r in results:
            q = r.question
            w.writerow(
                [
                    q.id,
                    q.question,
                    q.language or "",
                    k,
                    "yes" if r.passed else "no",
                    r.hit_rank or "",
                    r.hit_citation,
                    r.top_citation,
                ]
            )


def format_report(results: list[QuestionResult]) -> str:
    lines = []
    for r in results:
        mark = "PASS" if r.passed else "FAIL"
        rank = f"rank {r.hit_rank}" if r.hit_rank else "no hit"
        lines.append(f"{r.question.id} {mark} ({rank})  {r.question.question}")
        lines.append(f"      -> {r.hit_citation or r.top_citation}")
    passed = sum(r.passed for r in results)
    verdict = "met" if passed >= TARGET else "NOT met"
    lines.append(f"\n{passed}/{len(results)} questions passed (target {TARGET}/10: {verdict})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--questions", type=Path, default=QUESTIONS)
    parser.add_argument("--k", type=int, default=DEFAULT_K)
    parser.add_argument("--out", type=Path, default=RESULTS)
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    from rag.retrieve import retrieve

    results = evaluate(load_questions(args.questions), retrieve, args.k)
    write_results(results, args.out, args.k)
    print(format_report(results))
    print(f"results written to {args.out}")
    return 0 if sum(r.passed for r in results) >= TARGET else 1


if __name__ == "__main__":
    sys.exit(main())
