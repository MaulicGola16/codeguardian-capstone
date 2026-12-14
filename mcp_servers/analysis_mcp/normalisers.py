"""Turn each analyser's JSON output into Finding objects. No LLM involved.

Evidence is always re-read from the file itself (not copied from tool output),
so it is the exact code at the reported lines. Anything that looks like a
secret is masked before it leaves this module.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from common.logging import mask_secrets
from common.models import Category, Finding, Severity

MAX_EVIDENCE_LINES = 10

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_OWASP_RE = re.compile(r"^(A(?:0[1-9]|10):20\d{2})\s*-?\s*(.*)$")


class SourceReader:
    """Reads lines from the scanned repository, with caching and path checks."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._cache: dict[str, list[str]] = {}

    def rel(self, path: str) -> str | None:
        """Repo-relative '/' path, or None if the tool reported a path outside the repo."""
        p = Path(path.replace("\\", "/"))
        p = (p if p.is_absolute() else self.root / p).resolve()
        try:
            return p.relative_to(self.root).as_posix()
        except ValueError:
            return None

    def lines(self, rel: str, start: int, end: int) -> str:
        if rel not in self._cache:
            try:
                text = (self.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            self._cache[rel] = text.splitlines()
        end = min(end, start + MAX_EVIDENCE_LINES - 1)
        return "\n".join(self._cache[rel][start - 1 : end])


def parse_cwe(values: Iterable[str] | str | int | None) -> str | None:
    if values is None:
        return None
    if isinstance(values, int):
        return f"CWE-{values}"
    items = [values] if isinstance(values, str) else list(values)
    for item in items:
        m = _CWE_RE.search(str(item))
        if m:
            return f"CWE-{m.group(1)}"
    return None


def parse_owasp(values: Iterable[str] | str | None) -> str | None:
    if not values:
        return None
    items = [values] if isinstance(values, str) else list(values)
    for item in items:
        m = _OWASP_RE.match(str(item).strip())
        if m:
            return f"{m.group(1)} {m.group(2)}".strip()
    return None


def _first_sentence(text: str, limit: int = 120) -> str:
    sentence = re.split(r"(?<=[.!?])\s", text.strip(), maxsplit=1)[0].rstrip(".")
    return sentence[:limit] or "Issue reported by static analysis"


def make_finding(
    reader: SourceReader,
    *,
    source: str,
    rule_id: str,
    category: Category,
    severity: Severity,
    path: str,
    start: int,
    end: int | None,
    title: str,
    explanation: str,
    suggested_fix: str,
    cwe: str | None = None,
    owasp: str | None = None,
    fallback_evidence: str = "",
) -> Finding | None:
    rel = reader.rel(path)
    if rel is None or start < 1:
        return None
    end = max(start, end or start)
    evidence = reader.lines(rel, start, end) or fallback_evidence
    if not evidence.strip():
        return None
    finding = Finding(
        id="pending",
        category=category,
        severity=severity,
        title=title,
        file_path=rel,
        start_line=start,
        end_line=end,
        evidence=mask_secrets(evidence),
        explanation=mask_secrets(explanation),
        rule_id=rule_id,
        cwe=cwe,
        owasp=owasp,
        suggested_fix=suggested_fix,
        source=source,
    )
    return finding.model_copy(update={"id": f"{source}-{finding.fingerprint()[:10]}"})


# ----- Semgrep ---------------------------------------------------------------------------

_SEMGREP_SEVERITY = {"ERROR": Severity.CRITICAL, "WARNING": Severity.MAJOR, "INFO": Severity.MINOR}


def from_semgrep(data: dict, reader: SourceReader) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        rule = r["check_id"].rsplit(".", 1)[-1]
        security = meta.get("category") == "security" or "cwe" in meta
        f = make_finding(
            reader,
            source="semgrep",
            rule_id=rule,
            category=Category.VULNERABILITY if security else Category.BUG,
            severity=_SEMGREP_SEVERITY.get(extra.get("severity", ""), Severity.MINOR),
            path=r["path"],
            start=r["start"]["line"],
            end=r["end"]["line"],
            title=_first_sentence(extra.get("message", rule)),
            explanation=extra.get("message", ""),
            suggested_fix=meta.get("fix") or f"See the guidance for rule {rule}.",
            cwe=parse_cwe(meta.get("cwe")),
            owasp=parse_owasp(meta.get("owasp")),
        )
        if f:
            out.append(f)
    return out


# ----- Bandit ----------------------------------------------------------------------------

_BANDIT_SEVERITY = {"HIGH": Severity.CRITICAL, "MEDIUM": Severity.MAJOR, "LOW": Severity.MINOR}
# Import-only warnings ("consider the security implications of importing X") repeat
# the finding at the real call site, so they are dropped. B101 is assert, fine in tests.
BANDIT_IGNORED = {"B101", "B403", "B404"}


def from_bandit(data: dict, reader: SourceReader) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        if r.get("test_id") in BANDIT_IGNORED:
            continue
        line_range = r.get("line_range") or [r["line_number"]]
        f = make_finding(
            reader,
            source="bandit",
            rule_id=r["test_id"],
            category=Category.VULNERABILITY,
            severity=_BANDIT_SEVERITY.get(r.get("issue_severity", ""), Severity.MINOR),
            path=r["filename"],
            start=r["line_number"],
            end=max(line_range),
            title=_first_sentence(r.get("issue_text", r["test_id"])),
            explanation=f"{r.get('issue_text', '')} (bandit confidence: "
            f"{r.get('issue_confidence', 'unknown').lower()})",
            suggested_fix=f"See {r.get('more_info', 'the Bandit documentation')}.",
            cwe=parse_cwe((r.get("issue_cwe") or {}).get("id")),
        )
        if f:
            out.append(f)
    return out


# ----- Ruff ------------------------------------------------------------------------------

# Rules that point at real bugs or errors; everything else Ruff reports is a code smell.
_RUFF_BUGS: dict[str, tuple[Category, Severity, str | None]] = {
    "B006": (Category.BUG, Severity.MAJOR, None),  # mutable default argument
    "B008": (Category.BUG, Severity.MINOR, None),  # call in default argument
    "B023": (Category.BUG, Severity.MAJOR, None),  # loop variable captured late
    "E722": (Category.BUG, Severity.MINOR, "CWE-396"),  # bare except
    "SIM115": (Category.BUG, Severity.MINOR, "CWE-775"),  # file opened without close
    "F821": (Category.ERROR, Severity.MAJOR, None),  # undefined name
    "E999": (Category.ERROR, Severity.MAJOR, None),  # syntax error (older Ruff)
}

# What the linter checks. Bugs above, plus smells: unused code, None comparison,
# ambiguous names, complexity and long parameter lists.
RUFF_SELECT = "F401,F841,F821,E711,E722,E741,B006,B008,B023,SIM115,C901,PLR0913"


def from_ruff(data: list, reader: SourceReader) -> list[Finding]:
    out = []
    for r in data:
        code = r.get("code") or "syntax-error"
        category, severity, cwe = _RUFF_BUGS.get(
            code,
            (Category.ERROR, Severity.MAJOR, None)
            if code == "syntax-error"
            else (Category.CODE_SMELL, Severity.INFO, None),
        )
        fix = (r.get("fix") or {}).get("message")
        f = make_finding(
            reader,
            source="ruff",
            rule_id=code,
            category=category,
            severity=severity,
            path=r["filename"],
            start=r["location"]["row"],
            end=r.get("end_location", {}).get("row"),
            title=_first_sentence(r.get("message", code)),
            explanation=r.get("message", ""),
            suggested_fix=fix or f"See {r.get('url') or 'the Ruff rule documentation'}.",
            cwe=cwe,
        )
        if f:
            out.append(f)
    return out


# ----- pip-audit -------------------------------------------------------------------------


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def from_pip_audit(data: dict, reader: SourceReader, requirements_path: str) -> list[Finding]:
    rel = reader.rel(requirements_path)
    if rel is None:
        return []
    text = (reader.root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    out = []
    for dep in data.get("dependencies", []):
        vulns = {v["id"]: v for v in dep.get("vulns", [])}  # pip-audit can repeat an id
        if not vulns:
            continue
        name, version = dep["name"], dep.get("version", "?")
        line = next(
            (
                n
                for n, t in enumerate(text, 1)
                if _canonical(re.split(r"[<>=!~;\[ ]", t.strip(), maxsplit=1)[0])
                == _canonical(name)
            ),
            1,
        )
        ids = sorted({a for v in vulns.values() for a in [v["id"], *v.get("aliases", [])]})
        fixes = sorted({fv for v in vulns.values() for fv in v.get("fix_versions", [])})
        f = make_finding(
            reader,
            source="pip-audit",
            rule_id=", ".join(sorted(vulns)),
            category=Category.VULNERABILITY,
            severity=Severity.MAJOR,
            path=rel,
            start=line,
            end=line,
            title=f"Vulnerable dependency {name} {version}",
            explanation=f"{name} {version} has known vulnerabilities: {', '.join(ids)}. "
            + _first_sentence(next(iter(vulns.values())).get("description", ""), 300),
            suggested_fix=f"Upgrade {name} to {fixes[-1]} or later."
            if fixes
            else f"No fixed release yet; remove {name} or isolate its use.",
            cwe="CWE-1395",
            owasp="A06:2021 Vulnerable and Outdated Components",
        )
        if f:
            out.append(f)
    return out


# ----- Gitleaks --------------------------------------------------------------------------


def from_gitleaks(data: list, reader: SourceReader) -> list[Finding]:
    out = []
    for r in data or []:
        f = make_finding(
            reader,
            source="gitleaks",
            rule_id=r.get("RuleID", "gitleaks"),
            category=Category.VULNERABILITY,
            severity=Severity.CRITICAL,
            path=r["File"],
            start=r.get("StartLine", 1),
            end=r.get("EndLine"),
            title=f"Hard-coded secret ({r.get('Description') or r.get('RuleID', 'secret')})",
            explanation="A credential is committed to the repository. Treat it as exposed: "
            "rotate it, then load it from Key Vault or the environment.",
            suggested_fix="Remove the value from code, rotate it, and read it from Key Vault.",
            cwe="CWE-798",
            owasp="A07:2021 Identification and Authentication Failures",
        )
        if f:
            out.append(f)
    return out


# ----- merging duplicates across tools ---------------------------------------------------

_SOURCE_PRIORITY = {"semgrep": 0, "gitleaks": 1, "bandit": 2, "pip-audit": 3, "ruff": 4}


def dedupe(findings: Iterable[Finding]) -> list[Finding]:
    """Merge the same issue reported by several tools at the same line.

    Vulnerabilities merge on (file, line); other findings also need the same rule.
    The worst severity wins, then the most informative tool (Semgrep first).
    """
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        key: tuple = (f.file_path, f.start_line, f.category)
        if f.category is not Category.VULNERABILITY:
            key += (f.rule_id,)
        groups.setdefault(key, []).append(f)
    merged = []
    for group in groups.values():
        group.sort(key=lambda f: (-f.severity.rank, _SOURCE_PRIORITY.get(f.source or "", 9)))
        best = group[0]
        others = sorted({f"{f.source} {f.rule_id}" for f in group[1:]})
        if others:
            best = best.model_copy(
                update={
                    "explanation": f"{best.explanation} Also reported by: {', '.join(others)}.",
                    "cwe": best.cwe or next((f.cwe for f in group if f.cwe), None),
                    "owasp": best.owasp or next((f.owasp for f in group if f.owasp), None),
                }
            )
        merged.append(best)
    return sorted(merged, key=lambda f: (f.file_path, f.start_line, -f.severity.rank))
