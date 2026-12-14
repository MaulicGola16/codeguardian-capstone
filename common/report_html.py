"""HTML rendering of a published scan report (project guide, section 7; Phase 14).

    html = render_html(report)          # report: the JSON the Orchestrator stores

One self-contained, printable page (inline CSS, no scripts, no external requests) that
follows the report specification: 1 executive summary, 2 scope and method, 3 findings
overview, 4 detailed findings, 5 suppressed findings, 6 dependency and secret scan,
7 code quality, 8 recommendations, 9 validation record, appendix. Every value from the
report is HTML-escaped, and evidence is passed through ``mask_secrets`` so a detected
credential is never shown in full. PDF: print this page (``scripts/render_report.py``).
"""

# ruff: noqa: E501  (HTML templates read better unwrapped)
from __future__ import annotations

import html
import json
from collections import defaultdict

from common.logging import mask_secrets

SEVERITIES = ["critical", "major", "minor", "info"]
CATEGORIES = ["vulnerability", "bug", "error", "code_smell"]
WEIGHT = {"critical": 10, "major": 5, "minor": 2, "info": 1}
SECRET_SOURCES = {"gitleaks"}
DEPENDENCY_SOURCES = {"pip-audit"}

CSS = """
:root { --ink:#1d2433; --muted:#5b6475; --line:#d9dee7; --bg:#f6f7f9;
  --crit:#a61b1b; --major:#c2560c; --minor:#8a6d00; --info:#3d5a80; --ok:#1d7a46; }
* { box-sizing: border-box; }
body { font: 14px/1.5 "Segoe UI", system-ui, sans-serif; color: var(--ink); margin: 0;
  background: #fff; }
main { max-width: 980px; margin: 0 auto; padding: 32px 28px 64px; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 18px; margin: 36px 0 10px; padding-bottom: 6px;
  border-bottom: 2px solid var(--line); break-after: avoid; }
h3 { font-size: 15px; margin: 0 0 6px; }
.sub { color: var(--muted); margin: 0 0 18px; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 12px; font-size: 13px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line);
  vertical-align: top; }
th { background: var(--bg); font-weight: 600; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.tiles { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 12px 0; }
.tile { border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px; }
.tile b { display: block; font-size: 22px; font-variant-numeric: tabular-nums; }
.tile span { color: var(--muted); font-size: 12px; }
.badge { display: inline-block; padding: 1px 7px; border-radius: 10px; font-size: 12px;
  font-weight: 600; color: #fff; }
.critical { background: var(--crit); } .major { background: var(--major); }
.minor { background: var(--minor); } .info { background: var(--info); }
.verdict { display: inline-block; padding: 4px 12px; border-radius: 4px; font-weight: 700;
  color: #fff; }
.verdict.block, .verdict.high, .verdict.critical-risk { background: var(--crit); }
.verdict.medium { background: var(--major); }
.verdict.low { background: var(--minor); }
.verdict.approve, .verdict.none { background: var(--ok); }
.verdict.approve_with_warnings { background: var(--minor); }
.finding { border: 1px solid var(--line); border-radius: 6px; padding: 12px 14px;
  margin: 10px 0; break-inside: avoid; }
.finding dl { display: grid; grid-template-columns: 120px 1fr; gap: 4px 12px; margin: 8px 0 0; }
.finding dt { color: var(--muted); }
.finding dd { margin: 0; white-space: pre-wrap; }
pre, code { font-family: Consolas, "Cascadia Mono", monospace; font-size: 12.5px; }
pre { background: var(--bg); border: 1px solid var(--line); border-radius: 4px;
  padding: 8px 10px; margin: 0; white-space: pre-wrap; word-break: break-word; }
.muted { color: var(--muted); }
.warn { color: var(--crit); font-weight: 600; }
ol.plan li { margin: 4px 0; }
footer { margin-top: 40px; color: var(--muted); font-size: 12px; }
@media print { main { padding: 0; } h2 { margin-top: 24px; } a { color: inherit; } }
"""


def e(value: object) -> str:
    return html.escape("" if value is None else str(value))


def sev_badge(sev: str) -> str:
    return f'<span class="badge {e(sev)}">{e(sev)}</span>'


def location(f: dict) -> str:
    a, b = f.get("start_line"), f.get("end_line")
    lines = f"line {a}" if a == b else f"lines {a} to {b}"
    return f"{f.get('file_path')}, {lines}"


def reference(f: dict) -> str:
    return "; ".join(x for x in (f.get("cwe"), f.get("owasp"), f.get("rule_id")) if x) or "-"


def risk_rating(findings: list[dict]) -> str:
    sev = {f["severity"] for f in findings}
    blocking = any(
        f["category"] != "code_smell" and f["severity"] in ("critical", "major") for f in findings
    )
    if "critical" in sev and blocking:
        return "high"
    if blocking:
        return "medium"
    return "low" if findings else "none"


def is_secret(f: dict) -> bool:
    return f.get("source") in SECRET_SOURCES or f.get("cwe") == "CWE-798"


def is_dependency(f: dict) -> bool:
    return f.get("source") in DEPENDENCY_SOURCES or f.get("cwe") == "CWE-1395"


def table(head: list[str], rows: list[list[str]], num: set[int] | None = None) -> str:
    num = num or set()
    th = "".join(
        f'<th class="num">{h}</th>' if i in num else f"<th>{h}</th>" for i, h in enumerate(head)
    )
    body = "".join(
        "<tr>"
        + "".join(
            f'<td class="num">{c}</td>' if i in num else f"<td>{c}</td>" for i, c in enumerate(r)
        )
        + "</tr>"
        for r in rows
    )
    return f"<table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def finding_card(f: dict, change: str | None) -> str:
    tag = f" · {e(change)}" if change else ""
    return f"""<div class="finding" id="{e(f["id"])}">
<h3>{e(f["id"])}: {e(f["title"])}</h3>
<div>{e(f["category"])} | {sev_badge(f["severity"])} | confidence {float(f.get("confidence") or 0):.2f}{tag}</div>
<dl>
<dt>Location</dt><dd><code>{e(location(f))}</code></dd>
<dt>Evidence</dt><dd><pre>{e(mask_secrets(f.get("evidence", "")))}</pre></dd>
<dt>Explanation</dt><dd>{e(mask_secrets(f.get("explanation", "")))}</dd>
<dt>Reference</dt><dd>{e(reference(f))}</dd>
<dt>Suggested fix</dt><dd><pre>{e(mask_secrets(f.get("suggested_fix", "")))}</pre></dd>
<dt>Source</dt><dd>{e(f.get("source") or "-")}</dd>
</dl></div>"""


def section_summary(r: dict, findings: list[dict]) -> str:
    s = r.get("summary") or {}
    pr = r.get("pr") or {}
    decision = r.get("decision") or {}
    usage = r.get("usage") or {}
    cfg = r.get("config") or {}
    rating = risk_rating(findings)
    target = (
        f"pull request #{e(pr.get('number'))} in {e(pr.get('owner'))}/{e(pr.get('repo'))}, "
        f"head <code>{e((pr.get('head_sha') or '')[:12])}</code>"
        if pr.get("number")
        else e(r.get("repo"))
    )
    gate = ""
    if decision:
        d = decision.get("decision", "")
        reasons = "".join(f"<li>{e(x)}</li>" for x in decision.get("reasons", []))
        gate = (
            f'<p>Gate result: <span class="verdict {e(d)}">{e(d.replace("_", " "))}</span></p>'
            f"<ul>{reasons}</ul>"
        )
    tools = ", ".join(
        e(t.get("tool")) for t in (r.get("scope") or {}).get("static_tools", []) if t.get("tool")
    )
    sev_rows = [[sev_badge(x), str((s.get("by_severity") or {}).get(x, 0))] for x in SEVERITIES]
    cat_rows = [[e(x), str((s.get("by_category") or {}).get(x, 0))] for x in CATEGORIES]
    incomplete = (
        ""
        if r.get("scan_complete")
        else '<p class="warn">The scan did not complete; results are partial.</p>'
    )
    return f"""<h2>1. Executive summary</h2>
<p>Scope: {target} · mode {e(r.get("mode", "full"))} · scanned {e(r.get("generated_at"))}
· report <code>{e(r.get("report_id"))}</code> · scan <code>{e(r.get("scan_id"))}</code></p>
<p>Overall risk: <span class="verdict {e(rating)}">{e(rating)}</span>
&nbsp;Model: {e(cfg.get("model") or "-")} (scanner prompt {e(cfg.get("scanner_prompt_version") or "-")},
RAG top-{e(cfg.get("rag_top_k", "-"))}) · tools: {tools or "-"}</p>
{incomplete}
<div class="tiles">
<div class="tile"><b>{s.get("total", 0)}</b><span>findings</span></div>
<div class="tile"><b>{s.get("blocking", 0)}</b><span>blocking kind (critical/major, not smells)</span></div>
<div class="tile"><b>{s.get("new", 0)} / {s.get("existing", 0)} / {s.get("fixed", 0)}</b><span>new / existing / fixed</span></div>
<div class="tile"><b>{usage.get("input_tokens", 0) + usage.get("output_tokens", 0):,}</b><span>LLM tokens ({usage.get("llm_calls", 0)} calls)</span></div>
</div>
{gate}
<div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
{table(["Severity", "Count"], sev_rows, {1})}{table(["Category", "Count"], cat_rows, {1})}
</div>"""


def section_scope(r: dict) -> str:
    sc = r.get("scope") or {}
    if not sc:
        return "<h2>2. Scope and method</h2><p class=muted>Not recorded for this scan.</p>"
    tools = [
        [e(t.get("tool")), e(t.get("status")), str(t.get("findings", "")), e(t.get("seconds", ""))]
        for t in sc.get("static_tools", [])
    ]
    skipped = [
        [f"<code>{e(x.get('path'))}</code>", e(x.get("reason"))] for x in sc.get("skipped", [])
    ]
    llm = ", ".join(f"<code>{e(p)}</code>" for p in sc.get("reviewed_by_llm") or []) or "-"
    limits = ", ".join(f"{e(k)} {e(v)}" for k, v in (sc.get("limits") or {}).items()) or "-"
    scanned = sc.get("scanned_files")
    scanned_txt = (
        "all files"
        if scanned is None
        else f"{len(scanned)} file(s): " + ", ".join(f"<code>{e(p)}</code>" for p in scanned)
    )
    rag = (r.get("config") or {}).get("rag_top_k")
    return f"""<h2>2. Scope and method</h2>
<p>Repository files: {e(sc.get("files_total"))} ({e(sc.get("source_files"))} source) · scanned:
{scanned_txt}</p>
<p>Reviewed by the LLM scanner (ranked by risk): {llm}</p>
<p>Method: static analysers run once over the scanned files; the highest-risk files are
reviewed by the LLM with read/search tools{"" if rag == 0 else " and the security knowledge base (OWASP, CWE, organisation standards; Azure AI Search)"};
every candidate is re-checked against the source by the Code Validation Agent, and this
report by the Report Validation Agent.</p>
{table(["Tool", "Status", "Findings", "Seconds"], tools, {2, 3}) if tools else ""}
<p>Limits applied: {limits}</p>
{("<p>Skipped:</p>" + table(["File", "Reason"], skipped)) if skipped else "<p>No files skipped.</p>"}"""


def section_overview(r: dict, findings: list[dict]) -> str:
    grid = defaultdict(int)
    for f in findings:
        grid[(f["severity"], f["category"])] += 1
    rows = [
        [
            sev_badge(s),
            *[str(grid[(s, c)]) for c in CATEGORIES],
            str(sum(grid[(s, c)] for c in CATEGORIES)),
        ]
        for s in SEVERITIES
    ]
    files: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        files[f["file_path"]].append(f)
    top = sorted(files.items(), key=lambda kv: (-sum(WEIGHT[f["severity"]] for f in kv[1]), kv[0]))[
        :5
    ]
    top_rows = [
        [
            f"<code>{e(p)}</code>",
            str(len(fs)),
            ", ".join(
                f"{sum(f['severity'] == s for f in fs)} {s}"
                for s in SEVERITIES
                if any(f["severity"] == s for f in fs)
            ),
            str(sum(WEIGHT[f["severity"]] for f in fs)),
        ]
        for p, fs in top
    ]
    s = r.get("summary") or {}
    return f"""<h2>3. Findings overview</h2>
{table(["Severity", *CATEGORIES, "Total"], rows, {1, 2, 3, 4, 5})}
<h3>Top {len(top_rows)} risky files</h3>
{table(["File", "Findings", "By severity", "Risk score"], top_rows, {1, 3}) if top_rows else "<p>None.</p>"}
<p class="muted">Risk score: critical 10, major 5, minor 2, info 1. Change since the last scan:
{s.get("new", 0)} new, {s.get("existing", 0)} existing, {s.get("fixed", 0)} fixed.</p>"""


def section_details(r: dict, findings: list[dict]) -> str:
    changes = r.get("changes") or {}
    cards = "".join(finding_card(f, changes.get(f["id"])) for f in findings)
    return f"<h2>4. Detailed findings</h2>{cards or '<p>No findings.</p>'}"


def section_suppressed(r: dict) -> str:
    sup = r.get("suppressed") or []
    if not sup:
        return "<h2>5. Suppressed findings</h2><p>None.</p>"
    rows = [
        [
            e(f["id"]),
            e(f["title"]),
            f"<code>{e(location(f))}</code>",
            e(f.get("explanation", ""))[-300:],
        ]
        for f in sup
    ]
    return (
        "<h2>5. Suppressed findings</h2><p>Hidden because a developer recorded a false-positive "
        "or accepted-risk decision (who and when are kept with the feedback in memory; the "
        "reason is in the last column).</p>" + table(["Id", "Title", "Location", "Decision"], rows)
    )


def section_deps_secrets(findings: list[dict]) -> str:
    deps = [f for f in findings if is_dependency(f)]
    secrets = [f for f in findings if is_secret(f)]
    dep_rows = [
        [
            e(f["title"]),
            f"<code>{e(location(f))}</code>",
            e(f.get("rule_id")),
            e(f.get("suggested_fix")),
        ]
        for f in deps
    ]
    sec_rows = [
        [
            e(f["title"]),
            f"<code>{e(location(f))}</code>",
            f"<code>{e(mask_secrets(f.get('evidence', '')))}</code>",
        ]
        for f in secrets
    ]
    return f"""<h2>6. Dependency and secret scan</h2>
<h3>Vulnerable packages</h3>
{table(["Package", "Where", "Advisories", "Fix"], dep_rows) if dep_rows else "<p>None found.</p>"}
<h3>Secrets (masked)</h3>
{table(["Finding", "Where", "Evidence (masked)"], sec_rows) if sec_rows else "<p>None found.</p>"}"""


def section_quality(findings: list[dict]) -> str:
    smells = [f for f in findings if f["category"] == "code_smell"]
    per_file: dict[str, int] = defaultdict(int)
    for f in smells:
        per_file[f["file_path"]] += 1
    rows = [
        [e(f["id"]), e(f["title"]), f"<code>{e(location(f))}</code>", sev_badge(f["severity"])]
        for f in smells
    ]
    files = ", ".join(
        f"<code>{e(p)}</code> {n}" for p, n in sorted(per_file.items(), key=lambda kv: -kv[1])
    )
    return f"""<h2>7. Code quality</h2>
<p>{len(smells)} code smell(s){": " + files if files else ""}.</p>
{table(["Id", "Smell", "Location", "Severity"], rows) if rows else ""}"""


def section_plan(findings: list[dict]) -> str:
    def blocking(f: dict) -> bool:
        return f["category"] != "code_smell" and f["severity"] in ("critical", "major")

    first = [f for f in findings if blocking(f)]
    nxt = [
        f
        for f in findings
        if not blocking(f) and f["category"] != "code_smell" and f["severity"] != "info"
    ]
    backlog = [f for f in findings if f not in first and f not in nxt]

    def items(fs: list[dict]) -> str:
        return (
            "".join(
                f'<li><a href="#{e(f["id"])}">{e(f["id"])}</a> {e(f["title"])} '
                f"(<code>{e(f['file_path'])}:{e(f['start_line'])}</code>)</li>"
                for f in fs
            )
            or "<li class=muted>Nothing.</li>"
        )

    return f"""<h2>8. Recommendations</h2>
<h3>Fix first: blocking ({len(first)})</h3><ol class="plan">{items(first)}</ol>
<h3>Fix next: minor bugs, errors and vulnerabilities ({len(nxt)})</h3><ol class="plan">{items(nxt)}</ol>
<h3>Backlog: code smells and info ({len(backlog)})</h3><ol class="plan">{items(backlog)}</ol>"""


def section_validation(r: dict) -> str:
    v = r.get("validation") or {}
    cv = v.get("code_validation") or {}
    rv = v.get("report_validation") or {}
    defects = "".join(
        f"<li>{e(d.get('level'))}: <code>{e(d.get('check'))}</code> {e(d.get('message'))}</li>"
        for d in rv.get("defects", [])
    )
    cv_rows = [[e(k), e(val)] for k, val in cv.items()]
    status = rv.get("status") or "-"
    return f"""<h2>9. Validation record</h2>
<p>Code Validation Agent: every candidate's evidence was matched against the file, then
judged (true/false positive, severity, reachability) with the security knowledge base.</p>
{table(["Measure", "Value"], cv_rows, {1}) if cv_rows else ""}
<p>Report Validation Agent: <b>{e(status)}</b> after {e(rv.get("rebuilds", 0))} rebuild(s).
Mechanical checks: report and finding shape, required fields, CWE/OWASP format and a
reference on every finding, paths exist, lines in range, evidence matches the file,
no duplicates, summary totals and change tags consistent. Judgement checks (LLM):
explanation consistent with the evidence, fix appropriate, wording clear.</p>
{("<ul>" + defects + "</ul>") if defects else "<p>No defects in the approved report.</p>"}"""


def section_appendix(r: dict) -> str:
    cfg = r.get("config") or {}
    hops = [
        [
            e(h.get("agent")),
            e(h.get("skill")),
            e(h.get("via")),
            str(h.get("ms", "")),
            str(
                sum(
                    int((h.get("usage") or {}).get(k, 0)) for k in ("input_tokens", "output_tokens")
                )
            ),
        ]
        for h in r.get("trace") or []
    ]
    raw = {k: v for k, v in r.items() if k not in ("trace",)}
    raw_json = json.dumps(raw, indent=1, default=str)
    return f"""<h2>Appendix</h2>
<h3>Configuration</h3>
{table(["Setting", "Value"], [[e(k), e(v)] for k, v in cfg.items()]) if cfg else "<p>-</p>"}
<h3>Agent trace</h3>
{table(["Agent", "Skill", "Via", "ms", "Tokens"], hops, {3, 4}) if hops else "<p>-</p>"}
<h3>Limitations</h3>
<ul><li>LLM results vary between runs; static-analysis findings are deterministic.</li>
<li>Only the files listed in section 2 were reviewed; skipped files were not analysed by the LLM.</li>
<li>Python only; findings are not proof of exploitability, and no code was executed.</li></ul>
<h3>Raw JSON</h3>
<details><summary>Show the report JSON (secrets masked)</summary><pre>{e(mask_secrets(raw_json))}</pre></details>"""


def render_html(report: dict) -> str:
    findings = list(report.get("findings") or [])
    title = f"CodeGuardian AI report: {report.get('repo', '')}"
    body = "".join(
        [
            section_summary(report, findings),
            section_scope(report),
            section_overview(report, findings),
            section_details(report, findings),
            section_suppressed(report),
            section_deps_secrets(findings),
            section_quality(findings),
            section_plan(findings),
            section_validation(report),
            section_appendix(report),
        ]
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title><style>{CSS}</style></head>
<body><main>
<h1>CodeGuardian AI scan report</h1>
<p class="sub">{e(report.get("repo"))} · {e(report.get("generated_at"))}</p>
{body}
<footer>Generated by CodeGuardian AI. Static analysers find the evidence, the LLM explains
and validates it, and plain code makes the merge decision.</footer>
</main></body></html>
"""


__all__ = ["render_html", "risk_rating"]
