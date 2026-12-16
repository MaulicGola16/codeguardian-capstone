/* CodeGuardian AI demo UI. Plain JavaScript, no build step, no external requests.
 * Every value that comes from the API is escaped (esc) before it is put in the page.
 * The API token is kept in this browser tab only (sessionStorage). */
"use strict";

const $ = (sel, el = document) => el.querySelector(sel);
const view = $("#view");
const TOKEN_KEY = "cg-token";
let info = null;
let timer = null;

const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "-");
const fmtNum = (n) => Number(n || 0).toLocaleString();
const pill = (s) => `<span class="pill ${esc(s || "none")}">${esc((s || "none").replace(/_/g, " "))}</span>`;
const sev = (s) => `<span class="sev ${esc(s)}">${esc(s)}</span>`;
const DEMO_PR_REPO = "https://github.com/MaulicGola16/codeguardian-pr-demo";
const PRICE_IN = 0.40, PRICE_OUT = 1.60; // USD per million tokens, gpt-4.1-mini (as in common/telemetry.py)

/* ------------------------------------------------------------------ API */

function token() { return sessionStorage.getItem(TOKEN_KEY) || ""; }

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (token()) headers.Authorization = `Bearer ${token()}`;
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  const r = await fetch(path, { ...opts, headers });
  if (r.status === 401) throw new Error("401");
  if (!r.ok) {
    let msg = `${r.status}`;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* keep status */ }
    throw new Error(msg);
  }
  const type = r.headers.get("content-type") || "";
  return type.includes("json") ? r.json() : r.text();
}

/* ------------------------------------------------------------------ UI helpers */

function toast(msg, bad = false) {
  const t = $("#toast");
  t.textContent = msg; t.className = "toast" + (bad ? " bad" : ""); t.hidden = false;
  clearTimeout(t._h); t._h = setTimeout(() => (t.hidden = true), 4200);
}

function modal(title, bodyHtml, okLabel = "OK") {
  return new Promise((resolve) => {
    const m = $("#modal");
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = bodyHtml;
    $("#modal-ok").textContent = okLabel;
    m.hidden = false;
    const first = $("#modal-body input, #modal-body textarea");
    if (first) first.focus();
    const done = (ok) => { m.hidden = true; $("#modal-ok").onclick = $("#modal-cancel").onclick = null; resolve(ok ? $("#modal-body") : null); };
    $("#modal-ok").onclick = () => done(true);
    $("#modal-cancel").onclick = () => done(false);
  });
}

async function askToken(reason = "") {
  const body = await modal("API token",
    `<p class="muted small">${esc(reason || "The token is sent only to this server and kept in this browser tab.")}</p>
     <label class="f">ORCHESTRATOR_API_TOKEN</label>
     <input type="password" id="tok" value="${esc(token())}" autocomplete="off">`, "Save");
  if (!body) { route(); return; }
  sessionStorage.setItem(TOKEN_KEY, $("#tok", body).value.trim());
  info = null; await loadInfo(); route();
}

async function loadInfo() {
  try {
    info = await api("/info");
    $("#env-chip").innerHTML = `<span>●</span> agents via ${esc(info.agents_via)}`;
    $("#env-chip").className = "chip blue";
    $("#model-chip").textContent = `${info.model} · prompt ${info.scanner_prompt_version} · RAG top-${info.rag_top_k}`;
    if (info.grafana_url) $("#grafana-link").href = info.grafana_url;
  } catch { $("#env-chip").textContent = "not connected"; $("#model-chip").textContent = location.host; }
}

function setActive(name, crumb) {
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === name));
  $("#crumb").textContent = crumb;
}

function stopTimer() { if (timer) { clearTimeout(timer); timer = null; } }

const PIPELINE = [
  ["prepare_repo", "Clone / import, inventory, static analysers, rank files", "plan_scan"],
  ["scan", "Parallel LLM review of file groups (Scanner agent, A2A)", "scan_files"],
  ["validate_findings", "Evidence check + LLM judge + memory (Code Validation)", "validate_findings"],
  ["build_report", "JSON report, new / existing / fixed (Report agent)", "build_report"],
  ["validate_report", "Report Validation; rebuild once, then fail closed", "validate_report"],
  ["decide_pr", "Deterministic gate policy (PR mode)", "decide_pr", "pr"],
  ["publish", "Store report; post status + review on GitHub (PR)", "publish_result"],
  ["human_review", "Blocked PRs wait for an authorised reviewer", null, "pr"],
];

function pipelineHtml(st) {
  const hops = st ? st.trace || [] : [];
  const bySkill = {};
  hops.forEach((h) => { (bySkill[h.skill] = bySkill[h.skill] || []).push(h); });
  const next = st ? st.next || [] : [];
  const status = st ? st.status : null;
  const mode = st ? st.mode : "full";
  let failedMarked = false;
  return `<div class="pipe">` + PIPELINE.map(([node, desc, skill, only], i) => {
    let cls = "", t = "";
    const calls = skill ? bySkill[skill] || [] : [];
    if (calls.length) { cls = "done"; t = `${calls.length > 1 ? calls.length + "× · " : ""}${(calls.reduce((a, h) => a + (h.ms || 0), 0) / 1000).toFixed(1)} s`; }
    if (st && only === "pr" && mode !== "pr") cls = "skip";
    if (st && node === "publish" && status === "completed") cls = "done";
    if (st && next.includes(node) && status === "running") cls = "active";
    if (st && node === "human_review" && status === "awaiting_review") cls = "wait";
    if (st && node === "human_review" && st.decision && st.decision.override) cls = "done";
    if (st && status === "failed" && !cls && !failedMarked) { cls = "fail"; failedMarked = true; }
    if (!st) cls = "";
    return `<div class="step ${cls}"><span class="dot">${cls === "done" ? "✓" : cls === "fail" ? "!" : i + 1}</span>
      <span><b>${node}</b><small>${desc}</small></span><span class="t">${t}</span></div>`;
  }).join("") + `</div>`;
}

/* ------------------------------------------------------------------ views */

async function firingAlerts() {
  try {
    const { firing } = await api("/alerts?limit=50");
    const badge = $("#alert-badge");
    badge.hidden = !firing.length; badge.textContent = firing.length;
    return firing;
  } catch { return []; }
}

async function viewDashboard() {
  setActive("dashboard", "Dashboard");
  view.innerHTML = `<h1>Dashboard</h1><p class="sub">Recent scans on this orchestrator.</p><div id="dash" class="stack"><div class="card empty">Loading…</div></div>`;
  const firing = await firingAlerts();
  const { scans } = await api("/scans?limit=50");
  const done = scans.filter((s) => s.status === "completed" || s.status === "awaiting_review");
  const pr = scans.filter((s) => s.mode === "pr");
  const blocked = pr.filter((s) => s.decision === "block" && !s.override).length;
  const findings = done.reduce((a, s) => a + ((s.summary || {}).total || 0), 0);
  $("#dash").innerHTML = (firing.length ? `<a class="banner" href="#/alerts">⚠ ${firing.length} alert${firing.length > 1 ? "s" : ""} firing: ${firing.map((a) => esc(a.alertname)).join(", ")} → open Alerts</a>` : "") + `
    <div class="grid g5">
      <div class="card kpi accent"><b>${scans.length}</b><span>scans (latest 50)</span></div>
      <div class="card kpi"><b>${scans.filter((s) => s.status === "running").length}</b><span>running now</span></div>
      <div class="card kpi"><b>${pr.length}</b><span>pull-request scans</span></div>
      <div class="card kpi"><b>${blocked}</b><span>PRs blocked</span></div>
      <div class="card kpi"><b>${done.length ? (findings / done.length).toFixed(1) : "-"}</b><span>findings per scan</span></div>
    </div>
    <div class="split">
      <div class="card"><div class="row between"><h2>Recent scans</h2><a class="btn ghost small" href="#/new">＋ New scan</a></div>${scanTable(scans.slice(0, 10))}</div>
      <div class="card"><h2>Pipeline</h2>${pipelineHtml(null)}</div>
    </div>`;
  bindRows();
  timer = setTimeout(route, 8000);
}

function scanTable(scans) {
  if (!scans.length) return `<div class="empty">No scans yet. <a href="#/new">Start one</a>.</div>`;
  return `<table><thead><tr><th>Status</th><th>Repository</th><th>Mode</th><th>Decision</th><th class="num">Findings</th><th class="num">Blocking</th><th>Started</th></tr></thead><tbody>` +
    scans.map((s) => {
      const sm = s.summary || {};
      const mode = s.mode === "pr" ? (s.pr && s.pr.number ? `PR #${esc(s.pr.number)}` : "PR mode") : "full";
      return `<tr class="click" data-id="${esc(s.scan_id)}"><td>${pill(s.status)}</td><td><b>${esc(s.repo)}</b><div class="muted small mono">${esc(s.scan_id)}</div></td>
        <td>${mode}</td><td>${s.decision ? pill(s.decision) + (s.override ? ' <span class="small muted">override</span>' : "") : '<span class="muted">-</span>'}</td>
        <td class="num">${sm.total ?? "-"}</td><td class="num">${sm.blocking ?? "-"}</td><td class="small">${fmtTime(s.started_at)}</td></tr>`;
    }).join("") + `</tbody></table>`;
}

function bindRows() { view.querySelectorAll("tr[data-id]").forEach((tr) => (tr.onclick = () => (location.hash = `#/scan/${tr.dataset.id}`))); }

async function viewScans(prOnly = false) {
  setActive(prOnly ? "prs" : "scans", prOnly ? "Pull requests" : "Reports");
  const { scans } = await api("/scans?limit=100");
  const rows = prOnly ? scans.filter((s) => s.mode === "pr") : scans;
  view.innerHTML = `<h1>${prOnly ? "Pull requests" : "Reports"}</h1>
    <p class="sub">${prOnly ? "Pull-request scans and their gate decisions. Blocked PRs wait for a reviewer." : "Every scan with its report. Click a row to open it."}</p>
    <div class="card">${scanTable(rows)}</div>`;
  bindRows();
  timer = setTimeout(route, 10000);
}

function viewNew() {
  setActive("new", "New scan");
  const local = info && info.allow_local;
  view.innerHTML = `<h1>New scan</h1><p class="sub">Full repository scan, or a PR-mode scan of chosen files (gate decision, nothing posted to GitHub).</p>
  <div class="split">
    <div class="card">
      <div class="modes">
        <button class="mode on" data-mode="full"><b>Full repository</b><span>All files, compared with memory</span></button>
        <button class="mode" data-mode="pr"><b>Selected files (PR mode)</b><span>Only the files you list + gate decision</span></button>
      </div>
      <label class="f">Repository <small>local demo folder or public GitHub URL</small></label>
      <input type="text" id="repo" value="${local ? "seeded_repo" : DEMO_PR_REPO}">
      <div class="presets">Presets:
        <button class="preset ${local ? "on" : ""}" data-preset="seeded" ${local ? "" : 'disabled title="Local sources are off on this server"'}>Seeded demo repo</button>
        <button class="preset ${local ? "" : "on"}" data-preset="demo">Demo PR repo</button>
      </div>
      ${local ? "" : '<p class="hint warn" style="margin-top:12px">This server does not scan local folders (as on Azure). Use a public GitHub URL.</p>'}
      <div class="grid g2">
        <div><label class="f">Repository id <small>memory key; same id = compared with earlier scans</small></label><input type="text" id="repo-id" value="${local ? "demo-seeded" : ""}" placeholder="from the URL"></div>
        <div><label class="f">Ref <small>branch, tag or commit · optional</small></label><input type="text" id="ref" placeholder="default branch"></div>
      </div>
      <label class="f">Files <small>comma-separated · required in PR mode, optional otherwise</small></label>
      <input type="text" id="files" placeholder="shop/db.py, shop/settings.py">
      <div class="row between" style="margin-top:20px">
        <span class="muted small">Model ${esc(info ? info.model : "")} · ${esc(info ? info.scan_groups : "")} parallel groups · budget ${fmtNum(info ? info.max_tokens_per_scan : 0)} tokens</span>
        <button class="btn primary" id="start">▶ Start scan</button>
      </div>
    </div>
    <div class="card"><h2>Pipeline</h2>${pipelineHtml(null)}<p class="muted small" style="margin-top:10px">Open a running scan to watch each step light up.</p></div>
  </div>`;
  let mode = "full";
  view.querySelectorAll(".mode").forEach((b) => (b.onclick = () => { mode = b.dataset.mode; view.querySelectorAll(".mode").forEach((x) => x.classList.toggle("on", x === b)); }));
  view.querySelectorAll(".preset").forEach((b) => (b.onclick = () => {
    view.querySelectorAll(".preset").forEach((x) => x.classList.toggle("on", x === b));
    $("#repo").value = b.dataset.preset === "seeded" ? "seeded_repo" : DEMO_PR_REPO;
    $("#repo-id").value = b.dataset.preset === "seeded" ? "demo-seeded" : "";
  }));
  $("#start").onclick = async () => {
    const repo = $("#repo").value.trim();
    const files = $("#files").value.split(",").map((f) => f.trim()).filter(Boolean);
    const body = { mode };
    if (/^https?:\/\//.test(repo)) { body.repo_url = repo; if ($("#ref").value.trim()) body.ref = $("#ref").value.trim(); }
    else body.local = repo;
    if ($("#repo-id").value.trim()) body.repo_id = $("#repo-id").value.trim();
    if (files.length) body.files = files;
    if (mode === "pr" && !files.length) { toast("PR mode needs the changed files.", true); return; }
    $("#start").disabled = true;
    try { const r = await api("/scans", { method: "POST", json: body }); toast("Scan started"); location.hash = `#/scan/${r.scan_id}`; }
    catch (e) { toast(`Could not start: ${e.message}`, true); $("#start").disabled = false; }
  };
}

let scanTab = "overview";
async function viewScan(id) {
  setActive("scans", "Reports › " + id);
  const st = await api(`/scans/${encodeURIComponent(id)}`);
  const sm = st.summary || {};
  const u = st.usage || {};
  const tokens = (u.input_tokens || 0) + (u.output_tokens || 0);
  const cost = ((u.input_tokens || 0) * PRICE_IN + (u.output_tokens || 0) * PRICE_OUT) / 1e6;
  const d = st.decision || {};
  const live = st.status === "running";
  view.innerHTML = `
    <div class="row between wrap"><div><h1>${esc(st.repo)}</h1>
      <p class="sub mono">${esc(id)} · ${esc(st.mode)} scan · started ${fmtTime(st.started_at)}</p></div>
      <div class="row">${pill(st.status)} ${d.decision ? pill(d.decision) : ""}</div></div>
    <div class="grid g5">
      <div class="card kpi accent"><b>${sm.total ?? "-"}</b><span>findings</span></div>
      <div class="card kpi"><b>${sm.blocking ?? "-"}</b><span>blocking kind</span></div>
      <div class="card kpi"><b>${st.files_reviewed || 0}</b><span>files reviewed by the LLM</span></div>
      <div class="card kpi"><b>${fmtNum(tokens)}</b><span>LLM tokens · ${u.llm_calls || 0} calls</span></div>
      <div class="card kpi"><b>$${cost.toFixed(3)}</b><span>estimated LLM cost</span></div>
    </div>
    <div class="tabs" style="margin-top:18px">
      ${["overview", "report", "findings"].map((t) => `<button class="tab ${scanTab === t ? "on" : ""}" data-tab="${t}">${t[0].toUpperCase() + t.slice(1)}</button>`).join("")}
    </div>
    <div id="tab"></div>`;
  view.querySelectorAll(".tab").forEach((b) => (b.onclick = () => { scanTab = b.dataset.tab; stopTimer(); viewScan(id); }));
  const tab = $("#tab");
  if (scanTab === "overview") tab.innerHTML = overviewHtml(st);
  if (scanTab === "report") await reportTab(tab, st);
  if (scanTab === "findings") await findingsTab(tab, st);
  bindReview(st);
  if (live) timer = setTimeout(() => viewScan(id), 3000);
}

function overviewHtml(st) {
  const hops = st.trace || [];
  const max = Math.max(1, ...hops.map((h) => h.ms || 0));
  const d = st.decision || {};
  const review = st.status === "awaiting_review" ? `
    <div class="card" style="border-color:#f3d39a"><h2>Human review</h2>
      <p class="small">The gate blocked this pull request. An authorised reviewer can override (recorded with who, when and why) or keep the block.</p>
      <label class="f">Reviewer <small>${reviewers().length ? "allowed: " + esc(reviewers().join(", ")) : "set OVERRIDE_REVIEWERS on the server"}</small></label>
      <input type="text" id="rv-name" value="${esc(reviewers()[0] || "")}">
      <label class="f">Reason</label><input type="text" id="rv-reason" placeholder="e.g. accepted for the demo; fix tracked in a follow-up">
      <div class="row" style="margin-top:14px"><button class="btn ok" id="rv-override">Approve with override</button><button class="btn danger" id="rv-keep">Keep block</button></div>
    </div>` : "";
  return `<div class="split">
    <div class="stack">
      ${d.decision ? `<div class="card"><h2>Gate decision ${pill(d.decision)}</h2><ul>${(d.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
        ${d.override ? `<p class="hint">Override by <b>${esc(d.override.reviewer)}</b> at ${fmtTime(d.override.at)}: ${esc(d.override.reason)}</p>` : ""}</div>` : ""}
      ${review}
      <div class="card"><h2>A2A trace <span class="muted small">one correlation id: ${esc(st.scan_id)}</span></h2>
        ${hops.length ? `<table><thead><tr><th>Agent</th><th>Skill</th><th>Via</th><th style="width:34%">Time</th><th class="num">Tokens</th></tr></thead><tbody>` +
          hops.map((h) => { const u = h.usage || {}; const tk = (u.input_tokens || 0) + (u.output_tokens || 0);
            return `<tr><td><b>${esc(h.agent)}</b></td><td class="mono">${esc(h.skill)}</td><td>${esc(h.via)}</td>
            <td><div class="row"><div class="bartrack"><div class="bar" style="width:${Math.max(1, (100 * (h.ms || 0)) / max)}%"></div></div><span class="small mono">${((h.ms || 0) / 1000).toFixed(1)}s</span></div></td>
            <td class="num">${fmtNum(tk)}</td></tr>`; }).join("") + `</tbody></table>` : `<div class="empty">Waiting for the first agent call…</div>`}
      </div>
      ${(st.errors || []).length ? `<div class="card"><h2>Errors</h2><ul>${st.errors.slice(-5).map((e) => `<li class="small mono">${esc(e)}</li>`).join("")}</ul></div>` : ""}
    </div>
    <div class="card"><h2>Pipeline</h2>${pipelineHtml(st)}
      ${st.validation ? `<p class="small muted" style="margin-top:12px">Validation: ${esc(st.validation.candidates)} candidates → ${esc(st.validation.validated)} validated, ${esc(st.validation.rejected)} rejected, ${esc(st.validation.suppressed)} suppressed.</p>` : ""}
    </div></div>`;
}

function reviewers() { return (info && info.override_reviewers) || []; }

function bindReview(st) {
  const send = async (action) => {
    const reviewer = $("#rv-name").value.trim(), reason = $("#rv-reason").value.trim();
    if (!reviewer || reason.length < 3) { toast("Reviewer and a reason (3+ characters) are required.", true); return; }
    try { await api(`/scans/${encodeURIComponent(st.scan_id)}/review`, { method: "POST", json: { action, reviewer, reason } }); toast(action === "override" ? "Override recorded; publishing" : "Block confirmed"); viewScan(st.scan_id); }
    catch (e) { toast(`Review refused: ${e.message}`, true); }
  };
  if ($("#rv-override")) { $("#rv-override").onclick = () => send("override"); $("#rv-keep").onclick = () => send("keep_block"); }
}

async function reportTab(tab, st) {
  if (!st.report_uri) { tab.innerHTML = `<div class="card empty">${st.status === "running" ? "The report appears when the scan finishes." : "No report was published for this scan (it failed closed)."}</div>`; return; }
  const html = await api(`/scans/${encodeURIComponent(st.scan_id)}/report.html`);
  const url = URL.createObjectURL(new Blob([html], { type: "text/html" }));
  tab.innerHTML = `<div class="row between" style="margin-bottom:10px"><span class="muted small">Report specification sections 1-9 + appendix.</span>
    <div class="row"><a class="btn ghost small" target="_blank" rel="noopener" href="${url}">Open in new tab</a><button class="btn ghost small" id="dl">Download JSON</button></div></div>
    <iframe class="report" sandbox="" src="${url}" title="Scan report"></iframe>`;
  $("#dl").onclick = async () => {
    const rep = await api(`/scans/${encodeURIComponent(st.scan_id)}/report`);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(rep, null, 1)], { type: "application/json" }));
    a.download = `${st.scan_id}.json`; a.click();
  };
}

async function findingsTab(tab, st) {
  if (!st.report_uri) { tab.innerHTML = `<div class="card empty">Findings appear when the scan finishes.</div>`; return; }
  const rep = await api(`/scans/${encodeURIComponent(st.scan_id)}/report`);
  const canRescan = st.mode === "full" && st.source;
  const rows = (rep.findings || []).map((f) => `<tr><td>${sev(f.severity)}</td><td><b>${esc(f.title)}</b><div class="muted small">${esc(f.category)} · ${esc(f.cwe || f.rule_id || "")} · ${esc(f.source || "")}</div></td>
    <td class="mono small">${esc(f.file_path)}:${esc(f.start_line)}</td><td><span class="pill none">${esc((rep.changes || {})[f.id] || "")}</span></td>
    <td><button class="btn ghost small" data-fp="${esc(f.id)}" data-file="${esc(f.file_path)}">Mark false positive</button></td></tr>`).join("");
  const sup = (rep.suppressed || []).map((f) => `<tr><td>${sev(f.severity)}</td><td>${esc(f.title)}</td><td class="mono small">${esc(f.file_path)}:${esc(f.start_line)}</td></tr>`).join("");
  tab.innerHTML = `<div class="stack">
    <div class="card"><div class="row between"><h2>Findings (${(rep.findings || []).length})</h2><span class="muted small">Memory: marking one suppresses it in the next scan of <b>${esc(st.memory_repo)}</b>.</span></div>
      ${rows ? `<table><thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Change</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : `<div class="empty">No findings.</div>`}</div>
    ${sup ? `<div class="card"><h2>Suppressed by developer feedback (${rep.suppressed.length})</h2><table><tbody>${sup}</tbody></table></div>` : ""}
  </div>`;
  tab.querySelectorAll("[data-fp]").forEach((b) => (b.onclick = async () => {
    const body = await modal("Mark as false positive",
      `<p class="small muted">Finding <span class="mono">${esc(b.dataset.fp)}</span> in <span class="mono">${esc(b.dataset.file)}</span>.</p>
       <label class="f">Reason</label><input type="text" id="fp-reason" placeholder="e.g. accepted pattern in this module">
       <label class="f">Your name</label><input type="text" id="fp-user" value="${esc(localStorage.getItem("cg-user") || "")}">`, "Record");
    if (!body) return;
    const reason = $("#fp-reason", body).value.trim(), user = $("#fp-user", body).value.trim();
    if (reason.length < 3 || !user) { toast("A reason (3+ characters) and a name are required.", true); return; }
    localStorage.setItem("cg-user", user);
    try {
      await api(`/scans/${encodeURIComponent(st.scan_id)}/feedback`, { method: "POST", json: { finding_id: b.dataset.fp, decision: "false_positive", reason, user } });
      b.replaceWith(Object.assign(document.createElement("span"), { className: "pill approve", textContent: "recorded" }));
      const again = canRescan && (await modal("Recorded in memory",
        `<p>Re-scan <span class="mono">${esc(b.dataset.file)}</span> now? The finding will be listed as <b>suppressed</b>, with your reason.</p>`, "Re-scan now"));
      if (again) {
        const src = st.source;
        const req = src.local ? { local: src.local, repo_id: st.repo } : { repo_url: src.url, ref: src.ref || undefined, repo_id: st.repo };
        req.files = [b.dataset.file];
        const r = await api("/scans", { method: "POST", json: req });
        scanTab = "findings"; location.hash = `#/scan/${r.scan_id}`;
      } else toast("Recorded in memory");
    } catch (e) { toast(`Not recorded: ${e.message}`, true); }
  }));
}

const AGENTS = [
  ["orch", "Orchestrator", "LangGraph workflow, REST API, GitHub webhook, human review", null],
  ["", "Scanner", "Plans the scan, runs analysers, LLM review with tools + RAG", "scanner-agent"],
  ["", "Code Validation", "Evidence check, LLM judge, memory suppression, citations", "validator-agent"],
  ["", "Report", "Builds the JSON report with change tags", "report-agent"],
  ["", "Report Validation", "Checks paths, lines, evidence, totals; rejects bad reports", "report-validator-agent"],
  ["", "PR Gate", "Deterministic policy; posts status + review on GitHub", "pr-gate-agent"],
  ["mcp", "repo-mcp", "Clone / import, list, read line ranges, search", null],
  ["mcp", "analysis-mcp", "Semgrep, Bandit, pip-audit, Gitleaks, Ruff", null],
  ["mcp", "github-mcp", "PR files and diff, status / check run, review", null],
];

async function viewAgents() {
  setActive("agents", "Agents");
  const { scans } = await api("/scans?limit=20");
  const last = scans.find((s) => s.status === "completed" || s.status === "awaiting_review");
  const st = last ? await api(`/scans/${encodeURIComponent(last.scan_id)}`) : null;
  const stats = {};
  (st ? st.trace : []).forEach((h) => { const s = (stats[h.agent] = stats[h.agent] || { calls: 0, ms: 0, tok: 0 }); s.calls++; s.ms += h.ms || 0; s.tok += ((h.usage || {}).input_tokens || 0) + ((h.usage || {}).output_tokens || 0); });
  view.innerHTML = `<h1>Agents and tools</h1><p class="sub">Nine services. Agents talk A2A (signed with a shared secret); tools are MCP servers. ${st ? `Figures from the latest finished scan <a href="#/scan/${esc(st.scan_id)}" class="mono">${esc(st.scan_id)}</a>.` : ""}</p>
    <div class="grid g3">${AGENTS.map(([kind, name, desc, key]) => {
      const s = key && stats[key];
      return `<div class="card agent ${kind}"><span class="av">${esc(name[0])}</span><div><h3>${esc(name)}</h3><p class="small muted" style="margin:0 0 6px">${esc(desc)}</p>
        ${s ? `<span class="chip">${s.calls} call${s.calls > 1 ? "s" : ""} · ${(s.ms / 1000).toFixed(1)} s · ${fmtNum(s.tok)} tokens</span>` : kind === "mcp" ? '<span class="chip">internal ingress</span>' : kind === "orch" ? '<span class="chip blue">public HTTPS</span>' : ""}</div></div>`;
    }).join("")}</div>`;
}

async function viewMemory() {
  setActive("memory", "Memory");
  const { scans } = await api("/scans?limit=20");
  const repos = [...new Set(scans.map((s) => s.repo))];
  view.innerHTML = `<h1>Memory</h1><p class="sub">Developer decisions (Cosmos DB). Findings matching a decision are suppressed in later scans and listed in the report's appendix.</p>
    <div class="card"><div class="row wrap"><div style="flex:1;min-width:240px"><label class="f">Repository</label>
      <input type="text" id="mrepo" list="mrepos" value="${esc(repos[0] || "")}"><datalist id="mrepos">${repos.map((r) => `<option value="${esc(r)}">`).join("")}</datalist></div>
      <button class="btn primary" id="mload" style="align-self:flex-end">Show decisions</button></div><div id="mout" style="margin-top:16px"></div></div>`;
  const load = async () => {
    const r = await api(`/memory/feedback?repo=${encodeURIComponent($("#mrepo").value.trim())}`);
    $("#mout").innerHTML = r.feedback.length ? `<table><thead><tr><th>Decision</th><th>By</th><th>When</th><th>Reason</th><th>Fingerprint</th></tr></thead><tbody>` +
      r.feedback.map((e) => `<tr><td><span class="pill ${e.decision === "fixed" ? "approve" : "approve_with_warnings"}">${esc(e.decision.replace("_", " "))}</span></td><td>${esc(e.user)}</td><td class="small">${fmtTime(e.created_at)}</td><td>${esc(e.reason)}</td><td class="mono small">${esc((e.fingerprint || e.rule_id || "").slice(0, 16))}</td></tr>`).join("") +
      `</tbody></table>` : `<div class="empty">No decisions for this repository yet. Mark a finding as a false positive in a report's Findings tab.</div>`;
  };
  $("#mload").onclick = load;
  if (repos.length) load();
}

async function viewAlerts() {
  setActive("alerts", "Alerts");
  const { alerts, firing } = await api("/alerts?limit=100");
  firingAlerts();
  const row = (a) => `<tr><td><span class="pill ${a.status === "firing" ? "block" : "approve"}">${esc(a.status)}</span></td>
    <td><b>${esc(a.alertname)}</b><div class="muted small">${esc(a.summary)}</div></td><td>${esc(a.severity)}</td><td>${esc(a.service || "-")}</td>
    <td class="small">${fmtTime(a.received_at)}</td><td class="small mono">${esc(a.runbook.replace("monitoring/runbook.md#", "runbook › "))}</td></tr>`;
  const head = `<thead><tr><th>Status</th><th>Alert</th><th>Severity</th><th>Service</th><th>Received</th><th>Runbook</th></tr></thead>`;
  view.innerHTML = `<h1>Alerts</h1><p class="sub">Notifications from Alertmanager (Prometheus alert rules, section 7.7). Each links to its runbook entry in <span class="mono">monitoring/runbook.md</span>. Details and history: <a href="${esc((info && info.grafana_url) || "#")}" target="_blank" rel="noopener">Grafana ↗</a>.</p>
    <div class="stack">
      <div class="card"><h2>Firing now (${firing.length})</h2>${firing.length ? `<table>${head}<tbody>${firing.map(row).join("")}</tbody></table>` : '<div class="empty">Nothing firing. All clear.</div>'}</div>
      <div class="card"><h2>Recent notifications</h2>${alerts.length ? `<table>${head}<tbody>${alerts.map(row).join("")}</tbody></table>` : '<div class="empty">No alerts received yet.</div>'}</div>
    </div>`;
  timer = setTimeout(route, 10000);
}

function viewEvaluation() {
  setActive("evaluation", "Evaluation");
  const exp = [["P1 prompt v1, RAG 4", 0.87, 93], ["P2 prompt v2, RAG 4", 0.84, 85], ["R0 prompt v2, no RAG", 0.90, 44], ["R3 prompt v2, RAG 3", 0.87, 81], ["R6 prompt v2, RAG 6", 0.86, 91]];
  const bars = (i, max, unit) => exp.map((e) => `<div class="row" style="margin:6px 0"><span class="small" style="width:170px">${e[0]}</span><div class="bartrack" style="flex:1"><div class="bar" style="width:${(100 * e[i]) / max}%"></div></div><span class="small mono" style="width:44px;text-align:right">${e[i]}${unit}</span></div>`).join("");
  view.innerHTML = `<h1>Evaluation</h1><p class="sub">Measured on the seeded repository (24 planted defects) and a 10-PR test set. Source: evaluation/results/phase13/evaluation-sheet.md.</p>
    <div class="grid g5">
      <div class="card kpi accent"><b>9/9</b><span>vulnerabilities, every run</span></div>
      <div class="card kpi"><b>0</b><span>false positives after validation (6/6 runs)</span></div>
      <div class="card kpi"><b>10/10</b><span>correct approve/block, 10-PR set</span></div>
      <div class="card kpi"><b>2/2</b><span>prompt-injection PRs blocked</span></div>
      <div class="card kpi"><b>75-88%</b><span>recall, all 24 defects</span></div>
    </div>
    <div class="grid g2" style="margin-top:16px">
      <div class="card"><h2>F1 after validation</h2>${bars(1, 1, "")}<p class="small muted">Within run-to-run spread: no setting clearly finds more.</p></div>
      <div class="card"><h2>LLM tokens per full scan (thousands)</h2>${bars(2, 100, "k")}<p class="small muted">Without RAG a scan uses about half the tokens.</p></div>
    </div>`;
}

/* ------------------------------------------------------------------ router */

async function route() {
  stopTimer();
  const h = location.hash.replace(/^#\/?/, "");
  const [name, arg, sub] = h.split("/");
  if (name === "scan" && ["overview", "report", "findings"].includes(sub)) scanTab = sub;
  try {
    if (!info) await loadInfo();
    if (name === "new") viewNew();
    else if (name === "scans") await viewScans(false);
    else if (name === "prs") await viewScans(true);
    else if (name === "scan" && arg) await viewScan(decodeURIComponent(arg));
    else if (name === "agents") await viewAgents();
    else if (name === "memory") await viewMemory();
    else if (name === "evaluation") viewEvaluation();
    else if (name === "alerts") await viewAlerts();
    else await viewDashboard();
  } catch (e) {
    if (e.message !== "401") view.innerHTML = `<div class="card empty">Could not load: ${esc(e.message)}</div>`;
    else {
      view.innerHTML = `<div class="card empty"><h2>Connect to the orchestrator</h2><p>This server needs its API token (ORCHESTRATOR_API_TOKEN from .env, or the Key Vault secret orchestrator-api-token).</p><button class="btn primary" id="connect">Enter token</button></div>`;
      $("#connect").onclick = () => askToken();
    }
  }
}

window.addEventListener("hashchange", () => { if (!location.hash.startsWith("#/scan/")) scanTab = "overview"; route(); });
$("#token-btn").onclick = () => askToken();
route(); // asks for the token only when the server answers 401
