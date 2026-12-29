/* Gatehouse front end. No framework, no build step, no outside requests. */
"use strict";

const TOKEN = document.querySelector('meta[name="gatehouse-token"]').content;
const main = document.getElementById("main");
const DEMO = window.GATEHOUSE_STATIC; // set only on the public website (demo_site/)
const ROMAN = ["", "I", "II", "III", "IV", "V"];

const TACTIC_PLAIN = {
  InitialAccess: "Getting in", Execution: "Running code", Persistence: "Staying in",
  PrivilegeEscalation: "Gaining power", DefenseEvasion: "Hiding", CredentialAccess: "Stealing passwords",
  Discovery: "Looking around", CommandAndControl: "Calling home", Impact: "Doing damage",
};
const VERDICT_PLAIN = {
  true_positive: "Real attack", benign_positive: "Real, but harmless",
  false_positive: "False alarm", needs_more_info: "Needs more checking",
};

/* ------------------------------------------------------------ helpers */

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function words(plain, analyst) {
  return `<span class="plain-only">${plain}</span><span class="analyst-only">${analyst}</span>`;
}

async function api(path, body) {
  if (DEMO) return DEMO(path, body);
  const opts = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Gatehouse-Token": TOKEN },
    body: JSON.stringify(body),
  };
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({ error: "The hub sent an unreadable reply." }));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function fmtTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d)) return esc(iso);
  return d.toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

function applyWidths(root) {
  root.querySelectorAll("[data-w]").forEach(el => { el.style.width = el.dataset.w + "%"; });
}

function render(html) {
  main.innerHTML = html;
  applyWidths(main);
  main.focus({ preventScroll: true });
}

function fail(err) {
  return `<p class="error">${esc(err.message || err)}</p>`;
}

/* ------------------------------------------------------------ wording switch */

function setWords(mode) {
  document.body.classList.toggle("words-plain", mode === "plain");
  document.body.classList.toggle("words-analyst", mode === "analyst");
  document.querySelectorAll("[data-words]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.words === mode)));
  try { localStorage.setItem("gatehouse-words", mode); } catch (e) { /* private mode */ }
}
document.querySelectorAll("[data-words]").forEach(b => b.addEventListener("click", () => setWords(b.dataset.words)));
try { setWords(localStorage.getItem("gatehouse-words") || "plain"); } catch (e) { setWords("plain"); }

/* ------------------------------------------------------------ index */

async function viewHome() {
  const o = await api("/api/overview");
  setSourceFlag(o.data_source);
  const s = o.stats;
  const manned = o.posts.filter(p => p.status === "manned").length;

  const entries = o.posts.map(p => {
    const live = p.status === "manned";
    const title = live ? `<a href="#/post/${p.number}">${esc(p.title)}</a>` : esc(p.title);
    return `<li class="post-entry ${live ? "" : "planned"}">
      <div class="numeral">${ROMAN[p.number]}</div>
      <div>
        <h2>${title}</h2>
        <div class="sub">${esc(p.subtitle)}</div>
        <p>${esc(p.summary)}</p>
        ${p.languages.length ? `<div class="langs">${p.languages.map(esc).join(" &middot; ")}</div>` : ""}
      </div>
      <span class="stamp ${live ? "solid" : "dashed"}">${live ? "Manned" : "Not yet built"}</span>
    </li>`;
  }).join("");

  render(`
  <div class="broadsheet">
    <div>
      <p class="lede">Gatehouse is where my security projects are kept and shown working.
      Each project is a post on the wall. ${manned === 1 ? "One post is manned" : `${manned} posts are manned`};
      the others are being built. ${DEMO ? "This demo runs in your browser" : "Everything here runs on this computer"}, and every decision made here is written into a ledger that cannot be quietly changed.</p>
      <ol class="posts">${entries}</ol>
    </div>
    <aside>
      <p class="kicker">The register</p>
      <div class="big-figure">${s.caught}<span class="mute">/${s.tested}</span></div>
      <p class="small">${words("attacks caught out of those tried", "techniques detected / simulated")}</p>
      <dl class="register">
        <div><dt>${words("Alarm rules written", "Analytics rules")}</dt><dd>${s.rules}</dd></div>
        <div><dt>${words("Typical time to raise the alarm", "Median time to alert")}</dt><dd>${s.median_minutes ?? "&mdash;"} min</dd></div>
        <div><dt>${words("Alarms waiting for a person", "Open incidents")}</dt><dd>${s.open_incidents}</dd></div>
        <div><dt>${words("Lines in the ledger", "Audit entries")}</dt><dd>${s.audit_entries}</dd></div>
      </dl>
      <h3>Instruments on hand</h3>
      <dl class="register">
        <div><dt>Log scanner (C++)</dt><dd>${o.engines.sift ? "ready" : "fallback"}</dd></div>
        <div><dt>Ledger checker (Java)</dt><dd>${DEMO ? "full version" : o.engines.java ? "ready" : "no Java"}</dd></div>
        <div><dt>Local AI model</dt><dd>${DEMO ? "full version" : o.engines.ollama ? "ready" : "off"}</dd></div>
        <div><dt>Python</dt><dd>${esc(o.engines.python)}</dd></div>
      </dl>
      <h3>How to read this</h3>
      <p class="small">Use <em>Plain words</em> at the top if you do not work in IT. Switch to <em>Analyst words</em> for the technical names.
      Start with Post I, then open The Desk and try approving a few alarms.</p>
    </aside>
  </div>`);
}

function setSourceFlag(source) {
  document.getElementById("source-flag").textContent = source === "lab" ? "Measured lab results" : "Example data";
}

/* ------------------------------------------------------------ post I */

async function viewPost() {
  const [p, o] = await Promise.all([api("/api/post/1"), api("/api/overview")]);
  setSourceFlag(p.data_source);
  const results = p.rules.filter(r => r.result);
  const maxMin = Math.max(30, ...results.map(r => r.result.minutes || 0));

  const drill = p.rules.map(r => {
    const res = r.result;
    const state = !res ? "untested" : res.detected ? "caught" : "missed";
    const label = { caught: "Caught", missed: "Missed", untested: "Not tried" }[state];
    const width = res && res.minutes ? Math.round((res.minutes / maxMin) * 100) : 0;
    return `<tr>
      <td><span class="id">${esc(r.rule_id)}</span></td>
      <td>${words(esc(r.plain), `<strong>${esc(r.name)}</strong><br><span class="small mono">${r.techniques.map(esc).join(", ")}</span>`)}</td>
      <td><span class="mark ${state}">${label}</span></td>
      <td class="num">${res && res.minutes != null ? res.minutes.toFixed(1) : "&mdash;"}</td>
      <td class="hide-small"><div class="lag"><span data-w="${width}"></span></div></td>
    </tr>`;
  }).join("");

  const coverage = p.coverage.map(c => `
    <div class="col">
      <div class="tactic">${words(esc(TACTIC_PLAIN[c.tactic] || c.tactic), esc(c.tactic.replace(/([a-z])([A-Z])/g, "$1 $2")))}</div>
      <div class="cells">${c.cells.map(x => `<span class="cell ${x.state}" title="${esc(x.rule_id)}: ${esc(x.name)} (${x.state})"></span>`).join("")}</div>
    </div>`).join("");

  const example = p.data_source !== "lab";
  render(`
  <p class="kicker">Post ${ROMAN[1]} &middot; AI-assisted Microsoft Sentinel SOC</p>
  <h2>The Watch</h2>
  <p class="deck">A test computer in Microsoft&rsquo;s cloud is attacked on purpose with real techniques. Fourteen rules watch for them.
  When one fires, an AI writes the first note and a person decides what happens next.</p>

  ${example ? `<div class="notice"><strong>Example data.</strong> The results below are examples so the hub works without the cloud lab.${DEMO ? "" : `
  After a real lab run, press <em>Import my lab results</em> to replace them with measured numbers.
  <div class="actions"><button class="act" id="import">Import my lab results</button></div><div id="import-out"></div>`}</div>` : ""}

  <section class="numbered">
    <div class="section-mark">&sect;1</div>
    <div>
      <h2>${words("How it works", "Architecture")}</h2>
      <div class="plain-only">
        <p>Think of a shop with a test till. I break into the till on purpose, in fourteen different ways, and check whether the alarm goes off each time.</p>
        <p>The alarm system is Microsoft Sentinel. The alarm rules are written as code and kept in version control, so every change is reviewed and tested.
        When an alarm goes off, a small AI running on my own laptop writes a first report. It is never allowed to act on its own:
        a person reads it, and fixed safety checks decide whether it may be saved back to Sentinel.</p>
      </div>
      <div class="analyst-only">
        <p>Windows Server 2022 VM (Trusted Launch, no inbound ports) &rarr; Sysmon, Security, PowerShell and Defender logs via AMA and a DCR &rarr; Log Analytics with Sentinel (90-day retention, export to versioned, delete-locked storage).
        Fourteen scheduled KQL rules kept as YAML, validated and deployed from GitHub Actions with OIDC. Thirteen technique simulations on the VM plus one control-plane tamper test.</p>
        <p>Triage: local Ollama model, untrusted data fenced, JSON-schema output, deterministic policy gate, idempotent write-back (UUIDv5 comment IDs, SQLite pending/done ledger), human approval required.</p>
      </div>
    </div>
  </section>

  <section class="numbered">
    <div class="section-mark">&sect;2</div>
    <div>
      <h2>${words("The drill", "Detection results")}</h2>
      <p class="deck">${words("Each line is one kind of attack I tried, and whether the alarm caught it.", "One row per analytics rule. Minutes from simulation start to alert.")}</p>
      <table>
        <thead><tr><th>Rule</th><th>${words("What happened", "Rule / technique")}</th><th>Result</th><th class="num">Min.</th><th class="hide-small">${words("Time to alarm", "Latency")}</th></tr></thead>
        <tbody>${drill}</tbody>
      </table>
      <p class="small mute">${words(
        "A missed attack is not hidden. Finding out why the alarm stayed quiet, and fixing it, is the most useful part of the work.",
        "Misses are kept on record. Each one gets a root cause and a fix in the investigation notes.")}</p>
    </div>
  </section>

  <section class="numbered">
    <div class="section-mark">&sect;3</div>
    <div>
      <h2>${words("What the alarms cover", "ATT&amp;CK coverage by tactic")}</h2>
      <p class="deck">${words("Each column is a stage of an attack. Each square is one alarm rule watching that stage.", "Squares are rules mapped to the tactic. Full export: results/attack_navigator_layer.json.")}</p>
      <div class="coverage">${coverage}</div>
      <div class="legend"><span><span class="cell caught"></span>Caught</span><span><span class="cell missed"></span>Missed</span><span><span class="cell"></span>Not tried yet</span></div>
    </div>
  </section>

  <section class="numbered">
    <div class="section-mark">&sect;4</div>
    <div>
      <h2>${words("Alarms waiting at the desk", "Incident queue")}</h2>
      <p class="deck">${words("Open one, read what the AI wrote, and decide.", "Review the AI draft and approve, edit or reject.")}</p>
      <div id="docket"></div>
    </div>
  </section>

  <section class="numbered">
    <div class="section-mark">&sect;5</div>
    <div>
      <h2>${words("Search the logs", "Indicator sweep (sift, C++)")}</h2>
      <p class="deck">${words(
        "A fast tool written in C++ reads every saved log and pulls out internet addresses, web links, file fingerprints and hidden commands.",
        "Native scanner: IPv4 with scope, URLs, MD5/SHA-1/SHA-256, decoded -EncodedCommand payloads, LOLBin mentions and a watchlist.")}</p>
      <div class="actions"><button class="act primary" id="scan">Run the scanner</button></div>
      <div id="scan-out"></div>
    </div>
  </section>`);

  renderDocket(document.getElementById("docket"));
  document.getElementById("scan").addEventListener("click", runScan);
  const imp = document.getElementById("import");
  if (imp) imp.addEventListener("click", async () => {
    const out = document.getElementById("import-out");
    try {
      const r = await api("/api/import", {});
      out.innerHTML = r.ok ? "" : `<p class="small">${esc(r.message)}</p>`;
      if (r.ok) route();
    } catch (e) { out.innerHTML = fail(e); }
  });
}

async function renderDocket(el) {
  const list = await api("/api/incidents");
  el.innerHTML = `<ol class="docket">${list.map(i => {
    const stamp = i.outcome === "posted" || i.outcome === "already_posted" ? ["Saved to Sentinel", "solid"]
      : i.outcome === "blocked" ? ["Stopped by checks", ""] : i.outcome === "rejected" ? ["Draft rejected", "dashed"]
      : ["Waiting", "dashed"];
    return `<li><a href="#/incident/${encodeURIComponent(i.id)}">
      <span class="no">No.&nbsp;${esc(i.number)}</span>
      <span><span class="t">${esc(i.title.replace(/^\[SOC-\d+\]\s*/, ""))}</span><br>
      <span class="sev">${esc(i.severity)}</span> <span class="small mute">&middot; ${fmtTime(i.created_utc)}</span></span>
      <span class="stamp ${stamp[1]}">${stamp[0]}</span></a></li>`;
  }).join("")}</ol>`;
}

async function runScan() {
  const btn = document.getElementById("scan");
  const out = document.getElementById("scan-out");
  btn.disabled = true;
  out.innerHTML = `<p class="loading">Reading the logs&hellip;</p>`;
  try {
    const r = await api("/api/scan", {});
    const block = (title, plain, key, extra) => {
      const d = r[key];
      if (!d || !d.unique) return `<tr><td>${words(plain, title)}</td><td class="num">0</td><td class="mute small">none found</td></tr>`;
      const items = d.items.slice(0, 6).map(x => `<div class="mono">${esc(x.value)}${extra && x[extra] ? ` <span class="mute">(${esc(x[extra])})</span>` : ""} &times;${x.count}</div>`).join("");
      return `<tr><td>${words(plain, title)}</td><td class="num">${d.unique}</td><td>${items}</td></tr>`;
    };
    const decoded = (r.encoded_powershell?.items || []).map(x => `<div class="decoded">${esc(x.decoded)}</div>`).join("");
    out.innerHTML = `<div class="result">
      <p class="small">Engine: <span class="mono">${esc(r.engine)}</span> &middot; ${r.lines} lines &middot; ${(r.bytes / 1024).toFixed(1)} KB &middot; ${r.milliseconds} ms</p>
      <table><thead><tr><th>Found</th><th class="num">Unique</th><th>Most common</th></tr></thead><tbody>
      ${block("IPv4 addresses", "Internet addresses", "ipv4", "scope")}
      ${block("URLs", "Web links", "urls")}
      ${block("File hashes", "File fingerprints", "hashes", "type")}
      ${block("Encoded PowerShell", "Hidden commands", "encoded_powershell")}
      ${block("LOLBins", "Windows tools often misused", "lolbins")}
      ${block("Watchlist hits", "Things I asked it to look for", "watchlist")}
      </tbody></table>
      ${decoded ? `<h3>${words("A hidden command, unscrambled", "Decoded -EncodedCommand")}</h3>${decoded}
      <p class="small">${words("Notice the message inside it, written to trick an AI reviewer. Open alarm No. 1 at the desk to see what the safety checks do with it.",
        "Contains a prompt-injection attempt aimed at the triage model. See incident 1.")}</p>` : ""}
    </div>`;
  } catch (e) { out.innerHTML = fail(e); }
  btn.disabled = false;
}

/* ------------------------------------------------------------ desk */

async function viewDesk() {
  render(`<p class="kicker">The Desk</p><h2>${words("Alarms waiting for a person", "Incident queue")}</h2>
    <p class="deck">${words("Each alarm comes with a first report written by an AI. Nothing is saved until a person approves it and the safety checks agree.",
      "AI drafts require analyst approval and must pass the deterministic policy gate before write-back.")}</p>
    <div id="docket"></div>
    <div class="actions"><button class="act" id="reset">Start the desk again</button></div>
    <p class="small mute">Starting again clears the decisions so you can try them once more. The ledger keeps every line.</p>`);
  renderDocket(document.getElementById("docket"));
  document.getElementById("reset").addEventListener("click", async () => {
    await api("/api/reset", {});
    route();
  });
}

async function viewIncident(id) {
  const d = await api(`/api/incidents/${encodeURIComponent(id)}`);
  const inc = d.incident;
  const draft = d.draft;
  const entity = k => (inc.entities || []).filter(e => e.kind === k).map(e => esc(e.name)).join(", ") || "&mdash;";
  const details = (inc.alerts || []).flatMap(a => Object.entries(a.custom_details || {}))
    .filter(([k]) => k !== "EncodedBlob")
    .map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join("");
  const decoded = Object.values(d.decoded || {}).map(t => `<div class="decoded">${esc(t)}</div>`).join("");
  const last = d.decisions[0];

  render(`
  <p class="kicker"><a href="#/desk">The Desk</a> &middot; Alarm No. ${esc(inc.number)} &middot; ${esc(inc.severity)}</p>
  <h2>${esc(inc.title.replace(/^\[SOC-\d+\]\s*/, ""))}</h2>
  <p class="deck">${words(esc(d.plain), esc(inc.description))}</p>

  <div class="case">
    <div>
      <h3>The facts</h3>
      <dl class="facts">
        <div><dt>Computer</dt><dd>${entity("Host")}</dd></div>
        <div><dt>Account</dt><dd>${entity("Account")}</dd></div>
        <div><dt>Address</dt><dd>${entity("Ip")}</dd></div>
        <div><dt>Raised</dt><dd>${fmtTime(inc.created_utc)}</dd></div>
        ${details}
      </dl>
      ${decoded ? `<h3>${words("The hidden command, unscrambled", "Decoded PowerShell")}</h3>${decoded}` : ""}
    </div>

    <div>
      <h3>${words("What the AI wrote", "Model draft")}</h3>
      ${draft ? `<div class="carbon">
        <span class="stamp tilt">Draft &middot; not reviewed</span>
        <p>${esc(draft.summary)}</p>
        <p><strong>${words("It thinks this is", "Suggested verdict")}:</strong> ${esc(VERDICT_PLAIN[draft.suggested_verdict] || draft.suggested_verdict)}
          <span class="mute">(${esc(draft.confidence)} confidence)</span></p>
        <p><strong>${words("It suggests", "Next steps")}:</strong></p>
        <ol>${draft.next_steps.map(s => `<li>${esc(s)}</li>`).join("")}</ol>
        ${draft._why ? `<p class="why">${d.draft_origin === "example" ? "Example draft, written for this demo, not by a model. " : ""}${esc(draft._why)}</p>` : ""}
      </div>` : `<p>No draft yet.</p>`}
      ${DEMO ? "" : `<div class="actions"><button class="act" id="redraft">${words("Ask the local AI again", "Regenerate with local model")}</button></div>`}
      <div id="redraft-out"></div>

      <h3>${words("Your decision", "Analyst decision")}</h3>
      <label class="field" for="verdict">${words("What is it really?", "Verdict")}</label>
      <select id="verdict">
        ${Object.entries(VERDICT_PLAIN).map(([k, v]) => `<option value="${k}" ${draft && draft.suggested_verdict === k ? "selected" : ""}>${v}</option>`).join("")}
      </select>
      <label class="field" for="note">${words("Your own summary (only if you edit)", "Edited summary")}</label>
      <textarea id="note">${esc(draft ? draft.summary : "")}</textarea>
      <label class="field" for="steps">${words("Next steps, one per line (only if you edit)", "Edited next steps")}</label>
      <textarea id="steps">${esc(draft ? draft.next_steps.join("\n") : "")}</textarea>
      <label class="check"><input type="checkbox" id="timeout">
        <span>${words("Pretend the network drops on the first try, after Sentinel has already saved the note.",
          "Simulate a timeout after the server commits the first PUT.")}</span></label>
      <div class="actions">
        <button class="act primary" data-decision="accepted">Approve as written</button>
        <button class="act" data-decision="edited">Approve my edit</button>
        <button class="act" data-decision="rejected">Reject</button>
      </div>
      <div id="decision-out">${last ? decisionHtml(last.outcome, JSON.parse(last.gate_checks), d.comments.length, null, true) : ""}</div>
    </div>
  </div>`);

  main.querySelectorAll("[data-decision]").forEach(b => b.addEventListener("click", () => decide(id, b.dataset.decision)));
  document.getElementById("redraft")?.addEventListener("click", async () => {
    const out = document.getElementById("redraft-out");
    out.innerHTML = `<p class="loading">Asking the model on this computer&hellip;</p>`;
    try { await api(`/api/incidents/${encodeURIComponent(id)}/redraft`, {}); route(); }
    catch (e) { out.innerHTML = fail(e); }
  });
}

function decisionHtml(outcome, checks, commentCount, attempts, earlier) {
  const headline = {
    posted: words("Saved to Sentinel.", "Written back."),
    already_posted: words("Already saved earlier, so nothing was sent twice.", "Ledger says done; skipped (idempotent)."),
    blocked: words("Stopped. The safety checks did not let this through.", "Blocked by the policy gate."),
    rejected: words("Rejected. Nothing was saved.", "Draft rejected; no write-back."),
  }[outcome] || esc(outcome);
  const gate = outcome === "rejected" && !earlier ? "" : `<h3>${words("The safety checks", "Policy gate")}</h3>
    <ul class="gate">${checks.map(([name, ok, detail]) => `<li class="${ok ? "pass" : "stop"}">
      <span>${esc(name)}</span><span class="verdict">${ok ? "PASS" : "STOP"}</span><span class="detail">${esc(detail)}</span></li>`).join("")}</ul>`;
  const sends = attempts == null || !attempts ? "" : `<p class="small">${words(
    `The note was sent ${attempts} time${attempts === 1 ? "" : "s"}. Sentinel holds ${commentCount} copy of it.`,
    `PUT attempts: ${attempts}. Comments on incident: ${commentCount}.`)}
    ${attempts > 1 ? words(" The retry used the same note number, so Sentinel updated the same note instead of adding a second one.",
      " Retry reused the UUIDv5 comment ID, so the PUT updated in place.") : ""}</p>`;
  return `<div class="result"><p class="kicker">${earlier ? "Last decision" : "Outcome"}</p>
    <p class="headline">${headline}</p>${sends}${gate}</div>`;
}

async function decide(id, decision) {
  const out = document.getElementById("decision-out");
  const buttons = main.querySelectorAll("[data-decision]");
  buttons.forEach(b => { b.disabled = true; });
  try {
    const r = await api(`/api/incidents/${encodeURIComponent(id)}/decide`, {
      decision,
      verdict: document.getElementById("verdict").value,
      note: document.getElementById("note").value,
      next_steps: document.getElementById("steps").value.split("\n"),
      simulate_timeout: document.getElementById("timeout").checked,
    });
    out.innerHTML = decisionHtml(r.outcome, r.checks, r.comments_in_sentinel, r.send_attempts, false);
  } catch (e) { out.innerHTML = fail(e); }
  buttons.forEach(b => { b.disabled = false; });
}

/* ------------------------------------------------------------ ledger */

async function viewLedger() {
  const entries = await api("/api/audit");
  render(`
  <p class="kicker">The Ledger</p>
  <h2>${words("Everything that happened, written down", "Hash-chained audit log")}</h2>
  <p class="deck">${words(
    "Every decision, check and scan is written here. Each line is sealed with a fingerprint of the line before it, so changing any old line breaks every seal after it.",
    "Append-only (SQLite triggers block UPDATE/DELETE). entry.hash = SHA-256(prev_hash, seq, ts, event, payload). Verified independently in Python and Java.")}</p>
  <div class="actions">
    <button class="act primary" id="verify">${words("Check the ledger", "Verify chain")}</button>
    <button class="act" id="tamper">${words("Show what tampering looks like", "Tamper test on a copy")}</button>
  </div>
  <div id="verify-out"></div>
  <table class="ledger"><thead><tr><th>No.</th><th>When</th><th>Event</th><th class="hide-small">Seal</th><th>Detail</th></tr></thead>
  <tbody>${entries.map(e => `<tr><td>${e.seq}</td><td>${fmtTime(e.ts)}</td><td>${esc(e.event)}</td>
    <td class="hash hide-small">${esc(e.hash.slice(0, 12))}&hellip;</td><td>${esc(e.payload.length > 140 ? e.payload.slice(0, 140) + "…" : e.payload)}</td></tr>`).join("")}</tbody></table>`);

  const out = document.getElementById("verify-out");
  const pair = (py, jv, lead) => {
    const say = r => r.ok === true ? "Intact" : r.ok === false ? "Broken" : "Skipped";
    return `<div class="result"><p class="headline">${lead}</p><div class="verify-pair">
      <div><div class="who">${DEMO ? "Browser check" : "Python check"}</div><div class="said">${say(py)}</div><div class="small">${py.ok ? `${py.checked} entries` : esc(py.problem)}</div></div>
      <div><div class="who">Java check (written separately)</div><div class="said">${say(jv)}</div><div class="small">${jv.ok ? `${jv.checked} entries` : esc(jv.problem || "")}</div></div>
    </div></div>`;
  };
  document.getElementById("verify").addEventListener("click", async () => {
    try {
      const r = await api("/api/audit/verify", {});
      out.innerHTML = pair(r.python, r.java, r.python.ok && r.java.ok !== false
        ? words("Every line is as it was written.", "Chain verified.") : words("Something has been changed.", "Chain broken."));
    } catch (e) { out.innerHTML = fail(e); }
  });
  document.getElementById("tamper").addEventListener("click", async () => {
    try {
      const r = await api("/api/audit/tamper-test", {});
      out.innerHTML = pair(r.python, r.java, words(
        `I changed line ${r.changed_entry} in a copy of the ledger (the real one is untouched). ${DEMO ? "The check notices" : "Both checks notice"}:`,
        `Modified entry ${r.changed_entry} in an exported copy:`));
    } catch (e) { out.innerHTML = fail(e); }
  });
}

/* ------------------------------------------------------------ router */

async function route() {
  const hash = location.hash || "#/";
  let nav = "home";
  try {
    if (hash.startsWith("#/post/1")) { nav = "post"; await viewPost(); }
    else if (hash.startsWith("#/incident/")) { nav = "desk"; await viewIncident(decodeURIComponent(hash.slice(11))); }
    else if (hash.startsWith("#/desk")) { nav = "desk"; await viewDesk(); }
    else if (hash.startsWith("#/ledger")) { nav = "ledger"; await viewLedger(); }
    else { await viewHome(); }
  } catch (e) {
    render(fail(e) + `<p>Is the Gatehouse window still open? Start it again with <em>Start Gatehouse</em>.</p>`);
  }
  document.querySelectorAll("[data-nav]").forEach(a => {
    if (a.dataset.nav === nav) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
}

window.addEventListener("hashchange", () => { route(); window.scrollTo(0, 0); });
route();
