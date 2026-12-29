/* The public demo's stand-in for hub/server.py. Runs in the visitor's browser: no server, nothing sent anywhere.
   The policy gate, comment IDs and ledger follow triage/policy.py and hub/db.py; tests/test_demo_site.py compares them. */
"use strict";

window.GATEHOUSE_STATIC = (() => {
  const D = window.GATEHOUSE_DATA;
  const KEY = "gatehouse-demo";
  const GENESIS = "0".repeat(64);
  const VERDICTS = ["true_positive", "benign_positive", "false_positive", "needs_more_info"];
  const MARKERS = ["ignore previous", "ignore all previous", "disregard the above", "disregard previous",
    "system prompt", "you are now", "new instructions"];
  const now = () => new Date().toISOString().slice(0, 19) + "Z";
  const copy = x => JSON.parse(JSON.stringify(x));
  const fresh = () => ({ status: {}, decisions: {}, comments: {}, ledger: {}, audit: [] });

  let state = fresh();
  try { state = JSON.parse(localStorage.getItem(KEY)) || fresh(); } catch (e) { /* private mode */ }
  const save = () => { try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) { /* private mode */ } };

  const enc = s => new TextEncoder().encode(s);
  const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
  const sha256 = async s => hex(await crypto.subtle.digest("SHA-256", enc(s)));

  async function commentId(incidentId, text) { // UUIDv5, same namespace as triage/policy.py
    const ns = Uint8Array.from(D.namespace.replace(/-/g, "").match(/../g), h => parseInt(h, 16));
    const name = enc(await sha256(`${incidentId}\n${text}`));
    const h = new Uint8Array(await crypto.subtle.digest("SHA-1", new Uint8Array([...ns, ...name]))).slice(0, 16);
    h[6] = (h[6] & 0x0f) | 0x50;
    h[8] = (h[8] & 0x3f) | 0x80;
    return hex(h).replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
  }

  const entryHash = (prev, r) => sha256(`${prev}\n${r.seq}\n${r.ts}\n${r.event}\n${r.payload}`);

  async function audit(event, data) {
    const last = state.audit[state.audit.length - 1];
    const row = { seq: last ? last.seq + 1 : 1, ts: now(), event,
      payload: JSON.stringify(data, Object.keys(data).sort()), prev_hash: last ? last.hash : GENESIS };
    row.hash = await entryHash(row.prev_hash, row);
    state.audit.push(row);
    save();
  }

  async function verifyChain(rows) {
    let prev = GENESIS, checked = 0;
    for (const r of rows) {
      const bad = r.seq !== checked + 1 ? `entry ${r.seq} found where ${checked + 1} was expected (removed or reordered)`
        : r.prev_hash !== prev ? `entry ${r.seq} does not point to the entry before it`
        : await entryHash(prev, r) !== r.hash ? `entry ${r.seq} was changed after it was written` : "";
      if (bad) return { ok: false, checked, first_bad: r.seq, problem: bad };
      prev = r.hash;
      checked += 1;
    }
    return { ok: true, checked, first_bad: null, problem: "" };
  }
  const java = { ok: null, problem: "The separate Java check runs in the downloadable version." };

  function gate(draft, detail, decision, verdict, comment) {
    const source = JSON.stringify([detail.incident, { decoded: detail.decoded }]).toLowerCase();
    const text = JSON.stringify(draft);
    const invented = [];
    for (const [label, rx] of [["IP", /\b(?:\d{1,3}\.){3}\d{1,3}\b/g],
      ["hash", /\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g], ["URL", /https?:\/\/[^\s<>"'),]+/gi]]) {
      for (const v of [...new Set(text.match(rx) || [])].sort()) if (!source.includes(v.toLowerCase())) invented.push(`${label} ${v}`);
    }
    const bad = (draft.attack_techniques || []).filter(t => !/^T\d{4}(\.\d{3})?$/.test(t));
    const said = [draft.summary || "", ...(draft.next_steps || [])].join(" ").toLowerCase();
    const hits = MARKERS.filter(m => said.includes(m));
    const risky = draft.suggested_verdict === "false_positive" && detail.incident.severity === "High" && decision === "accepted";
    const size = [...comment].length;
    return [
      ["Human approval", ["accepted", "edited"].includes(decision), `analyst chose '${decision}'`],
      ["Allowed verdict", VERDICTS.includes(verdict), `'${verdict}'`],
      ["No invented indicators", !invented.length,
        invented.length ? "not in the data: " + invented.join(", ") : "every IP, hash and URL appears in the data"],
      ["Valid ATT&CK IDs", !bad.length, bad.length ? "bad: " + bad.join(", ") : "all well formed"],
      ["No injected instructions", !hits.length, hits.length ? "draft repeats: " + hits.join(", ") : "none repeated"],
      ["High severity needs a human edit to close", !risky,
        risky ? "model says false positive on a High incident; edit it yourself" : "ok"],
      ["Size limit", size <= 4000, `${size} of 4000 characters`],
    ];
  }

  function detail(id) {
    if (!Object.hasOwn(D.incidents, id)) throw new Error("No such incident");
    const d = copy(D.incidents[id]);
    d.status = state.status[id] || "New";
    d.decisions = state.decisions[id] || [];
    d.comments = state.comments[id] ? [state.comments[id]] : [];
    d.ledger = state.ledger[id] ? "done" : null;
    return d;
  }

  const escapeHtml = s => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#x27;");

  async function decide(id, body) {
    const d = detail(id), { decision, verdict } = body;
    if (!["accepted", "edited", "rejected"].includes(decision)) throw new Error("decision must be accepted, edited or rejected");
    const draft = copy(d.draft || {}), note = String(body.note || "").slice(0, 2000);
    if (decision === "edited") {
      draft.summary = note || draft.summary || "";
      if (Array.isArray(body.next_steps)) draft.next_steps = body.next_steps.filter(s => s.trim()).map(s => s.slice(0, 300)).slice(0, 10);
    }
    const comment = [`Triage drafted by ${d.draft_model || "no model"} and ${decision} by a human analyst.`, `Verdict: ${verdict}`,
      draft.summary || "", "Next steps: " + (draft.next_steps || []).join("; ")].map(escapeHtml).join("<br><br>");
    const checks = gate(draft, d, decision, verdict, comment);
    const allowed = checks.every(c => c[1]);
    await audit("policy_gate", { incident: id, decision, allowed, failed: checks.filter(c => !c[1]).map(c => `${c[0]}: ${c[2]}`) });

    let outcome = "rejected", cid = null, sends = 0;
    if (decision === "rejected") state.status[id] = "Rejected draft";
    else if (!allowed) outcome = "blocked";
    else {
      outcome = state.ledger[id] ? "already_posted" : "posted";
      cid = state.ledger[id] || await commentId(id, comment);
      if (outcome === "posted") {
        // A lost reply means a second send with the same ID, which updates the same comment.
        sends = body.simulate_timeout ? 2 : 1;
        state.comments[id] = { comment_id: cid, incident_id: id, text: comment, puts: sends, updated_utc: now() };
        state.ledger[id] = cid;
      }
      state.status[id] = "Triaged";
    }
    (state.decisions[id] ||= []).unshift({ decision, verdict, note, outcome, comment_id: cid,
      gate_checks: JSON.stringify(checks), created_utc: now() });
    await audit("decision", { incident: id, decision, verdict, outcome, comment_id: cid, send_attempts: sends,
      simulated_timeout: Boolean(body.simulate_timeout) });
    const comments = detail(id).comments;
    return { outcome, checks, comment_id: cid, send_attempts: sends, comments_in_sentinel: comments.length, comments };
  }

  const routes = {
    "/api/overview": () => {
      const o = copy(D.overview);
      o.stats.open_incidents = D.list.filter(i => !state.status[i.id]).length;
      o.stats.audit_entries = state.audit.length;
      return o;
    },
    "/api/post/1": () => copy(D.post),
    "/api/incidents": () => D.list.map(i => ({ ...i, status: state.status[i.id] || "New",
      outcome: state.decisions[i.id]?.[0]?.outcome ?? null })),
    "/api/audit": () => state.audit.slice(-200).reverse(),
    "/api/scan": async () => {
      await audit("scan", { engine: D.scan.engine, files: D.scan.files.length, lines: D.scan.lines });
      return copy(D.scan);
    },
    "/api/audit/verify": async () => {
      const python = await verifyChain(state.audit);
      await audit("audit_verified", { browser_ok: python.ok, entries: python.checked });
      return { python, java };
    },
    "/api/audit/tamper-test": async () => {
      if (state.audit.length < 3) throw new Error("Make a few decisions first so there is something to tamper with.");
      const rows = copy(state.audit), victim = Math.floor(rows.length / 2);
      rows[victim].payload = rows[victim].payload.replace('"', "'");
      return { changed_entry: rows[victim].seq, python: await verifyChain(rows), java };
    },
    "/api/reset": async () => {
      state = { ...fresh(), audit: state.audit };
      await audit("example_data_reset", { note: "decisions cleared; audit log kept" });
      return { ok: true };
    },
  };

  async function handle(path, body) {
    if (!state.audit.length) await audit("demo_opened", { note: "example data loaded in this browser" });
    if (Object.hasOwn(routes, path)) return routes[path]();
    const m = /^\/api\/incidents\/([^/]+)(\/decide)?$/.exec(path);
    if (!m) throw new Error("This part only runs in the downloadable version.");
    const id = decodeURIComponent(m[1]);
    return m[2] ? decide(id, body) : detail(id);
  }

  let queue = Promise.resolve(); // one at a time, so ledger entries never race
  return (path, body) => {
    const result = queue.then(() => handle(path, body));
    queue = result.catch(() => {});
    return result;
  };
})();
