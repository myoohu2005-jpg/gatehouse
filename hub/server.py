"""Gatehouse: a local web hub for the security portfolio.

Standard library only, so it runs from a USB drive with any Python 3.10+:

    python -m hub.server            # opens the browser
    python -m hub.server --no-browser --port 8765

The server only listens on 127.0.0.1, refuses requests for other host names (DNS
rebinding), and every request that changes something must carry a per-session token
that only the page served by this process knows (cross-site request forgery).
"""
from __future__ import annotations

import argparse
import html
import json
import mimetypes
import os
import re
import secrets
import socket
import statistics
import sys
import threading
import time
import urllib.request
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "posts" / "01-sentinel-soc-lab"))

from triage import policy  # noqa: E402
from triage.incident import command_lines, decode_powershell  # noqa: E402

from hub import db, native, seed  # noqa: E402

WEB = ROOT / "web"
DATA = Path(os.getenv("GATEHOUSE_DATA", ROOT / "data"))
DB_PATH = DATA / "gatehouse.db"
P1 = seed.P1
TOKEN = secrets.token_urlsafe(32)
MAX_BODY = 64 * 1024
TACTIC_ORDER = ["InitialAccess", "Execution", "Persistence", "PrivilegeEscalation", "DefenseEvasion",
                "CredentialAccess", "Discovery", "CommandAndControl", "Impact"]

CONN = db.connect(DB_PATH)
seed.ensure_seeded(CONN)


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def rows(sql: str, *args) -> list[dict]:
    return [dict(r) for r in CONN.execute(sql, args).fetchall()]


def meta(key: str, default: str = "") -> str:
    r = CONN.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return r["value"] if r else default


# ---------------------------------------------------------------------------
# Read models
# ---------------------------------------------------------------------------

def ollama_up() -> bool:
    host = os.getenv("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
    try:
        with urllib.request.urlopen(host + "/api/tags", timeout=0.4):
            return True
    except OSError:
        return False


def overview() -> dict:
    det = rows("SELECT detected, minutes FROM detections WHERE post = ?", P1)
    caught = [d for d in det if d["detected"]]
    minutes = [d["minutes"] for d in caught if d["minutes"] is not None]
    posts = rows("SELECT * FROM posts ORDER BY number")
    for p in posts:
        p["languages"] = json.loads(p["languages"])
    sift = native.sift_binary()
    return {
        "posts": posts,
        "data_source": meta("data_source", "example"),
        "stats": {
            "rules": CONN.execute("SELECT COUNT(*) FROM rules").fetchone()[0],
            "tested": len(det),
            "caught": len(caught),
            "median_minutes": round(statistics.median(minutes), 1) if minutes else None,
            "open_incidents": CONN.execute("SELECT COUNT(*) FROM incidents WHERE status = 'New'").fetchone()[0],
            "audit_entries": CONN.execute("SELECT COUNT(*) FROM audit").fetchone()[0],
        },
        "engines": {
            "sift": sift.name if sift else None,
            "java": native.java_available(),
            "ollama": ollama_up(),
            "python": sys.version.split()[0],
        },
    }


def post_one() -> dict:
    rules = rows("SELECT * FROM rules WHERE post = ? ORDER BY rule_id", P1)
    det = {d["rule_id"]: d for d in rows("SELECT * FROM detections WHERE post = ?", P1)}
    for r in rules:
        for k in ("tactics", "techniques", "false_positives"):
            r[k] = json.loads(r[k])
        r["result"] = det.get(r["rule_id"])
    coverage = []
    for tactic in TACTIC_ORDER:
        cells = []
        for r in rules:
            if tactic in r["tactics"]:
                res = r["result"]
                cells.append({"rule_id": r["rule_id"], "name": r["name"],
                              "state": "untested" if not res else ("caught" if res["detected"] else "missed")})
        coverage.append({"tactic": tactic, "cells": cells})
    return {"rules": rules, "coverage": coverage, "data_source": meta("data_source", "example")}


def incident_list() -> list[dict]:
    out = rows("""SELECT i.id, i.number, i.title, i.severity, i.created_utc, i.status, i.source,
                         (SELECT outcome FROM decisions d WHERE d.incident_id = i.id ORDER BY d.id DESC LIMIT 1) AS outcome
                  FROM incidents i ORDER BY i.number""")
    return out


def decoded_for(inc: dict) -> dict:
    return {line[:80]: d for line in command_lines(inc) if (d := decode_powershell(line))}


def incident_detail(incident_id: str) -> dict:
    r = CONN.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not r:
        raise ApiError(404, "No such incident")
    inc = json.loads(r["data"])
    d = CONN.execute("SELECT * FROM drafts WHERE incident_id = ?", (incident_id,)).fetchone()
    draft = json.loads(d["data"]) if d else None
    rule_id = (re.match(r"\[(SOC-\d+)\]", inc["title"]) or [None, None])[1]
    rule = CONN.execute("SELECT plain FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()
    return {
        "incident": inc,
        "status": r["status"],
        "plain": rule["plain"] if rule else "",
        "decoded": decoded_for(inc),
        "draft": draft,
        "draft_origin": d["origin"] if d else None,
        "draft_model": d["model"] if d else None,
        "decisions": rows("SELECT * FROM decisions WHERE incident_id = ? ORDER BY id DESC", incident_id),
        "comments": rows("SELECT * FROM sentinel_comments WHERE incident_id = ?", incident_id),
        "ledger": policy.Ledger(DB_PATH).state(incident_id),
    }


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

def demo_sink(incident_id: str, fail_first: bool):
    """Behaves like Sentinel's PUT .../comments/{id}: same ID updates the same comment."""
    calls = {"n": 0}

    def send(comment_id: str, text: str) -> None:
        calls["n"] += 1
        CONN.execute(
            """INSERT INTO sentinel_comments VALUES (?, ?, ?, 1, ?)
               ON CONFLICT(comment_id) DO UPDATE SET text = excluded.text, puts = puts + 1,
               updated_utc = excluded.updated_utc""",
            (comment_id, incident_id, text, db.now()),
        )
        if fail_first and calls["n"] == 1:
            # The write reached "Sentinel" but the reply was lost: the worst case for duplicates.
            raise TimeoutError("simulated: request timed out after the server wrote the comment")

    return send, calls


def decide(incident_id: str, body: dict) -> dict:
    detail = incident_detail(incident_id)
    inc, draft = detail["incident"], detail["draft"]
    decision = body.get("decision")
    verdict = body.get("verdict", "")
    if decision not in ("accepted", "edited", "rejected"):
        raise ApiError(400, "decision must be accepted, edited or rejected")

    effective = dict(draft or {})
    note = str(body.get("note", ""))[:2000]
    if decision == "edited":
        effective["summary"] = note or effective.get("summary", "")
        steps = body.get("next_steps")
        if isinstance(steps, list):
            effective["next_steps"] = [str(s)[:300] for s in steps if str(s).strip()][:10]

    parts = [
        f"Triage drafted by {detail['draft_model'] or 'no model'} and {decision} by a human analyst.",
        f"Verdict: {verdict}",
        effective.get("summary", ""),
        "Next steps: " + "; ".join(effective.get("next_steps", [])),
    ]
    comment = "<br><br>".join(html.escape(p) for p in parts)
    gate = policy.check(effective, inc, {"decoded": detail["decoded"]}, decision, verdict, comment)
    db.audit(CONN, "policy_gate", {"incident": incident_id, "decision": decision, "allowed": gate.allowed,
                                   "failed": gate.reasons})

    outcome, cid, sends = "rejected", None, 0
    if decision != "rejected":
        if not gate.allowed:
            outcome = "blocked"
        else:
            send, calls = demo_sink(incident_id, bool(body.get("simulate_timeout")))
            outcome, cid = policy.post_once(policy.Ledger(DB_PATH), incident_id, comment, send, backoff=0.2)
            sends = calls["n"]
            CONN.execute("UPDATE incidents SET status = 'Triaged' WHERE id = ?", (incident_id,))
    if decision == "rejected":
        CONN.execute("UPDATE incidents SET status = 'Rejected draft' WHERE id = ?", (incident_id,))

    CONN.execute(
        "INSERT INTO decisions (incident_id, decision, verdict, note, gate_allowed, gate_checks, outcome, "
        "comment_id, created_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (incident_id, decision, verdict, note, int(gate.allowed), json.dumps(gate.checks), outcome, cid, db.now()),
    )
    db.audit(CONN, "decision", {"incident": incident_id, "decision": decision, "verdict": verdict,
                                "outcome": outcome, "comment_id": cid, "send_attempts": sends,
                                "simulated_timeout": bool(body.get("simulate_timeout"))})
    comments = rows("SELECT * FROM sentinel_comments WHERE incident_id = ?", incident_id)
    return {"outcome": outcome, "checks": gate.checks, "comment_id": cid, "send_attempts": sends,
            "comments_in_sentinel": len(comments), "comments": comments}


def redraft(incident_id: str) -> dict:
    try:
        from triage.llm import LLMError, ask_ollama, build_messages
    except ImportError:
        raise ApiError(400, "The 'requests' package is needed to talk to the local model: pip install requests") from None
    if not ollama_up():
        raise ApiError(400, "No local model found. Install Ollama and run: ollama pull llama3.1:8b")
    detail = incident_detail(incident_id)
    try:
        draft = ask_ollama(build_messages(detail["incident"], {}, detail["decoded"]))
    except LLMError as exc:
        raise ApiError(502, str(exc)) from None
    CONN.execute("INSERT OR REPLACE INTO drafts VALUES (?, ?, ?, 'model')",
                 (incident_id, draft.get("_model", "local model"), json.dumps(draft)))
    db.audit(CONN, "draft_created", {"incident": incident_id, "model": draft.get("_model")})
    return incident_detail(incident_id)


def scan() -> dict:
    base = ROOT / "posts" / P1
    files = sorted((base / "samples" / "incidents").glob("*.json"))
    files += sorted((base / "results" / "evidence").glob("*/*.json")) if (base / "results" / "evidence").exists() else []
    result = native.run_sift(files, base / "demo" / "watchlist.txt")
    for key in ("files",):
        result[key] = [str(Path(f).relative_to(ROOT)) if Path(f).is_absolute() else f for f in result.get(key, [])]
    db.audit(CONN, "scan", {"engine": result.get("engine"), "files": len(files), "lines": result.get("lines")})
    return result


def audit_rows() -> list:
    return CONN.execute("SELECT * FROM audit ORDER BY seq").fetchall()


def verify() -> dict:
    all_rows = audit_rows()
    py = db.verify_chain(all_rows)
    path = db.export_chain(all_rows, DATA / "exports" / "audit_chain.tsv")
    java = native.run_java_verify("chain", path)
    db.audit(CONN, "audit_verified", {"python_ok": py["ok"], "java_ok": java.get("ok"), "entries": py["checked"]})
    return {"python": py, "java": java, "export": path.name}


def tamper_test() -> dict:
    """Edit one entry in an exported copy (never the real log) and show that both checks catch it."""
    all_rows = [dict(r) for r in audit_rows()]
    if len(all_rows) < 3:
        raise ApiError(400, "Make a few decisions first so there is something to tamper with.")
    victim = len(all_rows) // 2
    original = all_rows[victim]["payload"]
    all_rows[victim]["payload"] = original.replace('"', "'", 2) if '"' in original else original + " "
    py = db.verify_chain(all_rows)
    path = db.export_chain(all_rows, DATA / "exports" / "audit_chain_tampered_copy.tsv")
    java = native.run_java_verify("chain", path)
    return {"changed_entry": all_rows[victim]["seq"], "python": py, "java": java}


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

GET_ROUTES = {
    "/api/overview": lambda m: overview(),
    "/api/post/1": lambda m: post_one(),
    "/api/incidents": lambda m: incident_list(),
    "/api/audit": lambda m: [dict(r) for r in CONN.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 200")],
}
POST_ROUTES = {
    "/api/scan": lambda m, b: scan(),
    "/api/audit/verify": lambda m, b: verify(),
    "/api/audit/tamper-test": lambda m, b: tamper_test(),
    "/api/import": lambda m, b: seed.import_lab_results(CONN),
    "/api/reset": lambda m, b: (seed.reset_examples(CONN), {"ok": True})[1],
}
INCIDENT = re.compile(r"^/api/incidents/([A-Za-z0-9_.-]{1,80})(/decide|/redraft)?$")


class Handler(BaseHTTPRequestHandler):
    server_version = "Gatehouse"
    sys_version = ""

    def log_message(self, fmt, *args):  # quiet console
        pass

    def _headers(self, status: int, ctype: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()

    def _json(self, status: int, data) -> None:
        body = json.dumps(data, default=str).encode()
        self._headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def do_GET(self):  # noqa: N802
        if not self._host_ok():
            return self._json(403, {"error": "Gatehouse only answers on localhost"})
        path = urlparse(self.path).path
        try:
            if path in GET_ROUTES:
                return self._json(200, GET_ROUTES[path](None))
            m = INCIDENT.match(path)
            if m and not m.group(2):
                return self._json(200, incident_detail(m.group(1)))
            if path.startswith("/api/"):
                raise ApiError(404, "Not found")
            return self._static(path)
        except ApiError as exc:
            return self._json(exc.status, {"error": str(exc)})

    def do_POST(self):  # noqa: N802
        if not self._host_ok():
            return self._json(403, {"error": "Gatehouse only answers on localhost"})
        if not secrets.compare_digest(self.headers.get("X-Gatehouse-Token", ""), TOKEN):
            return self._json(403, {"error": "Missing or wrong session token"})
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._json(413, {"error": "Request too large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._json(400, {"error": "Body must be a JSON object"})
        path = urlparse(self.path).path
        try:
            if path in POST_ROUTES:
                return self._json(200, POST_ROUTES[path](None, body))
            m = INCIDENT.match(path)
            if m and m.group(2) == "/decide":
                return self._json(200, decide(m.group(1), body))
            if m and m.group(2) == "/redraft":
                return self._json(200, redraft(m.group(1)))
            raise ApiError(404, "Not found")
        except ApiError as exc:
            return self._json(exc.status, {"error": str(exc)})
        except RuntimeError as exc:  # e.g. write-back still pending after retries
            return self._json(503, {"error": str(exc)})

    def _static(self, path: str) -> None:
        name = "index.html" if path in ("/", "") else path.lstrip("/")
        target = (WEB / name).resolve()
        if WEB.resolve() not in target.parents or not target.is_file():
            return self._json(404, {"error": "Not found"})
        data = target.read_bytes()
        if target.name == "index.html":
            data = data.replace(b"__GATEHOUSE_TOKEN__", TOKEN.encode())
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype.endswith("javascript"):
            ctype += "; charset=utf-8"
        self._headers(HTTPStatus.OK, ctype, len(data))
        self.wfile.write(data)


def free_port(preferred: int) -> int:
    for port in [preferred, *range(preferred + 1, preferred + 20)]:
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise SystemExit("No free port found")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Gatehouse local hub")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)

    port = free_port(args.port)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    print("GATEHOUSE")
    print(f"  Open {url}")
    print(f"  Data: {DB_PATH}")
    print("  Close this window or press Ctrl+C to stop.")
    db.audit(CONN, "hub_started", {"port": port})
    if not args.no_browser:
        threading.Thread(target=lambda: (time.sleep(0.8), webbrowser.open(url)), daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        db.audit(CONN, "hub_stopped", {})
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
