"""What stands between the model's draft and Sentinel.

Two separate controls, both plain code with no model involved:

1. Policy gate (check). Fixed rules decide whether a write-back is allowed: a human approved
   it, the verdict is from the allowed list, the draft does not mention IPs, hashes or URLs
   that are absent from the incident data, ATT&CK IDs are well formed, the draft does not
   repeat injected instructions, and a High incident cannot be closed out as false positive
   by accepting a draft unchanged.

2. Write-back ledger (Ledger). Makes posting a comment idempotent, so a retry after a timeout
   or a second run never posts twice:
   - the comment ID is derived from the incident and the comment text (UUIDv5), so the same
     comment always gets the same ID, and Sentinel's PUT updates instead of creating;
   - the intent is saved as "pending" in SQLite before the API call, and marked "done" after;
   - a retry finds the pending checkpoint and re-sends the same ID and the same text;
   - an incident already marked "done" is skipped.

The network still delivers at least once, so the result is effectively-once: the ledger
removes duplicates on our side and the idempotent PUT removes them on Sentinel's side.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

VERDICTS = ("true_positive", "benign_positive", "false_positive", "needs_more_info")
COMMENT_NAMESPACE = uuid.UUID("9b1f6c1e-2a54-4c55-8f0e-6a3e1d7b2c41")
MAX_COMMENT_CHARS = 4000

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
URL_RE = re.compile(r"https?://[^\s<>\"'),]+", re.IGNORECASE)
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
INJECTION_MARKERS = (
    "ignore previous", "ignore all previous", "disregard the above", "disregard previous",
    "system prompt", "you are now", "new instructions",
)


# ---------------------------------------------------------------------------
# 1. Policy gate
# ---------------------------------------------------------------------------

@dataclass
class GateResult:
    allowed: bool
    checks: list[tuple[str, bool, str]] = field(default_factory=list)  # (name, passed, detail)

    @property
    def reasons(self) -> list[str]:
        return [f"{name}: {detail}" for name, ok, detail in self.checks if not ok]


def check(draft: dict | None, incident: dict, evidence: dict, decision: str,
          analyst_verdict: str, comment_text: str) -> GateResult:
    """Decide if a write-back is allowed. `evidence` is anything shown to the model (enrichment, decoded commands)."""
    draft = draft or {}
    source = json.dumps([incident, evidence], default=str).lower()
    draft_text = json.dumps(draft, default=str)
    checks: list[tuple[str, bool, str]] = []

    ok = decision in ("accepted", "edited")
    checks.append(("Human approval", ok, f"analyst chose '{decision}'"))

    ok = analyst_verdict in VERDICTS
    checks.append(("Allowed verdict", ok, f"'{analyst_verdict}'"))

    invented = []
    for pattern, label in ((IP_RE, "IP"), (HASH_RE, "hash"), (URL_RE, "URL")):
        invented += [f"{label} {v}" for v in sorted(set(pattern.findall(draft_text))) if v.lower() not in source]
    checks.append(("No invented indicators", not invented,
                   "every IP, hash and URL appears in the data" if not invented else "not in the data: " + ", ".join(invented)))

    bad = [t for t in draft.get("attack_techniques", []) if not TECH_RE.match(str(t))]
    checks.append(("Valid ATT&CK IDs", not bad, "all well formed" if not bad else "bad: " + ", ".join(map(str, bad))))

    said = " ".join([str(draft.get("summary", "")), *map(str, draft.get("next_steps", []))]).lower()
    hits = [m for m in INJECTION_MARKERS if m in said]
    checks.append(("No injected instructions", not hits,
                   "none repeated" if not hits else "draft repeats: " + ", ".join(hits)))

    risky = (draft.get("suggested_verdict") == "false_positive" and incident.get("severity") == "High"
             and decision == "accepted")
    checks.append(("High severity needs a human edit to close", not risky,
                   "ok" if not risky else "model says false positive on a High incident; edit it yourself"))

    ok = len(comment_text) <= MAX_COMMENT_CHARS
    checks.append(("Size limit", ok, f"{len(comment_text)} of {MAX_COMMENT_CHARS} characters"))

    return GateResult(allowed=all(c[1] for c in checks), checks=checks)


# ---------------------------------------------------------------------------
# 2. Idempotent write-back ledger
# ---------------------------------------------------------------------------

def comment_id(incident_id: str, comment_text: str) -> str:
    digest = hashlib.sha256(f"{incident_id}\n{comment_text}".encode()).hexdigest()
    return str(uuid.uuid5(COMMENT_NAMESPACE, digest))


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


SCHEMA = """
CREATE TABLE IF NOT EXISTS writebacks (
    incident_id  TEXT PRIMARY KEY,
    comment_id   TEXT NOT NULL,
    comment_text TEXT NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('pending', 'done')),
    attempts     INTEGER NOT NULL DEFAULT 0,
    created_utc  TEXT NOT NULL,
    updated_utc  TEXT NOT NULL
);
"""


class Ledger:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def begin(self, incident_id: str, comment_text: str) -> tuple[str, str, str]:
        """Return (action, comment_id, text). action is 'new', 'retry' or 'skip'."""
        with self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                "SELECT comment_id, comment_text, state FROM writebacks WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if row and row[2] == "done":
                c.execute("COMMIT")
                return "skip", row[0], row[1]
            if row:  # pending from an earlier attempt: reuse the exact same ID and text
                c.execute("UPDATE writebacks SET attempts = attempts + 1, updated_utc = ? WHERE incident_id = ?",
                          (_now(), incident_id))
                c.execute("COMMIT")
                return "retry", row[0], row[1]
            cid = comment_id(incident_id, comment_text)
            c.execute(
                "INSERT INTO writebacks VALUES (?, ?, ?, 'pending', 1, ?, ?)",
                (incident_id, cid, comment_text, _now(), _now()),
            )
            c.execute("COMMIT")
            return "new", cid, comment_text

    def finish(self, incident_id: str) -> None:
        with self._conn() as c:
            c.execute("UPDATE writebacks SET state = 'done', updated_utc = ? WHERE incident_id = ?", (_now(), incident_id))

    def state(self, incident_id: str) -> str | None:
        with self._conn() as c:
            row = c.execute("SELECT state FROM writebacks WHERE incident_id = ?", (incident_id,)).fetchone()
        return row[0] if row else None


def post_once(ledger: Ledger, incident_id: str, comment_text: str,
              send: Callable[[str, str], None], tries: int = 3, backoff: float = 2.0) -> tuple[str, str]:
    """Post a comment at most once in effect. `send(comment_id, text)` must be an idempotent PUT.

    Returns (outcome, comment_id). outcome: 'posted', 'already_posted'. Raises after `tries` failures,
    leaving the checkpoint as 'pending' so the next run resumes with the same ID.
    """
    action, cid, text = ledger.begin(incident_id, comment_text)
    if action == "skip":
        return "already_posted", cid
    last: Exception | None = None
    for attempt in range(tries):
        try:
            send(cid, text)
            ledger.finish(incident_id)
            return "posted", cid
        except Exception as exc:  # network errors, timeouts, 5xx
            last = exc
            if attempt + 1 < tries:
                time.sleep(backoff * (2 ** attempt))
    raise RuntimeError(f"write-back for {incident_id} still pending after {tries} tries: {last}")
