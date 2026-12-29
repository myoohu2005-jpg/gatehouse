"""Gatehouse database (SQLite, part of Python's standard library, so nothing to install).

The audit table is tamper-evident: every entry stores the SHA-256 of the entry before it,
and SQLite triggers refuse UPDATE and DELETE on it. Changing an old entry by editing the
file directly breaks the hash chain, which both the Python check and the independent Java
verifier (native/ledger-verify) will report.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
_lock = threading.Lock()

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS posts (
    slug      TEXT PRIMARY KEY,
    number    INTEGER NOT NULL UNIQUE,
    title     TEXT NOT NULL,
    subtitle  TEXT NOT NULL,
    summary   TEXT NOT NULL,
    status    TEXT NOT NULL CHECK (status IN ('manned', 'planned')),
    languages TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS rules (
    post        TEXT NOT NULL REFERENCES posts(slug),
    rule_id     TEXT NOT NULL,
    name        TEXT NOT NULL,
    plain       TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL,
    status      TEXT NOT NULL,
    tactics     TEXT NOT NULL,
    techniques  TEXT NOT NULL,
    description TEXT NOT NULL,
    false_positives TEXT NOT NULL,
    query       TEXT NOT NULL,
    PRIMARY KEY (post, rule_id)
);

CREATE TABLE IF NOT EXISTS detections (
    id            INTEGER PRIMARY KEY,
    post          TEXT NOT NULL REFERENCES posts(slug),
    rule_id       TEXT NOT NULL,
    technique     TEXT NOT NULL,
    simulated_utc TEXT NOT NULL,
    detected      INTEGER NOT NULL CHECK (detected IN (0, 1)),
    minutes       REAL,
    source        TEXT NOT NULL CHECK (source IN ('example', 'lab'))
);

CREATE TABLE IF NOT EXISTS incidents (
    id          TEXT PRIMARY KEY,
    post        TEXT NOT NULL REFERENCES posts(slug),
    number      INTEGER,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    created_utc TEXT,
    data        TEXT NOT NULL,
    source      TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'New'
);

CREATE TABLE IF NOT EXISTS drafts (
    incident_id TEXT PRIMARY KEY REFERENCES incidents(id),
    model       TEXT NOT NULL,
    data        TEXT NOT NULL,
    origin      TEXT NOT NULL CHECK (origin IN ('example', 'model'))
);

CREATE TABLE IF NOT EXISTS decisions (
    id           INTEGER PRIMARY KEY,
    incident_id  TEXT NOT NULL REFERENCES incidents(id),
    decision     TEXT NOT NULL,
    verdict      TEXT NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    gate_allowed INTEGER NOT NULL,
    gate_checks  TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    comment_id   TEXT,
    created_utc  TEXT NOT NULL
);

-- Stand-in for Sentinel's comments API in demo mode. PUT semantics: same comment_id = same row.
CREATE TABLE IF NOT EXISTS sentinel_comments (
    comment_id  TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    text        TEXT NOT NULL,
    puts        INTEGER NOT NULL DEFAULT 1,
    updated_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    seq       INTEGER PRIMARY KEY,
    ts        TEXT NOT NULL,
    event     TEXT NOT NULL,
    payload   TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL UNIQUE
);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")  # survive the USB being pulled out mid-write
    conn.executescript(SCHEMA)
    return conn


def entry_hash(prev: str, seq: int, ts: str, event: str, payload: str) -> str:
    return hashlib.sha256(f"{prev}\n{seq}\n{ts}\n{event}\n{payload}".encode()).hexdigest()


def audit(conn: sqlite3.Connection, event: str, data: dict) -> int:
    payload = json.dumps(data, sort_keys=True, default=str, ensure_ascii=False)
    with _lock:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (row["seq"] + 1, row["hash"]) if row else (1, GENESIS)
            ts = now()
            conn.execute(
                "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?)",
                (seq, ts, event, payload, prev, entry_hash(prev, seq, ts, event, payload)),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return seq


def verify_chain(rows) -> dict:
    """Python check of the audit chain (the Java tool repeats this independently)."""
    prev, checked = GENESIS, 0
    for expected_seq, r in enumerate(rows, 1):
        if r["seq"] != expected_seq:
            return {"ok": False, "checked": checked, "first_bad": r["seq"],
                    "problem": f"entry {r['seq']} found where {expected_seq} was expected (removed or reordered)"}
        if r["prev_hash"] != prev:
            return {"ok": False, "checked": checked, "first_bad": r["seq"],
                    "problem": f"entry {r['seq']} does not point to the entry before it"}
        if entry_hash(prev, r["seq"], r["ts"], r["event"], r["payload"]) != r["hash"]:
            return {"ok": False, "checked": checked, "first_bad": r["seq"],
                    "problem": f"entry {r['seq']} was changed after it was written"}
        prev, checked = r["hash"], checked + 1
    return {"ok": True, "checked": checked, "first_bad": None, "problem": "", "last_hash": prev}


def export_chain(rows, path: Path) -> Path:
    """Write the chain in the tab-separated format the Java verifier reads."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            b64 = base64.b64encode(r["payload"].encode()).decode()
            fh.write("\t".join([str(r["seq"]), r["ts"], r["event"], r["prev_hash"], r["hash"], b64]) + "\n")
    return path
