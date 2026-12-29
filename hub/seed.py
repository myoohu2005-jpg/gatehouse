"""Load posts, rules and example data into the database, and import real lab results."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from hub import db

ROOT = Path(__file__).resolve().parent.parent
POSTS = ROOT / "posts"
P1 = "01-sentinel-soc-lab"


def load_posts(conn) -> None:
    for manifest in sorted(POSTS.glob("*/post.json")):
        m = json.loads(manifest.read_text(encoding="utf-8"))
        conn.execute(
            "INSERT OR REPLACE INTO posts VALUES (?, ?, ?, ?, ?, ?, ?)",
            (manifest.parent.name, m["number"], m["title"], m["subtitle"], m["summary"], m["status"],
             json.dumps(m.get("languages", []))),
        )


def load_rules(conn) -> None:
    base = POSTS / P1
    rules = json.loads((base / "demo" / "rules.json").read_text(encoding="utf-8"))
    plain = json.loads((base / "demo" / "plain_words.json").read_text(encoding="utf-8"))
    for r in rules:
        conn.execute(
            "INSERT OR REPLACE INTO rules VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (P1, r["id"], r["name"], plain.get(r["id"], ""), r["severity"], r["status"],
             json.dumps(r["tactics"]), json.dumps(r["techniques"]), r["description"].strip(),
             json.dumps(r["false_positives"]), r["query"]),
        )


def _insert_detections(conn, rows, source: str) -> int:
    conn.execute("DELETE FROM detections WHERE post = ?", (P1,))
    n = 0
    for row in rows:
        minutes = row.get("minutes_to_alert") or None
        conn.execute(
            "INSERT INTO detections (post, rule_id, technique, simulated_utc, detected, minutes, source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (P1, row["rule_id"], row["technique"], row["simulated_utc"],
             1 if row["detected"].strip().lower() == "yes" else 0,
             float(minutes) if minutes else None, source),
        )
        n += 1
    return n


def load_examples(conn) -> None:
    base = POSTS / P1
    with (base / "demo" / "example_detection_results.csv").open(encoding="utf-8") as fh:
        _insert_detections(conn, csv.DictReader(fh), "example")
    drafts = json.loads((base / "demo" / "example_drafts.json").read_text(encoding="utf-8"))
    for f in sorted((base / "samples" / "incidents").glob("*.json")):
        inc = json.loads(f.read_text(encoding="utf-8"))
        conn.execute(
            "INSERT OR REPLACE INTO incidents (id, post, number, title, severity, created_utc, data, source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'example')",
            (inc["id"], P1, inc.get("number"), inc["title"], inc["severity"], inc.get("created_utc"), json.dumps(inc)),
        )
        if inc["id"] in drafts:
            conn.execute("INSERT OR REPLACE INTO drafts VALUES (?, ?, ?, 'example')",
                         (inc["id"], "example draft", json.dumps(drafts[inc["id"]])))


def ensure_seeded(conn) -> None:
    load_posts(conn)
    load_rules(conn)
    if not conn.execute("SELECT 1 FROM meta WHERE key = 'seeded'").fetchone():
        load_examples(conn)
        conn.execute("INSERT INTO meta VALUES ('seeded', ?)", (db.now(),))
        conn.execute("INSERT OR REPLACE INTO meta VALUES ('data_source', 'example')")
        db.audit(conn, "database_created", {"note": "example data loaded"})


def reset_examples(conn) -> None:
    for table in ("decisions", "sentinel_comments", "writebacks", "drafts", "incidents"):
        try:
            conn.execute(f"DELETE FROM {table}")
        except Exception:  # writebacks is created by the ledger on first use
            pass
    load_examples(conn)
    conn.execute("INSERT OR REPLACE INTO meta VALUES ('data_source', 'example')")
    db.audit(conn, "example_data_reset", {"note": "decisions cleared; audit log kept"})


def import_lab_results(conn) -> dict:
    """Replace example detection results with the real ones in posts/01.../results/."""
    results = POSTS / P1 / "results" / "detection_results.csv"
    if not results.exists():
        return {"ok": False, "message": "No results/detection_results.csv yet. Run tools/score_detections.py after your lab run."}
    with results.open(encoding="utf-8") as fh:
        n = _insert_detections(conn, csv.DictReader(fh), "lab")
    conn.execute("INSERT OR REPLACE INTO meta VALUES ('data_source', 'lab')")
    db.audit(conn, "lab_results_imported", {"rows": n, "file": str(results.relative_to(ROOT))})
    return {"ok": True, "message": f"Imported {n} measured results from your lab."}
