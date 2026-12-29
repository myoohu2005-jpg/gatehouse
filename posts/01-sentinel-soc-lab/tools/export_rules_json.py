"""Write demo/rules.json from detections/*.yaml so the Gatehouse hub needs no YAML library.

Run after changing a rule:  python tools/export_rules_json.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.rules import REPO_ROOT, load_rules

KEEP = ["id", "name", "description", "severity", "status", "tactics", "techniques", "data_sources",
        "query", "false_positives", "test"]


def main() -> int:
    rules = [{k: r.data.get(k) for k in KEEP} for r in load_rules()]
    out = REPO_ROOT / "demo" / "rules.json"
    out.write_text(json.dumps(rules, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out.relative_to(REPO_ROOT)} ({len(rules)} rules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
