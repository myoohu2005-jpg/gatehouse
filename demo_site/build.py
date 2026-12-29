"""Build the public website: the same web/ interface, with example data and no server.

    python demo_site/build.py _site
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/myoohu2005-jpg/gatehouse"
URL = "https://myoohu2005-jpg.github.io/gatehouse/"
ABOUT = "A cybersecurity portfolio: Microsoft Sentinel detections, AI triage with safety checks, and a tamper-evident ledger."


def snapshot() -> dict:
    """Read the example data through the real hub, so the website cannot drift from it."""
    os.environ.setdefault("GATEHOUSE_DATA", tempfile.mkdtemp(prefix="gatehouse-site-"))
    sys.path.insert(0, str(ROOT))
    from hub import seed, server

    seed.reset_examples(server.CONN)
    listing = server.incident_list()
    scan = server.scan()
    scan["engine"] = f"{scan['engine']}, result saved when this site was built"
    scan["files"] = [Path(f).as_posix() for f in scan["files"]]
    for value in scan.values():
        if isinstance(value, dict):
            for item in value.get("items", []):
                item.pop("first_seen", None)  # a full path on the computer that built the site
    return {"overview": server.overview(), "post": server.post_one(), "list": listing, "scan": scan,
            "incidents": {i["id"]: server.incident_detail(i["id"]) for i in listing},
            "namespace": str(server.policy.COMMENT_NAMESPACE)}


def swap(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise SystemExit(f"demo_site/build.py: expected exactly one {old!r} in web/index.html")
    return text.replace(old, new)


def build(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name in ("app.js", "gatehouse.css", "favicon.svg"):
        shutil.copy(ROOT / "web" / name, out / name)
    shutil.copy(ROOT / "demo_site" / "static-api.js", out / "static-api.js")
    shutil.copy(ROOT / "docs" / "screenshots" / "home.png", out / "preview.png")
    (out / "data.js").write_text("window.GATEHOUSE_DATA = " + json.dumps(snapshot(), default=str) + ";\n", encoding="utf-8")

    page = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    page = swap(page, '<meta name="gatehouse-token" content="__GATEHOUSE_TOKEN__">', f"""<meta name="gatehouse-token" content="">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="description" content="{ABOUT}">
<meta property="og:title" content="Gatehouse">
<meta property="og:description" content="{ABOUT}">
<meta property="og:image" content="{URL}preview.png">
<meta property="og:url" content="{URL}">""")
    page = swap(page, "<p>Gatehouse runs on this computer only. Nothing you do here is sent anywhere.</p>",
                "<p>This is a public demo with example data. It runs in your browser and nothing you do here is sent anywhere. "
                f'<a href="{REPO}">Get the code and the full version</a>.</p>')
    page = swap(page, '<script src="app.js"></script>',
                '<script src="data.js"></script>\n<script src="static-api.js"></script>\n<script src="app.js"></script>')
    (out / "index.html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    build(Path(sys.argv[1] if len(sys.argv) > 1 else "_site"))
