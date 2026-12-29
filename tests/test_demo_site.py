"""The public website must reach the same decisions as the real hub."""
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from hub import seed, server

ROOT = Path(__file__).resolve().parent.parent
CASES = [
    ("sample-001", {"decision": "accepted", "verdict": "false_positive"}),
    ("sample-002", {"decision": "accepted", "verdict": "true_positive"}),
    ("sample-003", {"decision": "accepted", "verdict": "true_positive"}),
    ("sample-003", {"decision": "edited", "verdict": "true_positive", "note": "It's 203.0.113.77 <again> & more.",
                    "next_steps": ["Block 203.0.113.77", ""]}),
    ("sample-004", {"decision": "accepted", "verdict": "true_positive", "simulate_timeout": True}),
    ("sample-004", {"decision": "accepted", "verdict": "true_positive"}),
    ("sample-005", {"decision": "rejected", "verdict": "benign_positive"}),
]
RUNNER = """
globalThis.window = globalThis;
const fs = require("fs"), dir = process.argv[2];
for (const f of ["data.js", "static-api.js"]) (0, eval)(fs.readFileSync(dir + "/" + f, "utf8"));
(async () => {
  const out = [];
  for (const [id, body] of JSON.parse(process.argv[3])) out.push(await GATEHOUSE_STATIC(`/api/incidents/${id}/decide`, body));
  const good = await GATEHOUSE_STATIC("/api/audit/verify", {}), bad = await GATEHOUSE_STATIC("/api/audit/tamper-test", {});
  console.log(JSON.stringify({ out, good: good.python.ok, bad: bad.python.ok }));
})();
"""


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    spec = importlib.util.spec_from_file_location("demo_build", ROOT / "demo_site" / "build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    out = tmp_path_factory.mktemp("site")
    module.build(out)
    return out


def test_site_has_no_local_paths_or_token(site):
    page = (site / "index.html").read_text(encoding="utf-8")
    data = (site / "data.js").read_text(encoding="utf-8")
    assert "__GATEHOUSE_TOKEN__" not in page and server.TOKEN not in page
    assert "first_seen" not in data
    assert json.dumps(str(ROOT))[1:-1] not in data and ROOT.as_posix() not in data


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_site_decides_like_the_hub(site, tmp_path):
    seed.reset_examples(server.CONN)
    expected = [server.decide(i, dict(body)) for i, body in CASES]
    seed.reset_examples(server.CONN)
    runner = tmp_path / "run.js"
    runner.write_text(RUNNER, encoding="utf-8")
    cmd = ["node", str(runner), str(site), json.dumps(CASES)]
    done = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
    result = json.loads(done.stdout)
    keys = ("outcome", "comment_id", "send_attempts", "comments_in_sentinel")
    for want, got in zip(expected, result["out"], strict=True):
        assert {k: got[k] for k in keys} == {k: want[k] for k in keys}
        assert got["checks"] == [list(c) for c in want["checks"]]
    assert result["good"] is True and result["bad"] is False
