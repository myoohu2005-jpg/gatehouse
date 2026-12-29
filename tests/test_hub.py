import sqlite3
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from hub import db, server


def test_overview_counts():
    o = server.overview()
    assert [p["number"] for p in o["posts"]] == [1, 2, 3, 4]
    assert o["stats"]["rules"] == 14
    assert o["data_source"] in ("example", "lab")


def test_retry_after_timeout_leaves_one_comment():
    r = server.decide("sample-004", {"decision": "accepted", "verdict": "true_positive", "simulate_timeout": True})
    assert r["outcome"] == "posted"
    assert r["send_attempts"] == 2
    assert r["comments_in_sentinel"] == 1
    again = server.decide("sample-004", {"decision": "accepted", "verdict": "true_positive"})
    assert again["outcome"] == "already_posted" and again["send_attempts"] == 0
    assert again["comments_in_sentinel"] == 1


def test_gate_blocks_injection_and_invented_ip():
    assert server.decide("sample-001", {"decision": "accepted", "verdict": "false_positive"})["outcome"] == "blocked"
    assert server.decide("sample-003", {"decision": "accepted", "verdict": "true_positive"})["outcome"] == "blocked"
    fixed = server.decide("sample-003", {"decision": "edited", "verdict": "true_positive",
                                         "note": "Guessing from 203.0.113.77.", "next_steps": ["Block 203.0.113.77"]})
    assert fixed["outcome"] == "posted"


def test_reject_writes_nothing():
    r = server.decide("sample-005", {"decision": "rejected", "verdict": "benign_positive"})
    assert r["outcome"] == "rejected" and r["comments_in_sentinel"] == 0


def test_audit_is_append_only_and_verifies():
    with pytest.raises(sqlite3.DatabaseError):
        server.CONN.execute("UPDATE audit SET event = 'x' WHERE seq = 1")
    with pytest.raises(sqlite3.DatabaseError):
        server.CONN.execute("DELETE FROM audit")
    v = server.verify()
    assert v["python"]["ok"] is True
    assert v["java"]["ok"] in (True, None)  # None when Java is not installed


def test_tamper_test_is_caught_and_real_log_untouched():
    t = server.tamper_test()
    assert t["python"]["ok"] is False
    assert t["java"]["ok"] in (False, None)
    assert db.verify_chain(server.audit_rows())["ok"] is True


def test_scan_runs():
    r = server.scan()
    assert r["lines"] > 0
    assert r["ipv4"]["unique"] >= 1


@pytest.fixture(scope="module")
def http():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def call(url, method="GET", headers=None, data=b"{}"):
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=data if method == "POST" else None)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def test_post_without_token_is_refused(http):
    assert call(http + "/api/scan", "POST")[0] == 403


def test_other_host_names_are_refused(http):
    assert call(http + "/api/overview", headers={"Host": "attacker.example"})[0] == 403


def test_token_works_and_security_headers_present(http):
    status, headers, body = call(http + "/")
    assert status == 200 and server.TOKEN.encode() in body
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert call(http + "/api/scan", "POST", {"X-Gatehouse-Token": server.TOKEN})[0] == 200


def test_static_path_traversal_blocked(http):
    assert call(http + "/../hub/server.py")[0] == 404
    assert call(http + "/%2e%2e/hub/server.py")[0] == 404
