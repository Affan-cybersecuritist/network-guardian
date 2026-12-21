import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("backend", "notebooks"):
    sys.path.insert(0, os.path.join(ROOT, sub))

from fastapi.testclient import TestClient  # noqa: E402

import main as ng  # noqa: E402
import waf_engine  # noqa: E402

PATTERNS = (waf_engine.SQL_INJECTION_PATTERNS + waf_engine.XSS_PATTERNS
            + waf_engine.COMMAND_INJECTION_PATTERNS + waf_engine.PATH_TRAVERSAL_PATTERNS)
HDRS = {"Host": "a.example", "User-Agent": "Mozilla/5.0"}


def waf(url="/", body=""):
    return waf_engine.analyze_http_request(url=url, http_method="GET", http_headers=HDRS, http_body=body)


def test_no_waf_pattern_matches_empty_input():
    # Regression: an unescaped leading "|" made one pattern match everything.
    assert [p for p in PATTERNS if re.search(p if isinstance(p, str) else p[0], "", re.I)] == []


def test_waf_allows_benign_and_blocks_attacks():
    assert not waf("/index.html?page=2")["block"]
    assert waf("/?q=1' OR '1'='1")["block"]
    assert waf("/?x=<script>alert(1)</script>")["block"]
    assert waf("/?x=a%7C%20nc%20-l%204444")["block"]  # URL-encoded, in the query string


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(ng.db_store, "DB_PATH", str(tmp_path / "t.db"))  # never touch the real alert history
    ng.db_store.init_db()


def test_admin_endpoints_are_loopback_only(monkeypatch):
    monkeypatch.setattr(ng, "ADMIN_KEY", "")
    remote = TestClient(ng.app, client=("203.0.113.9", 5000))
    assert remote.post("/firewall/block", json={"ip": "203.0.113.9"}).status_code == 403
    assert remote.delete("/alerts").status_code == 403
    assert remote.get("/health").status_code == 200  # read-only/public stays open


def test_admin_key_required_when_set(monkeypatch):
    monkeypatch.setattr(ng, "ADMIN_KEY", "s3cret")
    c = TestClient(ng.app, client=("203.0.113.9", 5000))
    assert c.delete("/alerts").status_code == 401
    assert c.delete("/alerts", headers={"X-API-Key": "wrong"}).status_code == 401
    assert c.delete("/alerts", headers={"X-API-Key": "s3cret"}).status_code == 200


def test_cors_closed_by_default():
    r = TestClient(ng.app).get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers


def test_flagged_is_always_a_bool():
    from pcap_to_features import compute_features, extract_connections
    import pandas as pd
    rows = compute_features(extract_connections(os.path.join(ROOT, "data", "test_traffic.pcap")))
    df = pd.DataFrame(rows).drop(columns=["_src_ip", "_dst_ip", "_dst_port", "_conn_key"])
    assert all(isinstance(r["flagged"], bool) for r in ng.score_rows(df))


def test_dst_host_features_use_last_100_connections_to_host():
    from pcap_to_features import compute_features, extract_connections
    rows = compute_features(extract_connections(os.path.join(ROOT, "data", "test_traffic.pcap")))
    assert max(r["dst_host_count"] for r in rows) <= 100
    assert any(r["dst_host_count"] > r["count"] for r in rows)  # no longer just the 2-second count


def _series(times, sizes):
    return {("10.0.0.7", "203.0.113.5", 50000 + i, 443, "tcp"): {
        "src_ip": "10.0.0.7", "dst_ip": "203.0.113.5", "dst_port": 443,
        "start_time": t, "src_bytes": b, "dst_bytes": 0} for i, (t, b) in enumerate(zip(times, sizes))}


def test_beacon_needs_regular_gaps_and_sizes():
    from pcap_to_features import compute_beacon_scores
    assert len(compute_beacon_scores(_series([i * 30 for i in range(10)], [64] * 10))) == 10
    assert len(compute_beacon_scores(_series([sum(([24, 36] * 5)[:i]) for i in range(10)], [64, 70] * 5))) == 10  # jitter ok
    assert compute_beacon_scores(_series([0, 5, 70, 71, 200, 260, 261, 400, 500, 600], [64] * 10)) == {}  # irregular gaps
    assert compute_beacon_scores(_series([i * 30 for i in range(10)], [50, 4000] * 5)) == {}               # irregular sizes
    assert compute_beacon_scores(_series([i * 0.1 for i in range(50)], [64] * 50)) == {}                    # burst, not a beacon
    assert compute_beacon_scores(_series([i * 30 for i in range(5)], [64] * 5)) == {}                       # too few


def test_regular_logins_are_brute_force_not_beacon():
    from pcap_to_features import compute_beacon_scores
    series = _series([i * 2.2 for i in range(20)], [64] * 20)
    for c in series.values():
        c["dst_port"] = 22
    assert compute_beacon_scores(series) == {}
