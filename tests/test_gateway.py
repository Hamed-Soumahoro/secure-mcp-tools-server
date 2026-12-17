import json

import pytest

from securemcp.db import connect
from securemcp.gateway import (
    AuthError,
    Bucket,
    Gateway,
    PermissionDenied,
    RateLimited,
    ValidationError,
)

VIEWER = "viewer-token-0123456789"
ANALYST = "analyst-token-0123456789"


@pytest.fixture
def gw(tmp_path):
    return Gateway(connect(), {VIEWER: "viewer", ANALYST: "analyst"}, tmp_path / "audit.jsonl",
                   rate_capacity=3, rate_per_sec=0.0)


def audit(gw):
    return [json.loads(x) for x in gw.audit_path.read_text(encoding="utf-8").splitlines()]


def test_valid_call(gw):
    assert gw.call(VIEWER, "get_ticket", {"ticket_id": "INC-1001"})["severity"] == "high"


def test_missing_or_wrong_token_denied(gw):
    for bad in ("", "nope", None):
        with pytest.raises(AuthError):
            gw.call(bad, "get_ticket", {"ticket_id": "INC-1001"})
    assert audit(gw)[-1]["outcome"] == "denied_auth"


def test_viewer_cannot_use_analyst_tool(gw):
    with pytest.raises(PermissionDenied):
        gw.call(VIEWER, "summarize_incident", {"ticket_id": "INC-1001"})
    assert gw.call(ANALYST, "summarize_incident", {"ticket_id": "INC-1001"})["id"] == "INC-1001"


@pytest.mark.parametrize("payload", ["INC-1001' OR '1'='1", "INC-1; DROP TABLE tickets", "../etc/passwd", ""])
def test_sql_injection_attempts_rejected(gw, payload):
    with pytest.raises(ValidationError):
        gw.call(VIEWER, "get_ticket", {"ticket_id": payload})
    assert gw.call(VIEWER, "get_ticket", {"ticket_id": "INC-1001"})["id"] == "INC-1001"  # table intacte


@pytest.mark.parametrize("query", ["a", "x" * 200, "kb; DROP TABLE kb", "<script>alert(1)</script>"])
def test_bad_kb_queries_rejected(gw, query):
    with pytest.raises(ValidationError):
        gw.call(VIEWER, "search_kb", {"query": query})


def test_search_kb_returns_results(gw):
    assert gw.call(VIEWER, "search_kb", {"query": "hameçonnage"})[0]["id"] == "KB-01"


def test_rate_limit(gw):
    for _ in range(3):
        gw.call(VIEWER, "get_ticket", {"ticket_id": "INC-1001"})
    with pytest.raises(RateLimited):
        gw.call(VIEWER, "get_ticket", {"ticket_id": "INC-1001"})


def test_bucket_refills():
    b = Bucket(capacity=1, refill_per_sec=1.0)
    assert b.take(now=b.updated) and not b.take(now=b.updated)
    assert b.take(now=b.updated + 1.5)


def test_audit_never_contains_the_token(gw):
    gw.call(VIEWER, "get_ticket", {"ticket_id": "INC-1001"})
    with pytest.raises(AuthError):
        gw.call("secret-wrong-token-xyz", "get_ticket", {"ticket_id": "INC-1001"})
    text = gw.audit_path.read_text(encoding="utf-8")
    assert VIEWER not in text and "secret-wrong-token-xyz" not in text


def test_unknown_ticket_does_not_leak(gw):
    assert gw.call(VIEWER, "get_ticket", {"ticket_id": "INC-9999"}) == {"error": "ticket introuvable"}
