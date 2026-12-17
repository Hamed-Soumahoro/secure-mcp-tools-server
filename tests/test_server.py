import asyncio

from securemcp.server import build_server, load_tokens


def test_short_tokens_are_refused(monkeypatch):
    monkeypatch.setenv("SECUREMCP_TOKENS", "court:viewer,assez-long-pour-etre-valide:analyst")
    assert load_tokens() == {"assez-long-pour-etre-valide": "analyst"}


def test_server_exposes_three_tools_and_enforces_auth(monkeypatch, tmp_path):
    monkeypatch.setenv("SECUREMCP_TOKENS", "viewer-token-0123456789:viewer")
    monkeypatch.setenv("SECUREMCP_AUDIT", str(tmp_path / "a.jsonl"))
    monkeypatch.setenv("MCP_TOKEN", "mauvais-jeton-0123456789")
    server = build_server()
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert names == {"get_ticket", "search_kb", "summarize_incident"}
    result = asyncio.run(server.call_tool("get_ticket", {"ticket_id": "INC-1001"}))
    assert "authentification refusée" in str(result)
