"""Serveur MCP (stdio) : expose 3 outils, tous routés par la passerelle de sécurité.

Lancement : MCP_TOKEN=<jeton> python -m securemcp.server
Les jetons autorisés sont lus dans l'environnement (SECUREMCP_TOKENS="jeton1:viewer,jeton2:analyst").
"""
import os

from mcp.server.fastmcp import FastMCP

from .db import connect
from .gateway import Gateway, SecurityError


def load_tokens() -> dict[str, str]:
    raw = os.environ.get("SECUREMCP_TOKENS", "")
    pairs = [p.split(":", 1) for p in raw.split(",") if ":" in p]
    return {t.strip(): r.strip() for t, r in pairs if len(t.strip()) >= 16}  # jetons trop courts refusés


def build_server() -> FastMCP:
    gateway = Gateway(connect(os.environ.get("SECUREMCP_DB", ":memory:")), load_tokens(),
                      os.environ.get("SECUREMCP_AUDIT", "audit.jsonl"))
    client_token = os.environ.get("MCP_TOKEN", "")
    mcp = FastMCP("secure-tools")

    def guarded(tool: str, **args):
        try:
            return gateway.call(client_token, tool, args)
        except SecurityError as exc:
            return {"error": str(exc)}  # message générique, détails uniquement dans l'audit

    @mcp.tool()
    def get_ticket(ticket_id: str) -> dict:
        """Lit un ticket d'incident (format INC-1234)."""
        return guarded("get_ticket", ticket_id=ticket_id)

    @mcp.tool()
    def search_kb(query: str) -> list | dict:
        """Recherche dans la base de connaissances."""
        return guarded("search_kb", query=query)

    @mcp.tool()
    def summarize_incident(ticket_id: str) -> dict:
        """Résume un incident (rôle analyst requis)."""
        return guarded("summarize_incident", ticket_id=ticket_id)

    return mcp


if __name__ == "__main__":
    build_server().run()
