"""Passerelle de sécurité : tout appel d'outil passe ici avant d'atteindre les données.

Contrôles : authentification par jeton (comparaison à temps constant), rôles et permissions par outil,
limitation de débit (seau à jetons), validation stricte des entrées, journal d'audit sans fuite de secrets.
"""
import hashlib
import hmac
import json
import re
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

TICKET_RE = re.compile(r"^INC-\d{4,6}$")
QUERY_RE = re.compile(r"^[\w\s\-'àâäéèêëîïôöùûüç]{2,80}$", re.IGNORECASE)

PERMISSIONS = {  # rôle -> outils autorisés (principe du moindre privilège)
    "viewer": {"get_ticket", "search_kb"},
    "analyst": {"get_ticket", "search_kb", "summarize_incident"},
}


class SecurityError(Exception):
    """Erreur de sécurité : message volontairement générique pour ne rien révéler à l'appelant."""


class AuthError(SecurityError):
    pass


class PermissionDenied(SecurityError):
    pass


class RateLimited(SecurityError):
    pass


class ValidationError(SecurityError):
    pass


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Bucket:
    capacity: int
    refill_per_sec: float
    tokens: float = field(init=False)
    updated: float = field(init=False)

    def __post_init__(self):
        self.tokens, self.updated = float(self.capacity), time.monotonic()

    def take(self, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.refill_per_sec)
        self.updated = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class Gateway:
    def __init__(self, conn: sqlite3.Connection, tokens: dict[str, str],
                 audit_path: str | Path = "audit.jsonl", rate_capacity: int = 10,
                 rate_per_sec: float = 1.0):
        """tokens : {jeton_en_clair: rôle}. Seuls les empreintes SHA-256 sont conservées en mémoire."""
        self.conn = conn
        self._roles = {_hash(t): role for t, role in tokens.items()}
        self.audit_path = Path(audit_path)
        self._buckets: dict[str, Bucket] = {}
        self._rate = (rate_capacity, rate_per_sec)

    # -- audit -------------------------------------------------------------
    def _audit(self, principal: str, tool: str, outcome: str, **extra):
        entry = {"ts": datetime.now(timezone.utc).isoformat(), "principal": principal,
                 "tool": tool, "outcome": outcome, **extra}
        with self.audit_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    # -- contrôles ---------------------------------------------------------
    def _authenticate(self, token: str) -> tuple[str, str]:
        digest = _hash(token or "")
        for known, role in self._roles.items():
            if hmac.compare_digest(known, digest):
                return digest[:8], role  # identifiant opaque : jamais le jeton lui-même
        raise AuthError("authentification refusée")

    def _check_rate(self, principal: str):
        bucket = self._buckets.setdefault(principal, Bucket(*self._rate))
        if not bucket.take():
            raise RateLimited("trop de requêtes")

    @staticmethod
    def _validate(tool: str, args: dict) -> dict:
        if tool in {"get_ticket", "summarize_incident"}:
            ticket_id = args.get("ticket_id", "")
            if not isinstance(ticket_id, str) or not TICKET_RE.fullmatch(ticket_id):
                raise ValidationError("identifiant de ticket invalide")
            return {"ticket_id": ticket_id}
        if tool == "search_kb":
            query = args.get("query", "")
            if not isinstance(query, str) or not QUERY_RE.fullmatch(query):
                raise ValidationError("requête invalide")
            return {"query": query.strip()}
        raise ValidationError("outil inconnu")

    # -- point d'entrée ----------------------------------------------------
    def call(self, token: str, tool: str, args: dict):
        try:
            principal, role = self._authenticate(token)
        except AuthError:
            self._audit("anonymous", tool, "denied_auth")
            raise
        try:
            if tool not in PERMISSIONS.get(role, set()):
                raise PermissionDenied("permission refusée")
            self._check_rate(principal)
            clean = self._validate(tool, args)
            result = getattr(self, f"_tool_{tool}")(**clean)
        except SecurityError as exc:
            self._audit(principal, tool, f"denied_{type(exc).__name__}", role=role)
            raise
        self._audit(principal, tool, "ok", role=role, args=clean)
        return result

    # -- outils (lecture seule, requêtes paramétrées) ----------------------
    def _tool_get_ticket(self, ticket_id: str):
        row = self.conn.execute("SELECT id, title, severity, status, description FROM tickets "
                                "WHERE id = ?", (ticket_id,)).fetchone()
        return dict(row) if row else {"error": "ticket introuvable"}

    def _tool_search_kb(self, query: str):
        like = f"%{query.replace('%', '').replace('_', '')}%"
        rows = self.conn.execute("SELECT id, title, body FROM kb WHERE title LIKE ? OR body LIKE ? "
                                 "LIMIT 5", (like, like)).fetchall()
        return [dict(r) for r in rows]

    def _tool_summarize_incident(self, ticket_id: str):
        t = self._tool_get_ticket(ticket_id)
        if "error" in t:
            return t
        first = t["description"].split(".")[0].strip()
        return {"id": t["id"], "severity": t["severity"], "status": t["status"],
                "summary": f"{t['title']} — {first}."}
