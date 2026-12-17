# Secure MCP Tools Server

Serveur [MCP](https://modelcontextprotocol.io) (Model Context Protocol) qui expose des outils internes à un agent IA
**à travers une passerelle de sécurité** : authentification, permissions par rôle, limitation de débit,
validation stricte des entrées et journal d'audit.

> Données **synthétiques** (tickets d'incident et base de connaissances fictifs). Aucun service réel n'est utilisé.

## Pourquoi ce projet

Donner des outils à un agent, c'est lui donner une surface d'attaque. Ici, l'agent n'atteint jamais les données
directement : chaque appel passe par `Gateway.call()`, qui applique les mêmes contrôles quel que soit l'outil.

```mermaid
flowchart LR
    Agent[Agent / client MCP] --> S[Serveur MCP : 3 outils]
    S --> G{Gateway}
    G -->|1 jeton valide ?| A[Authentification]
    A -->|2 rôle autorisé ?| P[Permissions]
    P -->|3 quota ok ?| R[Rate limit]
    R -->|4 entrées valides ?| V[Validation]
    V --> T[Outil lecture seule + SQL paramétré]
    G -.-> L[(audit.jsonl)]
```

## Contrôles de sécurité

| Contrôle | Implémentation | Test |
|---|---|---|
| Authentification | Jeton comparé à temps constant (`hmac.compare_digest`) ; seules les empreintes SHA-256 sont gardées en mémoire ; jetons < 16 caractères refusés | `test_gateway.py`, `test_server.py` |
| Moindre privilège | Rôles `viewer` (2 outils) et `analyst` (3 outils) | `test_viewer_cannot_use_analyst_tool` |
| Limitation de débit | Seau à jetons par principal | `test_rate_limit`, `test_bucket_refills` |
| Injection SQL | Validation par expression régulière **et** requêtes paramétrées | `test_sql_injection_attempts_rejected` |
| Entrées abusives | Longueur et caractères bornés | `test_bad_kb_queries_rejected` |
| Fuite d'information | Messages d'erreur génériques ; détails seulement dans l'audit | `test_unknown_ticket_does_not_leak` |
| Secrets dans les logs | L'audit enregistre un identifiant opaque, jamais le jeton | `test_audit_never_contains_the_token` |
| Traçabilité | Chaque appel, autorisé ou refusé, est journalisé en JSONL | `test_gateway.py` |

## Installation

```bash
python -m venv .venv && source .venv/bin/activate     # Windows : .venv\Scripts\activate
pip install -r requirements.txt
pytest -q                                              # 18 tests
```

## Lancer le serveur

Génère des jetons longs et aléatoires (jamais dans le dépôt) :

```bash
export TOKEN=$(python -c "import secrets; print(secrets.token_urlsafe(24))")
export SECUREMCP_TOKENS="$TOKEN:analyst"   # plusieurs jetons : "tok1:viewer,tok2:analyst"
export MCP_TOKEN="$TOKEN"                  # jeton utilisé par ce client
PYTHONPATH=src python -m securemcp.server
```

Exemple de configuration pour un client MCP compatible (stdio) :

```json
{
  "mcpServers": {
    "secure-tools": {
      "command": "python",
      "args": ["-m", "securemcp.server"],
      "env": { "PYTHONPATH": "src", "SECUREMCP_TOKENS": "<jeton>:analyst", "MCP_TOKEN": "<jeton>" }
    }
  }
}
```

Le serveur a été vérifié de bout en bout avec un client MCP en stdio : liste des outils, appel valide,
appel avec identifiant malveillant refusé et audité.

## Limites

- Le jeton est fourni par l'environnement du processus : adapté à un transport stdio local, pas à un serveur
  multi-utilisateurs exposé sur le réseau (il faudrait OAuth ou mTLS, et un transport HTTP).
- Le quota est en mémoire (réinitialisé au redémarrage) et les jetons sont statiques (pas de rotation).
- Les outils sont en lecture seule : l'ajout d'outils d'écriture exigerait une approbation humaine.

## Licence

MIT
