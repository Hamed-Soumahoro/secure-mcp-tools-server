"""Base SQLite synthétique (tickets et base de connaissances). Requêtes TOUJOURS paramétrées."""
import sqlite3

SEED_TICKETS = [
    ("INC-1001", "Hameçonnage signalé par un employé", "high", "open",
     "Un courriel imitant le service TI demande de réinitialiser le mot de passe. 3 clics détectés."),
    ("INC-1002", "Pic d'échecs d'authentification VPN", "medium", "investigating",
     "Plus de 200 échecs en 10 minutes depuis une même plage d'adresses. Aucun succès."),
    ("INC-1003", "Poste de travail avec processus inconnu", "high", "open",
     "L'EDR signale un processus non signé qui contacte un domaine rare toutes les 5 minutes."),
    ("INC-1004", "Certificat expiré sur le portail interne", "low", "resolved",
     "Le certificat a été renouvelé et le service redémarré. Cause : alerte d'expiration ignorée."),
]
SEED_KB = [
    ("KB-01", "Procédure de réponse à un hameçonnage",
     "Isoler le message, réinitialiser les mots de passe des comptes touchés, bloquer l'expéditeur."),
    ("KB-02", "Gestion des échecs d'authentification massifs",
     "Vérifier la source, activer le blocage temporaire, imposer l'authentification multifacteur."),
    ("KB-03", "Investigation d'un processus suspect",
     "Capturer la mémoire, isoler le poste du réseau, analyser les connexions sortantes."),
]


def connect(path: str = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE IF NOT EXISTS tickets (id TEXT PRIMARY KEY, title TEXT, "
                 "severity TEXT, status TEXT, description TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS kb (id TEXT PRIMARY KEY, title TEXT, body TEXT)")
    if conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0] == 0:
        conn.executemany("INSERT INTO tickets VALUES (?,?,?,?,?)", SEED_TICKETS)
        conn.executemany("INSERT INTO kb VALUES (?,?,?)", SEED_KB)
        conn.commit()
    return conn
