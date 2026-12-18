"""
Connexion et écriture vers la base PostgreSQL SIEM-AI (table actions).
Toute erreur de connexion/écriture est journalisée mais ne fait jamais
échouer l'action de blocage elle-même.
"""
import os
import logging
import psycopg2

logger = logging.getLogger(__name__)

DB_CONFIG = {
    'host': os.environ.get('DB_HOST', 'db'),
    'port': os.environ.get('DB_PORT', '5432'),
    'dbname': os.environ.get('DB_NAME', 'siemai'),
    'user': os.environ.get('DB_USER', 'siemai'),
    'password': os.environ.get('DB_PASSWORD', ''),
}


def get_connection():
    return psycopg2.connect(connect_timeout=3, **DB_CONFIG)


def _find_recent_alert_id(cur, target_ip):
    """Heuristique simple : associe l'action à la dernière alerte connue pour cette IP."""
    cur.execute(
        "SELECT id FROM alerts WHERE src_ip = %s ORDER BY created_at DESC LIMIT 1",
        (target_ip,)
    )
    row = cur.fetchone()
    return row[0] if row else None


def write_log(source, level, message):
    """Écrit une ligne dans la table logs partagée (journal technique/audit, visible sur /logs)."""
    try:
        conn = get_connection()
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO logs (source, level, message) VALUES (%s, %s, %s)",
                    (source, level, message)
                )
        conn.close()
    except Exception as e:
        logger.error(f"⚠️ Impossible d'écrire dans logs : {e}")


def insert_action(action_type, target_ip, success, triggered_by="admin", detail=""):
    """Insère une action dans la table `actions`, liée à la dernière alerte connue pour cette IP si trouvée."""
    try:
        conn = get_connection()
        with conn:
            with conn.cursor() as cur:
                alert_id = _find_recent_alert_id(cur, target_ip)
                cur.execute(
                    """
                    INSERT INTO actions
                        (alert_id, action_type, target_ip, status, triggered_by, detail)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        alert_id,
                        action_type,
                        target_ip,
                        "success" if success else "failed",
                        triggered_by,
                        detail,
                    )
                )
        conn.close()
    except Exception as e:
        logger.error(f"⚠️ Impossible d'écrire l'action en base : {e}")

    if not success:
        write_log("blocker", "error", f"Échec {action_type} sur {target_ip} : {str(detail)[:200]}")
