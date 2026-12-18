"""
Connexion et écriture vers la base PostgreSQL SIEM-AI (tables alerts et logs).
Toute erreur de connexion/écriture est journalisée mais ne fait jamais
planter le backend — la base est un ajout, pas une dépendance critique.
"""
import os
import logging
import psycopg2
from psycopg2.extras import Json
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
def _extract_signature(result_data):
    alerts_list = result_data.get("alerts")
    if alerts_list and isinstance(alerts_list, list) and len(alerts_list) > 0:
        return alerts_list[0].get("type")
    if result_data.get("alert"):
        return result_data["alert"].get("type")
    return None
def insert_alert(result_data):
    """Insère une alerte dans la table `alerts`. Retourne l'id inséré, ou None en cas d'échec."""
    try:
        conn = get_connection()
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO alerts
                        (event_timestamp, src_ip, dest_ip, event_type, signature,
                         threat_level, threat_score, raw_data)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        result_data.get("timestamp"),
                        result_data.get("src_ip", "N/A"),
                        result_data.get("dest_ip", "N/A"),
                        "email" if "is_phishing" in result_data else "network",
                        _extract_signature(result_data),
                        result_data.get("threat_level"),
                        result_data.get("threat_score", result_data.get("confidence", 0)),
                        Json(result_data),
                    )
                )
                alert_id = cur.fetchone()[0]
        conn.close()
        return alert_id
    except Exception as e:
        logger.error(f"⚠️ Impossible d'écrire l'alerte en base : {e}")
        return None
def write_log(source, level, message):
    """Écrit une ligne dans la table `logs` (celle que companion affiche
    dans son onglet Logs). Utilisé notamment pour les évènements LOW,
    qui ne méritent pas une alerte/email mais qu'on veut garder traçables."""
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
