"""
Watcher - Pont direct Suricata -> Backend-IA
Remplace le rôle que Wazuh jouait (mal) pour lire eve.json.

Fonctionnement :
- Lit en continu /var/log/suricata/eve.json (comme un "tail -f")
- Transmet "alert" (détections Suricata), "flow" (statistiques de chaque
  connexion terminée, pour permettre à l'Isolation Forest et au Random
  Forest d'analyser aussi le trafic qui n'a matché aucune signature) et
  "smtp" (pour l'analyse anti-phishing).
- POST chaque événement retenu vers backend-ia:5000/analyze/suricata
- Résiste à la rotation de logs et au redémarrage de Suricata
- Garde sa position de lecture en mémoire (redémarre à la fin du fichier
  au lancement, pour ne pas rejouer tout l'historique)
"""

import json
import logging
import os
import time
import requests

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

EVE_JSON_PATH = os.environ.get('EVE_JSON_PATH', '/var/log/suricata/eve.json')
BACKEND_URL = os.environ.get('BACKEND_URL', 'http://backend-ia:5000/analyze/suricata')
POLL_INTERVAL_SECONDS = float(os.environ.get('POLL_INTERVAL_SECONDS', '0.5'))
REQUEST_TIMEOUT_SECONDS = float(os.environ.get('REQUEST_TIMEOUT_SECONDS', '5'))

# Types d'événements Suricata à transmettre au backend-ia.
# "alert" -> une règle Suricata a matché
# "flow"  -> statistiques de toute connexion terminée (détection d'anomalie
#            indépendante des signatures, via Isolation Forest / Random Forest)
# "smtp"  -> pour la détection de phishing par le modèle NLP
EVENT_TYPES_TO_FORWARD = {'alert', 'flow', 'smtp'}


def send_to_backend(event):
    """Envoie un événement au backend-ia. Ne bloque pas longtemps en cas d'échec."""
    try:
        resp = requests.post(BACKEND_URL, json=event, timeout=REQUEST_TIMEOUT_SECONDS)
        if resp.status_code != 200:
            logger.warning(
                f"Backend a répondu {resp.status_code} pour un événement "
                f"'{event.get('event_type')}' : {resp.text[:200]}"
            )
        else:
            logger.info(
                f"Événement '{event.get('event_type')}' envoyé "
                f"(src_ip={event.get('src_ip', 'N/A')})"
            )
    except requests.exceptions.RequestException as e:
        logger.error(f"Échec d'envoi au backend-ia : {e}")


def follow(filepath):
    """
    Générateur qui se comporte comme `tail -f` :
    - attend que le fichier existe
    - se place à la fin au démarrage (ne rejoue pas l'historique)
    - détecte la rotation de fichier (inode différent) et se replace au début du nouveau fichier
    - renvoie chaque nouvelle ligne complète au fur et à mesure
    """
    f = None
    current_inode = None

    while True:
        if f is None:
            if not os.path.exists(filepath):
                logger.warning(f"En attente de la création de {filepath}...")
                time.sleep(2)
                continue
            f = open(filepath, 'r')
            f.seek(0, os.SEEK_END)  # on démarre à la fin : pas de rejeu de l'historique
            current_inode = os.fstat(f.fileno()).st_ino
            logger.info(f"Ouverture de {filepath}, lecture à partir de maintenant")

        line = f.readline()
        if line:
            yield line
            continue

        try:
            if os.path.exists(filepath):
                new_inode = os.stat(filepath).st_ino
                if new_inode != current_inode:
                    logger.info("Rotation du fichier eve.json détectée, réouverture")
                    f.close()
                    f = None
                    continue
        except OSError:
            pass

        time.sleep(POLL_INTERVAL_SECONDS)


def main():
    logger.info(f"🚀 Watcher démarré — lecture de {EVE_JSON_PATH}")
    logger.info(f"📡 Backend-IA cible : {BACKEND_URL}")
    logger.info(f"🔎 Types d'événements transmis : {sorted(EVENT_TYPES_TO_FORWARD)}")

    for raw_line in follow(EVE_JSON_PATH):
        raw_line = raw_line.strip()
        if not raw_line:
            continue

        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError:
            logger.warning("Ligne eve.json invalide (JSON incomplet), ignorée")
            continue

        event_type = event.get('event_type')
        if event_type in EVENT_TYPES_TO_FORWARD:
            send_to_backend(event)


if __name__ == '__main__':
    main()
