"""
Netscan - Détection automatique des appareils du réseau pour SIEM-AI / SUC
Fonctionnement :
- Détecte TOUTES les interfaces réseau physiques actives de la machine
  (en excluant loopback, docker0, les bridges Docker br-*, et les veth*
  internes aux conteneurs), plutôt qu'une seule interface via la route
  par défaut — ce qui permet de couvrir plusieurs sous-réseaux en
  parallèle (ex: ens33 = 192.168.16.0/24 ET ens37 = 192.168.64.0/24).
- Toutes les SCAN_INTERVAL_SECONDS, relit la liste des interfaces : si
  l'ensemble des sous-réseaux a changé depuis le dernier passage, écrit
  une ligne dans la table `logs`.
- Fait un scan ARP (arp-scan) sur CHAQUE interface/sous-réseau détecté
  pour lister les appareils présents.
- Pour chaque IP découverte qui n'est pas déjà dans `devices`, l'ajoute
  automatiquement (owner_name vide, mac renseignée, auto_detected=true).
- Tourne en network_mode: host + cap NET_ADMIN/NET_RAW (nécessaire pour
  arp-scan, comme Suricata).
"""
import logging
import os
import re
import subprocess
import time
from datetime import datetime, timezone
import psycopg2

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

DB_CONFIG = {
    'host': os.environ.get('DB_HOST', '127.0.0.1'),
    'port': os.environ.get('DB_PORT', '5432'),
    'dbname': os.environ.get('DB_NAME', 'siemai'),
    'user': os.environ.get('DB_USER', 'siemai'),
    'password': os.environ.get('DB_PASSWORD', ''),
}
SCAN_INTERVAL_SECONDS = int(os.environ.get('SCAN_INTERVAL_SECONDS', '120'))

# Interfaces à ignorer d'office : loopback, docker0, bridges Docker (br-*),
# et les veth* internes créés pour chaque conteneur.
IFACE_IGNORE_PREFIXES = ('lo', 'docker', 'br-', 'veth')


def get_connection():
    return psycopg2.connect(connect_timeout=5, **DB_CONFIG)


def ensure_tables():
    """S'assure que logs existe et que devices a les colonnes mac/auto_detected
    (au cas où netscan démarre avant companion la toute première fois)."""
    try:
        conn = get_connection()
        with conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS logs (
                        id SERIAL PRIMARY KEY,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        source TEXT NOT NULL,
                        level TEXT NOT NULL DEFAULT 'info',
                        message TEXT NOT NULL
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS devices (
                        id SERIAL PRIMARY KEY,
                        ip TEXT UNIQUE NOT NULL,
                        owner_name TEXT,
                        hardware TEXT,
                        notes TEXT,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                    )
                """)
                cur.execute("ALTER TABLE devices ADD COLUMN IF NOT EXISTS mac TEXT")
                cur.execute("ALTER TABLE devices ADD COLUMN IF NOT EXISTS auto_detected BOOLEAN NOT NULL DEFAULT false")
        conn.close()
    except Exception as e:
        logger.error(f"Impossible d'initialiser les tables : {e}")


def write_log(source, level, message):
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
        logger.error(f"Impossible d'écrire dans logs : {e}")


def get_active_interfaces():
    """Retourne la liste [(interface, cidr), ...] de toutes les interfaces
    physiques/actives porteuses d'une adresse IPv4, en excluant loopback,
    docker0, les bridges Docker et les veth internes."""
    try:
        out = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True, text=True, timeout=5
        ).stdout
        interfaces = []
        for line in out.splitlines():
            # Format typique : "2: ens33    inet 192.168.16.102/24 brd ... scope global ..."
            m = re.match(r"^\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+/\d+)", line)
            if not m:
                continue
            iface, cidr = m.group(1), m.group(2)
            if iface.startswith(IFACE_IGNORE_PREFIXES):
                continue
            interfaces.append((iface, cidr))
        return interfaces
    except Exception as e:
        logger.error(f"Erreur détection des interfaces : {e}")
        return []


def arp_scan(iface):
    """Retourne une liste de (ip, mac) découverts sur l'interface donnée."""
    try:
        result = subprocess.run(
            ["arp-scan", "--interface", iface, "--localnet", "--retry=1", "--timeout=500"],
            capture_output=True, text=True, timeout=60
        )
        devices = []
        for line in result.stdout.splitlines():
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})", line)
            if m:
                devices.append((m.group(1), m.group(2)))
        return devices
    except Exception as e:
        logger.error(f"Erreur arp-scan sur {iface} : {e}")
        return []


def sync_devices(discovered):
    """Ajoute automatiquement les IP découvertes qui ne sont pas déjà enregistrées."""
    if not discovered:
        return 0
    added = 0
    try:
        conn = get_connection()
        with conn:
            with conn.cursor() as cur:
                cur.execute("SELECT ip FROM devices")
                known_ips = {row[0] for row in cur.fetchall()}
                for ip, mac in discovered:
                    if ip in known_ips:
                        continue
                    cur.execute(
                        """INSERT INTO devices (ip, mac, notes, auto_detected)
                           VALUES (%s, %s, %s, true)
                           ON CONFLICT (ip) DO NOTHING""",
                        (ip, mac, f"Détecté automatiquement le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')}")
                    )
                    added += 1
        conn.close()
    except Exception as e:
        logger.error(f"Erreur synchronisation devices : {e}")
    return added


def main():
    logger.info("🚀 Netscan démarré (mode multi-interfaces)")
    ensure_tables()
    write_log("network-scanner", "info", "Service de détection réseau démarré")
    last_subnets = None

    while True:
        interfaces = get_active_interfaces()
        if not interfaces:
            logger.warning("Aucune interface active détectée, nouvelle tentative dans 30s")
            time.sleep(30)
            continue

        current_subnets = {cidr for _, cidr in interfaces}
        if last_subnets is not None and current_subnets != last_subnets:
            msg = f"Changement des réseaux surveillés détecté : {last_subnets} → {current_subnets}"
            logger.warning(msg)
            write_log("network-scanner", "warning", msg)
        last_subnets = current_subnets

        total_discovered = 0
        total_added = 0
        for iface, cidr in interfaces:
            logger.info(f"Scan du réseau {cidr} sur {iface}...")
            discovered = arp_scan(iface)
            total_discovered += len(discovered)
            added = sync_devices(discovered)
            total_added += added
            logger.info(f"{len(discovered)} appareil(s) détecté(s) sur {cidr} ({iface})")

        logger.info(f"{total_discovered} appareil(s) détecté(s) au total sur {len(interfaces)} interface(s)")
        if total_added > 0:
            write_log(
                "network-scanner", "info",
                f"{total_added} nouvel(aux) appareil(s) ajouté(s) automatiquement à l'inventaire "
                f"({', '.join(cidr for _, cidr in interfaces)})"
            )
            logger.info(f"✅ {total_added} nouvel(aux) appareil(s) ajouté(s)")

        time.sleep(SCAN_INTERVAL_SECONDS)


if __name__ == '__main__':
    main()
