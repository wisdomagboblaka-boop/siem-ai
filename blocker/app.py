"""
Blocker - Service de blocage d'IP + isolation de machine pour SIEM-AI
Remplace server_listener.sh (script nc cassé et non persistant).

Fonctionnement :
- GET/POST "/" ou "/block-ip" avec un paramètre "ip" -> bloque l'IP via iptables (hôte)
- GET/POST "/unblock-ip" -> débloque l'IP
- GET/POST "/isolate-host" avec un paramètre "ip" -> se connecte en SSH à la
  machine cible et verrouille SON PROPRE pare-feu (n'autorise plus que le
  SSH de gestion depuis le sous-réseau interne siem-network) — utilisé pour
  isoler une machine du labo compromise, indépendamment du blocage de
  l'attaquant sur ce conteneur.
- GET/POST "/unisolate-host" -> lève l'isolation (remet les policies à ACCEPT)
- Paramètre optionnel "triggered_by" (admin par défaut, ou "auto" passé par
  n8n pour le fail-safe) pour distinguer une action manuelle d'une action
  automatique dans le journal.
- Toutes les actions sont journalisées dans /var/log/siem_block.log,
  /app/actions.log (JSON) et la table PostgreSQL `actions` via db.py
- Tourne en network_mode: host + cap NET_ADMIN pour agir sur le vrai
  pare-feu de l'hôte
"""

import ipaddress
import json
import logging
import os
import subprocess
from datetime import datetime, timezone

import paramiko
from flask import Flask, request, jsonify

from db import insert_action

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

TEXT_LOG_PATH = '/var/log/siem_block.log'
JSON_LOG_PATH = '/app/actions.log'

SSH_KEY_PATH = os.environ.get('SSH_KEY_PATH', '/app/id_isolate')
SSH_USER = os.environ.get('ISOLATE_SSH_USER', 'siemctl')
MANAGEMENT_SUBNET = os.environ.get('MANAGEMENT_SUBNET', '172.20.0.0/16')


def _iso_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def is_valid_ip(value):
    """Vérifie que la valeur est une IPv4/IPv6 valide (empêche l'injection de commande)."""
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def is_already_blocked(ip):
    """Vérifie si une règle DROP existe déjà pour cette IP (évite les doublons)."""
    result = subprocess.run(
        ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
        capture_output=True
    )
    return result.returncode == 0


def log_action(action, ip, success, triggered_by="admin", detail=""):
    """Journalise l'action en texte simple, JSON structuré, ET en base de données."""
    timestamp = _iso_now()

    try:
        with open(TEXT_LOG_PATH, 'a') as f:
            f.write(f"{timestamp} - IP {ip} : {action} - "
                    f"{'succès' if success else 'échec'} ({triggered_by}) {detail}\n")
    except OSError as e:
        logger.error(f"Impossible d'écrire dans {TEXT_LOG_PATH} : {e}")

    try:
        with open(JSON_LOG_PATH, 'a') as f:
            f.write(json.dumps({
                "timestamp": timestamp,
                "action": action,
                "ip": ip,
                "success": success,
                "triggered_by": triggered_by,
                "detail": detail,
            }) + '\n')
    except OSError as e:
        logger.error(f"Impossible d'écrire dans {JSON_LOG_PATH} : {e}")

    insert_action(action, ip, success, triggered_by, detail)


def get_ip_from_request():
    """Récupère l'IP depuis les query params (GET) ou le JSON body (POST)."""
    ip = request.args.get('ip')
    if not ip and request.is_json:
        ip = (request.get_json(silent=True) or {}).get('ip')
    return ip


def get_triggered_by_from_request():
    """Récupère l'origine de l'action (admin par défaut, ou 'auto' passé par n8n pour le fail-safe)."""
    value = request.args.get('triggered_by')
    if not value and request.is_json:
        value = (request.get_json(silent=True) or {}).get('triggered_by')
    return value if value in ('admin', 'auto') else 'admin'


# ════════════════════════════════════════
# BLOCAGE / DÉBLOCAGE D'IP (sur ce conteneur, réseau de l'hôte)
# ════════════════════════════════════════

@app.route('/', methods=['GET', 'POST'])
@app.route('/block-ip', methods=['GET', 'POST'])
def block_ip():
    ip = get_ip_from_request()
    triggered_by = get_triggered_by_from_request()

    if not ip:
        return jsonify({"status": "error", "message": "Paramètre 'ip' manquant"}), 400

    if not is_valid_ip(ip):
        logger.warning(f"Tentative de blocage avec une IP invalide : {ip!r}")
        return jsonify({"status": "error", "message": "Adresse IP invalide"}), 400

    if is_already_blocked(ip):
        logger.info(f"IP {ip} déjà bloquée, aucune action nécessaire")
        return jsonify({"status": "success", "ip": ip, "message": "IP déjà bloquée"}), 200

    try:
        subprocess.run(
            ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
            check=True, capture_output=True
        )
        logger.info(f"IP {ip} bloquée avec succès")
        log_action("block", ip, True, triggered_by=triggered_by)
        return jsonify({"status": "success", "ip": ip, "message": "IP bloquée"}), 200

    except subprocess.CalledProcessError as e:
        error_detail = e.stderr.decode() if e.stderr else str(e)
        logger.error(f"Échec du blocage de {ip} : {error_detail}")
        log_action("block", ip, False, triggered_by=triggered_by, detail=error_detail)
        return jsonify({"status": "error", "ip": ip, "message": "Échec du blocage"}), 500


@app.route('/unblock-ip', methods=['GET', 'POST'])
def unblock_ip():
    ip = get_ip_from_request()
    triggered_by = get_triggered_by_from_request()

    if not ip:
        return jsonify({"status": "error", "message": "Paramètre 'ip' manquant"}), 400

    if not is_valid_ip(ip):
        return jsonify({"status": "error", "message": "Adresse IP invalide"}), 400

    if not is_already_blocked(ip):
        return jsonify({"status": "success", "ip": ip, "message": "IP n'était pas bloquée"}), 200

    try:
        subprocess.run(
            ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            check=True, capture_output=True
        )
        logger.info(f"IP {ip} débloquée avec succès")
        log_action("unblock", ip, True, triggered_by=triggered_by)
        return jsonify({"status": "success", "ip": ip, "message": "IP débloquée"}), 200

    except subprocess.CalledProcessError as e:
        error_detail = e.stderr.decode() if e.stderr else str(e)
        logger.error(f"Échec du déblocage de {ip} : {error_detail}")
        log_action("unblock", ip, False, triggered_by=triggered_by, detail=error_detail)
        return jsonify({"status": "error", "ip": ip, "message": "Échec du déblocage"}), 500


# ════════════════════════════════════════
# ISOLATION D'UNE MACHINE TIERCE (via SSH)
# ════════════════════════════════════════

ISOLATE_COMMANDS = """
sudo iptables -F INPUT && \
sudo iptables -F OUTPUT && \
sudo iptables -A INPUT -i lo -j ACCEPT && \
sudo iptables -A OUTPUT -o lo -j ACCEPT && \
sudo iptables -A INPUT -p tcp --dport 22 -s {subnet} -j ACCEPT && \
sudo iptables -A OUTPUT -p tcp --sport 22 -d {subnet} -j ACCEPT && \
sudo iptables -P INPUT DROP && \
sudo iptables -P OUTPUT DROP
""".strip()

UNISOLATE_COMMANDS = """
sudo iptables -P INPUT ACCEPT && \
sudo iptables -P OUTPUT ACCEPT && \
sudo iptables -F INPUT && \
sudo iptables -F OUTPUT
""".strip()


def ssh_run(target_ip, commands, timeout=10):
    """Se connecte en SSH à target_ip et exécute la commande donnée.
    Retourne (success: bool, output: str)."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=target_ip,
            username=SSH_USER,
            key_filename=SSH_KEY_PATH,
            timeout=timeout,
        )
        stdin, stdout, stderr = client.exec_command(commands, timeout=timeout)
        exit_status = stdout.channel.recv_exit_status()
        out = stdout.read().decode()
        err = stderr.read().decode()
        client.close()

        if exit_status == 0:
            return True, out or "OK"
        return False, err or f"Code de sortie {exit_status}"

    except Exception as e:
        try:
            client.close()
        except Exception:
            pass
        return False, str(e)


@app.route('/isolate-host', methods=['GET', 'POST'])
def isolate_host():
    ip = get_ip_from_request()
    triggered_by = get_triggered_by_from_request()

    if not ip:
        return jsonify({"status": "error", "message": "Paramètre 'ip' manquant"}), 400
    if not is_valid_ip(ip):
        return jsonify({"status": "error", "message": "Adresse IP invalide"}), 400

    commands = ISOLATE_COMMANDS.format(subnet=MANAGEMENT_SUBNET)
    success, output = ssh_run(ip, commands)

    if success:
        logger.info(f"Machine {ip} isolée avec succès")
        log_action("isolate_host", ip, True, triggered_by=triggered_by, detail=output[:300])
        return jsonify({"status": "success", "ip": ip, "message": "Machine isolée du réseau"}), 200
    else:
        logger.error(f"Échec de l'isolation de {ip} : {output}")
        log_action("isolate_host", ip, False, triggered_by=triggered_by, detail=output[:300])
        return jsonify({"status": "error", "ip": ip, "message": "Échec de l'isolation", "detail": output}), 502


@app.route('/unisolate-host', methods=['GET', 'POST'])
def unisolate_host():
    ip = get_ip_from_request()
    triggered_by = get_triggered_by_from_request()

    if not ip:
        return jsonify({"status": "error", "message": "Paramètre 'ip' manquant"}), 400
    if not is_valid_ip(ip):
        return jsonify({"status": "error", "message": "Adresse IP invalide"}), 400

    success, output = ssh_run(ip, UNISOLATE_COMMANDS)

    if success:
        logger.info(f"Isolation de {ip} levée avec succès")
        log_action("unisolate_host", ip, True, triggered_by=triggered_by, detail=output[:300])
        return jsonify({"status": "success", "ip": ip, "message": "Isolation levée"}), 200
    else:
        logger.error(f"Échec de la levée d'isolation de {ip} : {output}")
        log_action("unisolate_host", ip, False, triggered_by=triggered_by, detail=output[:300])
        return jsonify({"status": "error", "ip": ip, "message": "Échec de la levée d'isolation", "detail": output}), 502


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "timestamp": _iso_now()})


if __name__ == '__main__':
    logger.info("🚀 Service de blocage IP démarré sur le port 9000")
    app.run(host='0.0.0.0', port=9000, debug=False)
