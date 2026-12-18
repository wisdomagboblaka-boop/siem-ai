"""
Service compagnon SIEM-AI / SUC — plateforme multi-sections
- Authentification par session (rôles : admin / viewer)
- Vue d'ensemble : KPI + alertes + actions récentes
- Alertes détaillées : filtres par sévérité, recherche par IP
- Appareils : inventaire IP/propriétaire/matériel, configuration, suppression
- Logs : journal technique + audit, séparé des alertes
- État du système : santé des composants (backend-ia, blocker, base)
- Rapports : génération PDF à la demande
- Paramètres : configuration actuelle (lecture seule)
- Utilisateurs : gestion des comptes (admin uniquement)
- Assistant SOC : chatbot Groq basé sur les données réelles

Tourne sur le port 8080, connecté à siem-network (accès à la base "db")
et appelle le service blocker via son IP hôte (127.0.0.1:9000)
puisque blocker est en network_mode: host.
"""
import os
import io
import logging
import secrets
from functools import wraps
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras
import requests
from flask import (
    Flask, request, jsonify, Response, render_template_string,
    session, redirect, url_for
)
from werkzeug.security import generate_password_hash, check_password_hash
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_hex(32)

DB_CONFIG = {
    'host': os.environ.get('DB_HOST', 'db'),
    'port': os.environ.get('DB_PORT', '5432'),
    'dbname': os.environ.get('DB_NAME', 'siemai'),
    'user': os.environ.get('DB_USER', 'siemai'),
    'password': os.environ.get('DB_PASSWORD', ''),
}

BLOCKER_URL = os.environ.get('BLOCKER_URL', 'http://127.0.0.1:9000')
BACKEND_URL = os.environ.get('BACKEND_URL', 'http://backend-ia:5000')
GROQ_API_KEY = os.environ.get('GROQ_API_KEY', '')
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL = "llama-3.1-8b-instant"

ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', 'admin')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', '')


def get_connection():
    return psycopg2.connect(connect_timeout=3, **DB_CONFIG)


# ════════════════════════════════════════
# UTILISATEURS / AUTHENTIFICATION
# ════════════════════════════════════════

def ensure_users_table():
    """Crée la table users si absente (avec colonne permissions), et amorce
    un premier compte admin depuis les variables d'environnement si la table est vide."""
    try:
        conn = get_connection()
        with conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        id SERIAL PRIMARY KEY,
                        username TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        role TEXT NOT NULL DEFAULT 'viewer',
                        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                    )
                """)
                cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS permissions JSONB NOT NULL DEFAULT '{}'::jsonb")
                cur.execute("SELECT COUNT(*) FROM users")
                count = cur.fetchone()[0]
                if count == 0:
                    if ADMIN_PASSWORD:
                        cur.execute(
                            "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, 'admin')",
                            (ADMIN_USERNAME, generate_password_hash(ADMIN_PASSWORD))
                        )
                        logger.info(f"✅ Compte admin initial créé : {ADMIN_USERNAME}")
                    else:
                        logger.warning(
                            "⚠️ Aucun utilisateur en base et ADMIN_PASSWORD non défini — "
                            "personne ne pourra se connecter tant qu'un compte n'est pas créé."
                        )
        conn.close()
    except Exception as e:
        logger.error(f"⚠️ Impossible d'initialiser la table users : {e}")


def ensure_devices_table():
    """Crée la table devices si absente (inventaire des machines du réseau)."""
    try:
        conn = get_connection()
        with conn:
            with conn.cursor() as cur:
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
        logger.error(f"⚠️ Impossible d'initialiser la table devices : {e}")


def ensure_logs_table():
    """Crée la table logs si absente (journal technique + audit, séparé des alertes)."""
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
        conn.close()
    except Exception as e:
        logger.error(f"⚠️ Impossible d'initialiser la table logs : {e}")


def write_log(source, level, message):
    """Écrit une ligne d'audit/technique dans logs. N'échoue jamais bruyamment."""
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


def get_user_by_username(username):
    conn = get_connection()
    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM users WHERE username = %s", (username,))
            row = cur.fetchone()
    conn.close()
    return row


def list_users():
    conn = get_connection()
    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT id, username, role, permissions, created_at FROM users ORDER BY created_at")
            rows = cur.fetchall()
    conn.close()
    return rows


def create_user(username, password, role, permissions=None):
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO users (username, password_hash, role, permissions) VALUES (%s, %s, %s, %s)",
                (username, generate_password_hash(password), role, psycopg2.extras.Json(permissions or {}))
            )
    conn.close()


def delete_user(user_id):
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM users WHERE id = %s", (user_id,))
    conn.close()


def count_admins():
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'")
            count = cur.fetchone()[0]
    conn.close()
    return count


def fetch_devices():
    conn = get_connection()
    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT id, ip, owner_name, hardware, mac, auto_detected, notes, created_at FROM devices ORDER BY created_at DESC")
            rows = cur.fetchall()
    conn.close()
    return rows


def create_device(ip, owner_name, hardware, notes):
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO devices (ip, owner_name, hardware, notes) VALUES (%s, %s, %s, %s)",
                (ip, owner_name, hardware, notes)
            )
    conn.close()


def delete_device(device_id):
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM devices WHERE id = %s", (device_id,))
    conn.close()


def update_device(device_id, owner_name, hardware):
    """Met à jour uniquement owner_name/hardware — ne touche jamais mac ni auto_detected."""
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE devices SET owner_name = %s, hardware = %s WHERE id = %s",
                (owner_name, hardware, device_id)
            )
    conn.close()


def fetch_logs(limit=100, source=None, level=None):
    conn = get_connection()
    query = "SELECT id, created_at, source, level, message FROM logs WHERE 1=1"
    params = []
    if source:
        query += " AND source = %s"
        params.append(source)
    if level:
        query += " AND level = %s"
        params.append(level)
    query += " ORDER BY created_at DESC LIMIT %s"
    params.append(limit)
    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(query, params)
            rows = cur.fetchall()
    conn.close()
    return rows


def fetch_log_sources():
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("SELECT DISTINCT source FROM logs ORDER BY source")
            rows = [r[0] for r in cur.fetchall()]
    conn.close()
    return rows


def delete_log(log_id):
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM logs WHERE id = %s", (log_id,))
    conn.close()


def purge_logs_older_than(days):
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM logs WHERE created_at < now() - (%s || ' days')::interval", (days,))
            count = cur.rowcount
    conn.close()
    return count


def delete_action(action_id):
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM actions WHERE id = %s", (action_id,))
    conn.close()


def purge_actions_older_than(days):
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM actions WHERE created_at < now() - (%s || ' days')::interval", (days,))
            count = cur.rowcount
    conn.close()
    return count


def get_device_status(ip):
    """Statut courant d'une IP, déduit de la dernière action de chaque type."""
    conn = get_connection()
    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """SELECT action_type, status FROM actions
                   WHERE target_ip = %s AND action_type IN ('block','unblock')
                   ORDER BY created_at DESC LIMIT 1""",
                (ip,)
            )
            block_row = cur.fetchone()
            cur.execute(
                """SELECT action_type, status FROM actions
                   WHERE target_ip = %s AND action_type IN ('isolate_host','unisolate_host')
                   ORDER BY created_at DESC LIMIT 1""",
                (ip,)
            )
            isolate_row = cur.fetchone()
    conn.close()
    blocked = bool(block_row and block_row['action_type'] == 'block' and block_row['status'] == 'success')
    isolated = bool(isolate_row and isolate_row['action_type'] == 'isolate_host' and isolate_row['status'] == 'success')
    return blocked, isolated


ALL_PERMISSION_ACTIONS = [
    ("view_alerts", "Voir les alertes"),
    ("block_ip", "Bloquer / débloquer une IP"),
    ("isolate_host", "Isoler / lever l'isolation d'une machine"),
    ("manage_devices", "Ajouter / supprimer des appareils de l'inventaire"),
    ("view_logs", "Voir le journal des logs"),
    ("manage_journal", "Supprimer des entrées du journal (actions/logs)"),
    ("view_reports", "Générer des rapports PDF"),
    ("view_system", "Voir l'état du système"),
    ("view_settings", "Voir les paramètres"),
]


def get_action_permissions():
    """Calcule ce que l'utilisateur en session a le droit de faire.
    allowed_ips=None signifie « toutes les IP » (admin uniquement)."""
    role = session.get('role')
    if role == 'admin':
        return {
            'can_block': True, 'can_isolate': True, 'can_manage_devices': True,
            'can_view_reports': True, 'can_view_system': True, 'can_view_settings': True,
            'can_view_logs': True, 'can_manage_journal': True,
            'allowed_ips': None,
        }
    if role == 'custom':
        perms = session.get('permissions') or {}
        actions = perms.get('actions', [])
        devices = perms.get('devices', [])
        return {
            'can_block': 'block_ip' in actions,
            'can_isolate': 'isolate_host' in actions,
            'can_manage_devices': 'manage_devices' in actions,
            'can_view_reports': 'view_reports' in actions,
            'can_view_system': 'view_system' in actions,
            'can_view_settings': 'view_settings' in actions,
            'can_view_logs': 'view_logs' in actions,
            'can_manage_journal': 'manage_journal' in actions,
            'allowed_ips': devices,
        }
    # viewer : lecture seule sur tout, aucune action
    return {
        'can_block': False, 'can_isolate': False, 'can_manage_devices': False,
        'can_view_reports': True, 'can_view_system': True, 'can_view_settings': True,
        'can_view_logs': True, 'can_manage_journal': False,
        'allowed_ips': [],
    }


def check_action_allowed(kind, ip):
    """Vérification côté serveur (ne jamais se fier uniquement à l'affichage des boutons)."""
    perms = get_action_permissions()
    if kind == 'block' and not perms['can_block']:
        return False
    if kind == 'isolate' and not perms['can_isolate']:
        return False
    if perms['allowed_ips'] is not None and ip not in perms['allowed_ips']:
        return False
    return True


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            write_log("auth", "warning", f"{session.get('username')} a tenté d'accéder à une section admin sans autorisation")
            return Response("Accès réservé aux administrateurs.", status=403)
        return f(*args, **kwargs)
    return wrapper


# ════════════════════════════════════════
# DONNÉES
# ════════════════════════════════════════

def fetch_recent_alerts(limit=20, severity=None, ip_search=None):
    conn = get_connection()
    query = """SELECT id, created_at, src_ip, dest_ip, event_type, signature,
                      threat_level, threat_score
               FROM alerts WHERE 1=1"""
    params = []
    if severity:
        query += " AND threat_level = %s"
        params.append(severity)
    if ip_search:
        query += " AND (src_ip ILIKE %s OR dest_ip ILIKE %s)"
        params.extend([f"%{ip_search}%", f"%{ip_search}%"])
    query += " ORDER BY created_at DESC LIMIT %s"
    params.append(limit)

    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(query, params)
            rows = cur.fetchall()
    conn.close()
    return rows


def fetch_recent_actions(limit=20):
    conn = get_connection()
    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """SELECT a.id, a.created_at, a.action_type, a.target_ip, a.status,
                          a.triggered_by, al.signature
                   FROM actions a LEFT JOIN alerts al ON a.alert_id = al.id
                   ORDER BY a.created_at DESC LIMIT %s""",
                (limit,)
            )
            rows = cur.fetchall()
    conn.close()
    return rows


def fetch_severity_counts():
    conn = get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("SELECT threat_level, COUNT(*) FROM alerts GROUP BY threat_level")
            rows = cur.fetchall()
    conn.close()
    return dict(rows)


def check_service_health(name, url):
    try:
        resp = requests.get(url, timeout=3)
        if resp.status_code == 200:
            return {"name": name, "up": True, "detail": resp.json()}
        return {"name": name, "up": False, "detail": f"HTTP {resp.status_code}"}
    except requests.exceptions.RequestException as e:
        return {"name": name, "up": False, "detail": str(e)[:80]}


# ════════════════════════════════════════
# STYLE PARTAGÉ + STRUCTURE (SHELL)
# ════════════════════════════════════════

BASE_CSS = """
  :root {
    --bg: #0a0e16; --panel: #10151f; --panel-2: #141b28; --border: #212b3a;
    --text: #dbe4f0; --muted: #6d7c93; --accent: #2dd4bf; --accent-dim: #164e46;
    --critical: #fb5c7c; --high: #ffa94d; --medium: #ffd43b; --ok: #34d399;
  }
  * { box-sizing: border-box; }
  @media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }
  body { font-family: 'IBM Plex Sans', sans-serif; background: var(--bg); color: var(--text); margin: 0; }
  code, .mono { font-family: 'JetBrains Mono', monospace; }
  a { color: var(--accent); }

  .shell { display: flex; min-height: 100vh; }
  .sidebar {
    width: 230px; flex-shrink: 0; background: var(--panel);
    border-right: 1px solid var(--border); display: flex; flex-direction: column;
    padding: 20px 0;
  }
  .sidebar .brand { display: flex; align-items: center; gap: 10px; padding: 0 20px 20px; border-bottom: 1px solid var(--border); margin-bottom: 12px; }
  .sidebar .brand h1 { font-family: 'Space Grotesk', sans-serif; font-size: 15px; margin: 0; line-height: 1.25; }
  .sidebar nav { flex: 1; }
  .sidebar a.nav-link {
    display: flex; align-items: center; gap: 10px; padding: 10px 20px;
    color: var(--muted); text-decoration: none; font-size: 13.5px; font-weight: 500;
    border-left: 2.5px solid transparent;
  }
  .sidebar a.nav-link:hover { color: var(--text); background: rgba(255,255,255,0.02); }
  .sidebar a.nav-link.active { color: var(--accent); border-left-color: var(--accent); background: rgba(45,212,191,0.06); }
  .sidebar .user-box { padding: 14px 20px; border-top: 1px solid var(--border); font-size: 12.5px; }
  .sidebar .user-box .who { color: var(--text); font-weight: 500; }
  .sidebar .user-box .role { color: var(--muted); font-family: 'JetBrains Mono', monospace; font-size: 11px; }
  .sidebar .user-box a.logout { display: inline-block; margin-top: 8px; color: var(--critical); font-size: 12px; }

  .main { flex: 1; padding: 26px 34px 60px; min-width: 0; }
  .page-head { margin-bottom: 22px; }
  .page-head h2 { font-family: 'Space Grotesk', sans-serif; font-size: 20px; margin: 0 0 4px; }
  .page-head p { color: var(--muted); font-size: 13px; margin: 0; }

  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 24px; }
  .kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; }
  .kpi .label { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }
  .kpi .value { font-family: 'Space Grotesk', sans-serif; font-size: 26px; font-weight: 700; margin-top: 6px; }
  .kpi.crit .value { color: var(--critical); }
  .kpi.ok .value { color: var(--ok); }

  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-bottom: 18px; }
  .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; margin-bottom: 18px; }
  .panel-head { display: flex; align-items: center; justify-content: space-between; padding: 14px 18px; border-bottom: 1px solid var(--border); flex-wrap: wrap; gap: 10px; }
  .panel-head h3 { font-family: 'Space Grotesk', sans-serif; font-size: 14px; font-weight: 600; margin: 0; }
  .count-badge { font-size: 11px; color: var(--muted); background: var(--panel-2); border: 1px solid var(--border); padding: 2px 9px; border-radius: 20px; }
  .table-wrap { max-height: 460px; overflow-y: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th { text-align: left; padding: 10px 18px; color: var(--muted); font-weight: 500; font-size: 11px; text-transform: uppercase; letter-spacing: 0.4px; position: sticky; top: 0; background: var(--panel); }
  td { padding: 10px 18px; border-top: 1px solid var(--border); vertical-align: middle; }
  tr:hover td { background: rgba(255,255,255,0.02); }
  .ip { font-family: 'JetBrains Mono', monospace; }

  .sev { display: inline-flex; align-items: center; gap: 6px; font-family: 'JetBrains Mono', monospace; font-size: 11px; font-weight: 600; padding: 3px 9px 3px 7px; border-radius: 5px; border-left: 2.5px solid; }
  .sev::before { content: ''; width: 5px; height: 5px; border-radius: 50%; background: currentColor; }
  .sev.CRITICAL { color: var(--critical); background: rgba(251,92,124,0.1); border-color: var(--critical); }
  .sev.HIGH { color: var(--high); background: rgba(255,169,77,0.1); border-color: var(--high); }
  .sev.MEDIUM { color: var(--medium); background: rgba(255,212,59,0.1); border-color: var(--medium); }
  .sev.other { color: var(--muted); background: rgba(255,255,255,0.04); border-color: var(--muted); }

  .status-pill { font-size: 11px; font-family: 'JetBrains Mono', monospace; padding: 2px 8px; border-radius: 20px; }
  .status-pill.success { color: var(--ok); background: rgba(52,211,153,0.1); }
  .status-pill.failed { color: var(--critical); background: rgba(251,92,124,0.1); }
  .status-pill.pending { color: var(--high); background: rgba(255,169,77,0.1); }
  .status-pill.up { color: var(--ok); background: rgba(52,211,153,0.1); }
  .status-pill.down { color: var(--critical); background: rgba(251,92,124,0.1); }

  .actions-cell { display: flex; gap: 6px; }
  button.act, a.btn { font-family: 'IBM Plex Sans', sans-serif; font-size: 11.5px; font-weight: 500; padding: 5px 11px; border-radius: 6px; cursor: pointer; border: 1px solid transparent; transition: opacity 0.15s; text-decoration: none; display: inline-block; }
  button.act:hover, a.btn:hover { opacity: 0.85; }
  button.block, a.btn.primary { background: var(--accent); color: #04231f; }
  button.unblock, a.btn.danger-outline { background: transparent; color: var(--critical); border-color: rgba(251,92,124,0.4); }
  button.act:disabled { opacity: 0.3; cursor: not-allowed; background: var(--panel-2); color: var(--muted); border-color: var(--border); pointer-events: none; }

  .empty-state { padding: 34px 18px; text-align: center; color: var(--muted); font-size: 13px; }

  .filters { display: flex; gap: 10px; padding: 14px 18px; border-bottom: 1px solid var(--border); flex-wrap: wrap; }
  .filters select, .filters input { background: var(--panel-2); border: 1px solid var(--border); color: var(--text); border-radius: 6px; padding: 7px 10px; font-size: 12.5px; font-family: inherit; }
  .filters button { background: var(--accent); color: #04231f; border: none; border-radius: 6px; padding: 7px 14px; font-size: 12.5px; font-weight: 600; cursor: pointer; }

  .form-row { display: flex; gap: 10px; padding: 16px 18px; flex-wrap: wrap; align-items: flex-end; }
  .form-field { display: flex; flex-direction: column; gap: 4px; }
  .form-field label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.4px; }
  .form-field input, .form-field select { background: var(--panel-2); border: 1px solid var(--border); color: var(--text); border-radius: 6px; padding: 8px 10px; font-size: 13px; font-family: inherit; min-width: 160px; }
  .form-submit { background: var(--accent); color: #04231f; border: none; border-radius: 6px; padding: 9px 18px; font-size: 13px; font-weight: 600; cursor: pointer; }

  .kv-list { padding: 4px 0; }
  .kv-row { display: flex; justify-content: space-between; padding: 11px 18px; border-top: 1px solid var(--border); font-size: 13px; }
  .kv-row:first-child { border-top: none; }
  .kv-row .k { color: var(--muted); }
  .kv-row .v { font-family: 'JetBrains Mono', monospace; }

  .terminal .panel-head h3::before { content: '◈ '; color: var(--accent); }
  #chat-box { height: 460px; overflow-y: auto; padding: 16px 18px; font-family: 'JetBrains Mono', monospace; font-size: 12.5px; background: #080b12; }
  #chat-box .hint { color: var(--muted); }
  .msg-user { color: var(--text); margin: 0 0 10px; }
  .msg-user::before { content: '›  '; color: var(--accent); }
  .msg-bot { color: #a9b8cc; margin: 0 0 16px; white-space: pre-wrap; line-height: 1.5; }
  .chat-input-row { display: flex; gap: 10px; padding: 14px 18px; border-top: 1px solid var(--border); }
  #chat-input { flex: 1; padding: 10px 12px; background: var(--panel-2); border: 1px solid var(--border); color: var(--text); border-radius: 7px; font-family: 'JetBrains Mono', monospace; font-size: 12.5px; }
  #chat-input:focus { outline: none; border-color: var(--accent); }
  button.send { background: var(--accent); color: #04231f; border: none; padding: 0 18px; border-radius: 7px; font-weight: 600; font-size: 13px; cursor: pointer; }

  @media (max-width: 900px) {
    .shell { flex-direction: column; }
    .sidebar { width: 100%; flex-direction: row; overflow-x: auto; padding: 10px; }
    .sidebar .brand, .sidebar .user-box { display: none; }
    .sidebar nav { display: flex; flex: none; }
    .kpis { grid-template-columns: repeat(2, 1fr); }
    .grid { grid-template-columns: 1fr; }
    .main { padding: 18px; }
  }
"""

NAV_ITEMS = [
    ("overview", "/", "Vue d'ensemble"),
    ("alerts", "/alerts", "Alertes"),
    ("devices", "/devices", "Appareils"),
    ("logs", "/logs", "Logs"),
    ("system", "/system", "État du système"),
    ("reports", "/reports", "Rapports"),
    ("assistant", "/assistant", "Assistant SOC"),
    ("settings", "/settings", "Paramètres"),
    ("users", "/users", "Utilisateurs"),
]

SHELL_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SUC — {{ page_title }}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=IBM+Plex+Sans:wght@400;500;600&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>{{ base_css|safe }}</style>
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <svg width="28" height="28" viewBox="0 0 34 34" fill="none">
        <path d="M17 2 L30 8 V17 C30 24.5 24.5 30.5 17 32 C9.5 30.5 4 24.5 4 17 V8 L17 2Z" stroke="#2dd4bf" stroke-width="1.6" fill="rgba(45,212,191,0.06)"/>
        <path d="M11 17 L15 21 L23 12" stroke="#2dd4bf" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <h1>Système Unifié<br>de Cyberdéfense</h1>
    </div>
    <nav>
      {% for key, href, label in nav_items %}
        {% if key == 'users' and role != 'admin' %}
        {% elif key == 'system' and not perms.can_view_system %}
        {% elif key == 'reports' and not perms.can_view_reports %}
        {% elif key == 'settings' and not perms.can_view_settings %}
        {% elif key == 'logs' and not perms.can_view_logs %}
        {% else %}
        <a class="nav-link {{ 'active' if key == active else '' }}" href="{{ href }}">{{ label }}</a>
        {% endif %}
      {% endfor %}
    </nav>
    <div class="user-box">
      <div class="who">{{ username }}</div>
      <div class="role">{{ role }}</div>
      <a class="logout" href="/logout">Se déconnecter</a>
    </div>
  </aside>
  <main class="main">
    {{ content|safe }}
  </main>
</div>
</body>
</html>
"""


def render_page(active, page_title, content_template, **ctx):
    perms = get_action_permissions()
    ctx.setdefault('perms', perms)
    content = render_template_string(content_template, **ctx)
    return render_template_string(
        SHELL_TEMPLATE,
        base_css=BASE_CSS,
        nav_items=NAV_ITEMS,
        active=active,
        page_title=page_title,
        username=session.get('username', ''),
        role=session.get('role', ''),
        perms=perms,
        content=content,
    )


# ════════════════════════════════════════
# CONNEXION
# ════════════════════════════════════════

LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SUC — Connexion</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@600;700&family=IBM+Plex+Sans:wght@400;500&display=swap" rel="stylesheet">
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
    background: radial-gradient(circle at 50% 0%, rgba(45,212,191,0.08), transparent 45%), #0a0e16;
    font-family:'IBM Plex Sans',sans-serif; color:#dbe4f0; }
  .card { width: 340px; background:#10151f; border:1px solid #212b3a; border-radius:12px; padding:30px 28px; }
  .card h1 { font-family:'Space Grotesk',sans-serif; font-size:17px; margin:0 0 4px; text-align:center; }
  .card p.sub { text-align:center; color:#6d7c93; font-size:12.5px; margin:0 0 22px; }
  .field { margin-bottom: 14px; }
  .field label { display:block; font-size:11px; color:#6d7c93; text-transform:uppercase; letter-spacing:0.4px; margin-bottom:5px; }
  .field input { width:100%; padding:10px 12px; background:#141b28; border:1px solid #212b3a; color:#dbe4f0; border-radius:7px; font-size:13.5px; }
  .field input:focus { outline:none; border-color:#2dd4bf; }
  button { width:100%; padding:11px; background:#2dd4bf; color:#04231f; border:none; border-radius:7px; font-weight:600; font-size:14px; cursor:pointer; margin-top: 6px; }
  .error { background: rgba(251,92,124,0.1); color:#fb5c7c; font-size:12.5px; padding:8px 12px; border-radius:6px; margin-bottom:14px; }
</style>
</head>
<body>
  <div class="card">
    <h1>SUC — Poste de supervision</h1>
    <p class="sub">Système Unifié de Cyberdéfense Autonome</p>
    {% if error %}<div class="error">{{ error }}</div>{% endif %}
    <form method="POST">
      <div class="field"><label>Identifiant</label><input type="text" name="username" required autofocus></div>
      <div class="field"><label>Mot de passe</label><input type="password" name="password" required></div>
      <button type="submit">Se connecter</button>
    </form>
  </div>
</body>
</html>
"""


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = get_user_by_username(username)
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            session['permissions'] = user.get('permissions') or {}
            write_log("auth", "info", f"Connexion réussie : {username}")
            return redirect(url_for('index'))
        error = "Identifiant ou mot de passe incorrect."
        write_log("auth", "warning", f"Échec de connexion pour l'identifiant : {username!r}")
    return render_template_string(LOGIN_TEMPLATE, error=error)


@app.route('/logout')
def logout():
    username = session.get('username')
    session.clear()
    if username:
        write_log("auth", "info", f"Déconnexion : {username}")
    return redirect(url_for('login'))


# ════════════════════════════════════════
# VUE D'ENSEMBLE
# ════════════════════════════════════════

OVERVIEW_CONTENT = """
<div class="page-head">
  <h2>Vue d'ensemble</h2>
  <p>État global du système et activité récente.</p>
</div>

<div class="kpis">
  <div class="kpi"><div class="label">Alertes affichées</div><div class="value">{{ kpi.total_alerts }}</div></div>
  <div class="kpi crit"><div class="label">Critiques</div><div class="value">{{ kpi.critical_count }}</div></div>
  <div class="kpi"><div class="label">Actions exécutées</div><div class="value">{{ kpi.total_actions }}</div></div>
  <div class="kpi ok"><div class="label">Taux de succès</div><div class="value">{{ kpi.success_rate }}%</div></div>
</div>

<div class="grid">
  <div class="panel">
    <div class="panel-head"><h3>Alertes récentes</h3><span class="count-badge">{{ alerts|length }}</span></div>
    <div class="table-wrap">
      {% if alerts %}
      <table>
      <tr><th>Heure</th><th>IP source</th><th>Signature</th><th>Sévérité</th><th></th></tr>
      {% for a in alerts %}
      <tr>
        <td class="mono">{{ a.created_at.strftime('%d/%m %H:%M:%S') }}</td>
        <td class="ip">{{ a.src_ip }}</td>
        <td>{{ a.signature or '—' }}</td>
        <td><span class="sev {{ a.threat_level if a.threat_level in ['CRITICAL','HIGH','MEDIUM'] else 'other' }}">{{ a.threat_level }}</span></td>
        <td>
          <div class="actions-cell">
            {% if perms.can_block and (perms.allowed_ips is none or a.src_ip in perms.allowed_ips) %}
            <button class="act block" onclick="blockIp('{{ a.src_ip }}')" {{ 'disabled' if a.blocked else '' }}>Bloquer</button>
            <button class="act unblock" onclick="unblockIp('{{ a.src_ip }}')" {{ 'disabled' if not a.blocked else '' }}>Débloquer</button>
            {% endif %}
            {% if perms.can_isolate and (perms.allowed_ips is none or a.src_ip in perms.allowed_ips) %}
            <button class="act unblock" onclick="isolateHost('{{ a.src_ip }}')" {{ 'disabled' if a.isolated else '' }}>Isoler</button>
            <button class="act block" onclick="unisolateHost('{{ a.src_ip }}')" {{ 'disabled' if not a.isolated else '' }}>Lever isolation</button>
            {% endif %}
          </div>
        </td>
      </tr>
      {% endfor %}
      </table>
      {% else %}<div class="empty-state">Aucune alerte pour l'instant. Le réseau est silencieux.</div>{% endif %}
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><h3>Journal des actions</h3><span class="count-badge">{{ actions|length }}</span></div>
    <div class="table-wrap">
      {% if actions %}
      <table>
      <tr><th>Heure</th><th>Action</th><th>Cible</th><th>Statut</th><th>Origine</th><th></th></tr>
      {% for a in actions %}
      <tr>
        <td class="mono">{{ a.created_at.strftime('%d/%m %H:%M:%S') }}</td>
        <td>{{ a.action_type }}</td>
        <td class="ip">{{ a.target_ip }}</td>
        <td><span class="status-pill {{ a.status }}">{{ a.status }}</span></td>
        <td class="mono">{{ a.triggered_by }}</td>
        <td>
          {% if perms.can_manage_journal %}
          <form method="POST" action="/actions/{{ a.id }}/delete" style="display:inline;" onsubmit="return confirm('Supprimer cette entrée ?');">
            <button class="act unblock" type="submit">Suppr.</button>
          </form>
          {% endif %}
        </td>
      </tr>
      {% endfor %}
      </table>
      {% else %}<div class="empty-state">Aucune action enregistrée pour l'instant.</div>{% endif %}
    </div>
  </div>
</div>

<script>
async function blockIp(ip) {
  if (!confirm('Bloquer ' + ip + ' ?')) return;
  await fetch('/api/block', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  location.reload();
}
async function unblockIp(ip) {
  if (!confirm('Débloquer ' + ip + ' ?')) return;
  await fetch('/api/unblock', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  location.reload();
}
async function isolateHost(ip) {
  if (!confirm('Isoler ' + ip + ' du réseau ?')) return;
  const resp = await fetch('/api/isolate', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  const data = await resp.json();
  if (data.status !== 'success') alert('Échec : ' + (data.message || data.error || 'erreur inconnue'));
  location.reload();
}
async function unisolateHost(ip) {
  if (!confirm('Lever l\\'isolation de ' + ip + ' ?')) return;
  const resp = await fetch('/api/unisolate', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  const data = await resp.json();
  if (data.status !== 'success') alert('Échec : ' + (data.message || data.error || 'erreur inconnue'));
  location.reload();
}
</script>
"""


@app.route('/', methods=['GET'])
@login_required
def index():
    try:
        alerts = fetch_recent_alerts()
        actions = fetch_recent_actions()
        for a in alerts:
            blocked, isolated = get_device_status(a['src_ip'])
            a['blocked'] = blocked
            a['isolated'] = isolated
    except Exception as e:
        logger.error(f"Erreur lecture base : {e}")
        alerts, actions = [], []

    critical_count = sum(1 for a in alerts if a.get('threat_level') == 'CRITICAL')
    success_count = sum(1 for a in actions if a.get('status') == 'success')
    success_rate = round((success_count / len(actions)) * 100) if actions else 0
    kpi = {"total_alerts": len(alerts), "critical_count": critical_count,
           "total_actions": len(actions), "success_rate": success_rate}

    return render_page('overview', "Vue d'ensemble", OVERVIEW_CONTENT, alerts=alerts, actions=actions, kpi=kpi)


@app.route('/actions/<int:action_id>/delete', methods=['POST'])
@login_required
def actions_delete(action_id):
    if not get_action_permissions()['can_manage_journal']:
        return Response("Action non autorisée.", status=403)
    try:
        delete_action(action_id)
    except Exception as e:
        logger.error(f"Erreur suppression action : {e}")
    return redirect(request.referrer or url_for('index'))


# ════════════════════════════════════════
# ALERTES DÉTAILLÉES
# ════════════════════════════════════════

ALERTS_CONTENT = """
<div class="page-head">
  <h2>Alertes</h2>
  <p>Recherche et filtrage sur l'ensemble des alertes enregistrées.</p>
</div>
<div class="panel">
  <form class="filters" method="GET">
    <select name="severity">
      <option value="">Toutes sévérités</option>
      {% for s in ['CRITICAL','HIGH','MEDIUM','LOW','NORMAL'] %}
      <option value="{{ s }}" {{ 'selected' if severity == s else '' }}>{{ s }}</option>
      {% endfor %}
    </select>
    <input type="text" name="ip" placeholder="Rechercher une IP..." value="{{ ip_search or '' }}">
    <button type="submit">Filtrer</button>
  </form>
  <div class="table-wrap" style="max-height: 620px;">
    {% if alerts %}
    <table>
    <tr><th>Heure</th><th>IP source</th><th>IP dest.</th><th>Type</th><th>Signature</th><th>Sévérité</th><th>Score</th><th></th></tr>
    {% for a in alerts %}
    <tr>
      <td class="mono">{{ a.created_at.strftime('%d/%m %H:%M:%S') }}</td>
      <td class="ip">{{ a.src_ip }}</td>
      <td class="ip">{{ a.dest_ip }}</td>
      <td>{{ a.event_type }}</td>
      <td>{{ a.signature or '—' }}</td>
      <td><span class="sev {{ a.threat_level if a.threat_level in ['CRITICAL','HIGH','MEDIUM'] else 'other' }}">{{ a.threat_level }}</span></td>
      <td class="mono">{{ a.threat_score }}</td>
      <td>
        <div class="actions-cell">
          {% if perms.can_block and (perms.allowed_ips is none or a.src_ip in perms.allowed_ips) %}
          <button class="act block" onclick="blockIp('{{ a.src_ip }}')" {{ 'disabled' if a.blocked else '' }}>Bloquer</button>
          <button class="act unblock" onclick="unblockIp('{{ a.src_ip }}')" {{ 'disabled' if not a.blocked else '' }}>Débloquer</button>
          {% endif %}
          {% if perms.can_isolate and (perms.allowed_ips is none or a.src_ip in perms.allowed_ips) %}
          <button class="act unblock" onclick="isolateHost('{{ a.src_ip }}')" {{ 'disabled' if a.isolated else '' }}>Isoler</button>
          <button class="act block" onclick="unisolateHost('{{ a.src_ip }}')" {{ 'disabled' if not a.isolated else '' }}>Lever isolation</button>
          {% endif %}
        </div>
      </td>
    </tr>
    {% endfor %}
    </table>
    {% else %}<div class="empty-state">Aucune alerte ne correspond à ces critères.</div>{% endif %}
  </div>
</div>
<script>
async function blockIp(ip) {
  if (!confirm('Bloquer ' + ip + ' ?')) return;
  await fetch('/api/block', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  location.reload();
}
async function unblockIp(ip) {
  if (!confirm('Débloquer ' + ip + ' ?')) return;
  await fetch('/api/unblock', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  location.reload();
}
async function isolateHost(ip) {
  if (!confirm('Isoler ' + ip + ' du réseau ?')) return;
  const resp = await fetch('/api/isolate', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  const data = await resp.json();
  if (data.status !== 'success') alert('Échec : ' + (data.message || data.error || 'erreur inconnue'));
  location.reload();
}
</script>
"""


@app.route('/alerts', methods=['GET'])
@login_required
def alerts_page():
    severity = request.args.get('severity') or None
    ip_search = request.args.get('ip') or None
    try:
        alerts = fetch_recent_alerts(limit=100, severity=severity, ip_search=ip_search)
        for a in alerts:
            blocked, isolated = get_device_status(a['src_ip'])
            a['blocked'] = blocked
            a['isolated'] = isolated
    except Exception as e:
        logger.error(f"Erreur lecture base : {e}")
        alerts = []
    return render_page('alerts', "Alertes", ALERTS_CONTENT, alerts=alerts, severity=severity, ip_search=ip_search)


# ════════════════════════════════════════
# APPAREILS (inventaire IP -> propriétaire -> matériel)
# ════════════════════════════════════════

DEVICES_CONTENT = """
<div class="page-head">
  <h2>Appareils</h2>
  <p>Inventaire des machines du réseau — ajoutés manuellement ou détectés automatiquement.</p>
</div>
{% if perms.can_manage_devices %}
<div class="panel">
  <div class="panel-head"><h3>Enregistrer un appareil</h3></div>
  <form class="form-row" method="POST" action="/devices/create">
    <div class="form-field"><label>Adresse IP</label><input type="text" name="ip" placeholder="172.20.0.99" required></div>
    <div class="form-field"><label>Propriétaire</label><input type="text" name="owner_name" placeholder="Nom de l'utilisateur"></div>
    <div class="form-field"><label>Matériel</label><input type="text" name="hardware" placeholder="Ordinateur portable, serveur..."></div>
    <button class="form-submit" type="submit">Ajouter</button>
  </form>
</div>
{% endif %}
<div class="panel">
  <div class="panel-head"><h3>Appareils enregistrés</h3><span class="count-badge">{{ devices|length }}</span></div>
  {% if devices %}
  <table>
  <tr><th>IP</th><th>Propriétaire</th><th>Matériel</th><th>MAC</th><th>Statut</th><th></th></tr>
  {% for d in devices %}
  <tr>
    <td class="ip">{{ d.ip }}{% if d.auto_detected %} <span class="status-pill pending">auto</span>{% endif %}</td>
    <td>{{ d.owner_name or '—' }}</td>
    <td>{{ d.hardware or '—' }}</td>
    <td class="mono" style="font-size:11px;">{{ d.mac or '—' }}</td>
    <td>
      {% if d.isolated %}<span class="status-pill down">isolé</span>
      {% elif d.blocked %}<span class="status-pill failed">bloqué</span>
      {% else %}<span class="status-pill up">normal</span>{% endif %}
    </td>
    <td>
      <div class="actions-cell">
        {% if perms.can_block and (perms.allowed_ips is none or d.ip in perms.allowed_ips) %}
        <button class="act block" onclick="blockIp('{{ d.ip }}')" {{ 'disabled' if d.blocked else '' }}>Bloquer</button>
        <button class="act unblock" onclick="unblockIp('{{ d.ip }}')" {{ 'disabled' if not d.blocked else '' }}>Débloquer</button>
        {% endif %}
        {% if perms.can_isolate and (perms.allowed_ips is none or d.ip in perms.allowed_ips) %}
        <button class="act unblock" onclick="isolateHost('{{ d.ip }}')" {{ 'disabled' if d.isolated else '' }}>Isoler</button>
        <button class="act block" onclick="unisolateHost('{{ d.ip }}')" {{ 'disabled' if not d.isolated else '' }}>Lever isolation</button>
        {% endif %}
        {% if perms.can_manage_devices %}
        <button class="act block" type="button" onclick="toggleEdit({{ d.id }})">Configurer</button>
        <form method="POST" action="/devices/{{ d.id }}/delete" style="display:inline;" onsubmit="return confirm('Supprimer cet appareil de l\\'inventaire ?');">
          <button class="act unblock" type="submit">Supprimer</button>
        </form>
        {% endif %}
      </div>
    </td>
  </tr>
  {% if perms.can_manage_devices %}
  <tr id="edit-row-{{ d.id }}" style="display:none;">
    <td colspan="6" style="background: var(--panel-2);">
      <form method="POST" action="/devices/{{ d.id }}/edit" class="form-row" style="padding: 10px 0;">
        <div class="form-field"><label>Propriétaire</label><input type="text" name="owner_name" value="{{ d.owner_name or '' }}"></div>
        <div class="form-field"><label>Matériel</label><input type="text" name="hardware" value="{{ d.hardware or '' }}"></div>
        <button class="form-submit" type="submit">Enregistrer</button>
      </form>
    </td>
  </tr>
  {% endif %}
  {% endfor %}
  </table>
  {% else %}<div class="empty-state">Aucun appareil enregistré pour l'instant.</div>{% endif %}
</div>
<script>
function toggleEdit(id) {
  const row = document.getElementById('edit-row-' + id);
  row.style.display = (row.style.display === 'none') ? 'table-row' : 'none';
}
async function blockIp(ip) {
  if (!confirm('Bloquer ' + ip + ' ?')) return;
  await fetch('/api/block', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  location.reload();
}
async function unblockIp(ip) {
  if (!confirm('Débloquer ' + ip + ' ?')) return;
  await fetch('/api/unblock', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  location.reload();
}
async function isolateHost(ip) {
  if (!confirm('Isoler ' + ip + ' du réseau ?')) return;
  const resp = await fetch('/api/isolate', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  const data = await resp.json();
  if (data.status !== 'success') alert('Échec : ' + (data.message || data.error || 'erreur inconnue'));
  location.reload();
}
async function unisolateHost(ip) {
  if (!confirm('Lever l\\'isolation de ' + ip + ' ?')) return;
  const resp = await fetch('/api/unisolate', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip}) });
  const data = await resp.json();
  if (data.status !== 'success') alert('Échec : ' + (data.message || data.error || 'erreur inconnue'));
  location.reload();
}
</script>
"""


@app.route('/devices', methods=['GET'])
@login_required
def devices_page():
    try:
        devices = fetch_devices()
        for d in devices:
            blocked, isolated = get_device_status(d['ip'])
            d['blocked'] = blocked
            d['isolated'] = isolated
    except Exception as e:
        logger.error(f"Erreur lecture appareils : {e}")
        devices = []
    return render_page('devices', "Appareils", DEVICES_CONTENT, devices=devices)


@app.route('/devices/create', methods=['POST'])
@login_required
def devices_create():
    perms = get_action_permissions()
    if not perms['can_manage_devices']:
        write_log("devices", "warning", f"{session.get('username')} a tenté d'ajouter un appareil sans autorisation")
        return Response("Action non autorisée.", status=403)

    ip = request.form.get('ip', '').strip()
    owner_name = request.form.get('owner_name', '').strip() or None
    hardware = request.form.get('hardware', '').strip() or None

    if ip:
        try:
            create_device(ip, owner_name, hardware, None)
            write_log("devices", "info", f"{session.get('username')} a ajouté l'appareil {ip}")
        except Exception as e:
            logger.error(f"Erreur création appareil : {e}")

    return redirect(url_for('devices_page'))


@app.route('/devices/<int:device_id>/delete', methods=['POST'])
@login_required
def devices_delete(device_id):
    perms = get_action_permissions()
    if not perms['can_manage_devices']:
        return Response("Action non autorisée.", status=403)
    try:
        delete_device(device_id)
        write_log("devices", "info", f"{session.get('username')} a supprimé l'appareil #{device_id}")
    except Exception as e:
        logger.error(f"Erreur suppression appareil : {e}")
    return redirect(url_for('devices_page'))


@app.route('/devices/<int:device_id>/edit', methods=['POST'])
@login_required
def devices_edit(device_id):
    perms = get_action_permissions()
    if not perms['can_manage_devices']:
        return Response("Action non autorisée.", status=403)
    owner_name = request.form.get('owner_name', '').strip() or None
    hardware = request.form.get('hardware', '').strip() or None
    try:
        update_device(device_id, owner_name, hardware)
        write_log("devices", "info", f"{session.get('username')} a configuré l'appareil #{device_id}")
    except Exception as e:
        logger.error(f"Erreur mise à jour appareil : {e}")
    return redirect(url_for('devices_page'))


# ════════════════════════════════════════
# LOGS (journal technique + audit, séparé des alertes)
# ════════════════════════════════════════

LOGS_CONTENT = """
<div class="page-head">
  <h2>Logs</h2>
  <p>Journal technique et d'audit — connexions, permissions refusées, création/suppression de comptes et d'appareils, événements des services.</p>
</div>
<div class="panel">
  <form class="filters" method="GET">
    <select name="source">
      <option value="">Toutes sources</option>
      {% for s in sources %}
      <option value="{{ s }}" {{ 'selected' if selected_source == s else '' }}>{{ s }}</option>
      {% endfor %}
    </select>
    <select name="level">
      <option value="">Tous niveaux</option>
      <option value="info" {{ 'selected' if level == 'info' else '' }}>info</option>
      <option value="warning" {{ 'selected' if level == 'warning' else '' }}>warning</option>
      <option value="error" {{ 'selected' if level == 'error' else '' }}>error</option>
    </select>
    <button type="submit">Filtrer</button>
  </form>
  {% if perms.can_manage_journal %}
  <form class="form-row" method="POST" action="/logs/purge" onsubmit="return confirm('Supprimer toutes les entrées plus vieilles que ce nombre de jours ?');">
    <div class="form-field">
      <label>Purger les entrées plus vieilles que (jours)</label>
      <input type="number" name="days" min="1" value="30" style="min-width:100px;">
    </div>
    <button class="form-submit" type="submit">Purger</button>
  </form>
  {% endif %}
  <div class="table-wrap" style="max-height: 560px;">
    {% if logs %}
    <table>
    <tr><th>Heure</th><th>Source</th><th>Niveau</th><th>Message</th><th></th></tr>
    {% for l in logs %}
    <tr>
      <td class="mono">{{ l.created_at.strftime('%d/%m %H:%M:%S') }}</td>
      <td class="mono">{{ l.source }}</td>
      <td><span class="status-pill {{ 'failed' if l.level == 'error' else ('pending' if l.level == 'warning' else 'up') }}">{{ l.level }}</span></td>
      <td>{{ l.message }}</td>
      <td>
        {% if perms.can_manage_journal %}
        <form method="POST" action="/logs/{{ l.id }}/delete" style="display:inline;" onsubmit="return confirm('Supprimer cette entrée ?');">
          <button class="act unblock" type="submit">Supprimer</button>
        </form>
        {% endif %}
      </td>
    </tr>
    {% endfor %}
    </table>
    {% else %}<div class="empty-state">Aucun log pour l'instant.</div>{% endif %}
  </div>
</div>
"""


@app.route('/logs', methods=['GET'])
@login_required
def logs_page():
    if not get_action_permissions()['can_view_logs']:
        return Response("Accès non autorisé à cette section.", status=403)
    log_source = request.args.get('source') or None
    level = request.args.get('level') or None
    try:
        logs = fetch_logs(limit=200, source=log_source, level=level)
        sources = fetch_log_sources()
    except Exception as e:
        logger.error(f"Erreur lecture logs : {e}")
        logs, sources = [], []
    return render_page('logs', "Logs", LOGS_CONTENT, logs=logs, sources=sources, selected_source=log_source, level=level)


@app.route('/logs/<int:log_id>/delete', methods=['POST'])
@login_required
def logs_delete(log_id):
    if not get_action_permissions()['can_manage_journal']:
        return Response("Action non autorisée.", status=403)
    try:
        delete_log(log_id)
    except Exception as e:
        logger.error(f"Erreur suppression log : {e}")
    return redirect(url_for('logs_page'))


@app.route('/logs/purge', methods=['POST'])
@login_required
def logs_purge():
    if not get_action_permissions()['can_manage_journal']:
        return Response("Action non autorisée.", status=403)
    days = request.form.get('days', type=int, default=30)
    try:
        count = purge_logs_older_than(days)
        write_log("logs", "info", f"{session.get('username')} a purgé {count} entrée(s) de logs de plus de {days} jour(s)")
    except Exception as e:
        logger.error(f"Erreur purge logs : {e}")
    return redirect(url_for('logs_page'))


# ════════════════════════════════════════
# ÉTAT DU SYSTÈME
# ════════════════════════════════════════

SYSTEM_CONTENT = """
<div class="page-head">
  <h2>État du système</h2>
  <p>Santé des composants accessibles par HTTP depuis le service compagnon.</p>
</div>
<div class="panel">
  <div class="panel-head"><h3>Composants</h3></div>
  <div class="kv-list">
    {% for s in services %}
    <div class="kv-row">
      <span class="k">{{ s.name }}</span>
      <span class="v">
        <span class="status-pill {{ 'up' if s.up else 'down' }}">{{ 'actif' if s.up else 'injoignable' }}</span>
      </span>
    </div>
    {% endfor %}
  </div>
</div>
<div class="panel">
  <div class="panel-head"><h3>Détail backend-ia</h3></div>
  <div class="kv-list">
    {% if backend_detail %}
      {% for k, v in backend_detail.items() %}
      <div class="kv-row"><span class="k">{{ k }}</span><span class="v">{{ v }}</span></div>
      {% endfor %}
    {% else %}
      <div class="empty-state">Backend-ia injoignable — détails indisponibles.</div>
    {% endif %}
  </div>
</div>
"""


@app.route('/system', methods=['GET'])
@login_required
def system_page():
    if not get_action_permissions()['can_view_system']:
        return Response("Accès non autorisé à cette section.", status=403)
    services = [
        check_service_health("backend-ia", f"{BACKEND_URL}/health"),
        check_service_health("blocker", f"{BLOCKER_URL}/health"),
        check_service_health("companion (ce service)", "http://localhost:8080/health"),
    ]
    backend = next((s for s in services if s["name"] == "backend-ia"), None)
    backend_detail = backend["detail"] if backend and backend["up"] else None
    return render_page('system', "État du système", SYSTEM_CONTENT, services=services, backend_detail=backend_detail)


# ════════════════════════════════════════
# RAPPORTS
# ════════════════════════════════════════

REPORTS_CONTENT = """
<div class="page-head">
  <h2>Rapports</h2>
  <p>Génération d'un rapport PDF à partir des données actuelles.</p>
</div>
<div class="panel">
  <div class="panel-head"><h3>Générer un rapport</h3></div>
  <div class="form-row">
    <div class="form-field">
      <label>Nombre d'éléments à inclure</label>
      <select id="report-limit">
        <option value="10">10 dernières entrées</option>
        <option value="30" selected>30 dernières entrées</option>
        <option value="100">100 dernières entrées</option>
      </select>
    </div>
    <a class="btn primary" id="report-link" href="/report.pdf?limit=30">Télécharger le PDF</a>
  </div>
</div>
<div class="panel">
  <div class="panel-head"><h3>À propos</h3></div>
  <div class="empty-state" style="text-align:left; padding: 16px 18px;">
    Le rapport inclut la répartition des alertes par sévérité, les dernières alertes et les dernières actions.
    L'historique des rapports générés n'est pas encore conservé — chaque export est produit à la demande à partir des données en base.
  </div>
</div>
<script>
document.getElementById('report-limit').addEventListener('change', function() {
  document.getElementById('report-link').href = '/report.pdf?limit=' + this.value;
});
</script>
"""


@app.route('/reports', methods=['GET'])
@login_required
def reports_page():
    if not get_action_permissions()['can_view_reports']:
        return Response("Accès non autorisé à cette section.", status=403)
    return render_page('reports', "Rapports", REPORTS_CONTENT)


# ════════════════════════════════════════
# PARAMÈTRES (lecture seule)
# ════════════════════════════════════════

SETTINGS_CONTENT = """
<div class="page-head">
  <h2>Paramètres</h2>
  <p>Configuration actuelle du système (lecture seule pour l'instant).</p>
</div>
<div class="panel">
  <div class="panel-head"><h3>Anti-volumétrie (backend-ia)</h3></div>
  <div class="kv-list">
    {% if backend_detail %}
      <div class="kv-row"><span class="k">Seuil</span><span class="v">{{ backend_detail.get('volumetry_threshold', '—') }}</span></div>
      <div class="kv-row"><span class="k">Fenêtre glissante</span><span class="v">{{ backend_detail.get('volumetry_window_seconds', '—') }}s</span></div>
      <div class="kv-row"><span class="k">Modèles chargés</span><span class="v">{{ backend_detail.get('models_loaded', []) | join(', ') }}</span></div>
    {% else %}
      <div class="empty-state">Backend-ia injoignable.</div>
    {% endif %}
  </div>
</div>
<div class="panel">
  <div class="panel-head"><h3>Services connectés</h3></div>
  <div class="kv-list">
    <div class="kv-row"><span class="k">Base de données</span><span class="v">{{ db_host }}</span></div>
    <div class="kv-row"><span class="k">Service de blocage</span><span class="v">{{ blocker_url }}</span></div>
    <div class="kv-row"><span class="k">Modèle du chatbot</span><span class="v">{{ groq_model }}</span></div>
  </div>
</div>
"""


@app.route('/settings', methods=['GET'])
@login_required
def settings_page():
    if not get_action_permissions()['can_view_settings']:
        return Response("Accès non autorisé à cette section.", status=403)
    backend = check_service_health("backend-ia", f"{BACKEND_URL}/health")
    backend_detail = backend["detail"] if backend["up"] else None
    return render_page(
        'settings', "Paramètres", SETTINGS_CONTENT,
        backend_detail=backend_detail,
        db_host=f"{DB_CONFIG['host']}:{DB_CONFIG['port']}/{DB_CONFIG['dbname']}",
        blocker_url=BLOCKER_URL, groq_model=GROQ_MODEL,
    )


# ════════════════════════════════════════
# UTILISATEURS (admin uniquement)
# ════════════════════════════════════════

USERS_CONTENT = """
<div class="page-head">
  <h2>Utilisateurs</h2>
  <p>Gestion des comptes ayant accès à ce panneau.</p>
</div>
{% if error %}<div class="empty-state" style="color:#fb5c7c; text-align:left;">{{ error }}</div>{% endif %}
<div class="panel">
  <div class="panel-head"><h3>Ajouter un utilisateur</h3></div>
  <form class="form-row" method="POST" action="/users/create" id="user-form" style="flex-direction: column; align-items: stretch;">
    <div class="form-row" style="padding: 0;">
      <div class="form-field"><label>Identifiant</label><input type="text" name="username" required></div>
      <div class="form-field"><label>Mot de passe</label><input type="password" name="password" required></div>
      <div class="form-field">
        <label>Rôle</label>
        <select name="role" id="role-select" onchange="toggleCustomFields()">
          <option value="viewer">viewer (lecture seule)</option>
          <option value="custom">custom (accès défini ci-dessous)</option>
          <option value="admin">admin (accès complet)</option>
        </select>
      </div>
    </div>
    <div id="custom-fields" style="display:none; padding: 0 18px 14px;">
      <div style="font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:0.4px; margin-bottom:8px;">Actions autorisées</div>
      <div style="display:flex; flex-wrap:wrap; gap: 14px; margin-bottom: 16px;">
        {% for key, label in all_actions %}
        <label style="font-size:13px; display:flex; align-items:center; gap:6px;">
          <input type="checkbox" name="actions" value="{{ key }}"> {{ label }}
        </label>
        {% endfor %}
      </div>
      <div class="form-field" style="min-width: 100%;">
        <label>IP autorisées (séparées par des virgules — laisser vide = aucun appareil)</label>
        <input type="text" name="devices" placeholder="172.20.0.99, 10.0.0.5" style="width: 100%;">
      </div>
    </div>
    <div style="padding: 0 18px 4px;">
      <button class="form-submit" type="submit">Créer le compte</button>
    </div>
  </form>
</div>
<div class="panel">
  <div class="panel-head"><h3>Comptes existants</h3><span class="count-badge">{{ users|length }}</span></div>
  <table>
  <tr><th>Identifiant</th><th>Rôle</th><th>Permissions</th><th>Créé le</th><th>Action</th></tr>
  {% for u in users %}
  <tr>
    <td>{{ u.username }}</td>
    <td class="mono">{{ u.role }}</td>
    <td>
      {% if u.role == 'custom' %}
        <span class="mono" style="font-size:11px;">{{ (u.permissions.actions or [])|join(', ') }}</span><br>
        <span class="mono" style="font-size:11px; color:var(--muted);">IP : {{ (u.permissions.devices or [])|join(', ') or '—' }}</span>
      {% elif u.role == 'admin' %}
        <span class="mono" style="font-size:11px; color:var(--ok);">accès complet</span>
      {% else %}
        <span class="mono" style="font-size:11px; color:var(--muted);">lecture seule</span>
      {% endif %}
    </td>
    <td class="mono">{{ u.created_at.strftime('%d/%m/%Y %H:%M') }}</td>
    <td>
      {% if u.id != session.user_id %}
      <form method="POST" action="{{ url_for('users_delete', user_id=u.id) }}"
            onsubmit="return confirm('Supprimer le compte ' + '{{ u.username }}' + ' ? Cette action est irreversible.');"
            style="display:inline;">
        <button type="submit" style="background:transparent; border:1px solid #d9534f; color:#d9534f; padding:5px 12px; border-radius:6px; font-size:12px; cursor:pointer;">
          Supprimer
        </button>
      </form>
      {% else %}
        <span class="mono" style="font-size:11px; color:var(--muted);">—</span>
      {% endif %}
    </td>
  </tr>
  {% endfor %}
  </table>
</div>
<script>
function toggleCustomFields() {
  const role = document.getElementById('role-select').value;
  document.getElementById('custom-fields').style.display = (role === 'custom') ? 'block' : 'none';
}
</script>
"""


@app.route('/users/<int:user_id>/delete', methods=['POST'])
@admin_required
def users_delete(user_id):
    if user_id == session.get('user_id'):
        users = list_users()
        return render_page('users', "Utilisateurs", USERS_CONTENT, users=users,
                            error="Tu ne peux pas supprimer ton propre compte.",
                            all_actions=ALL_PERMISSION_ACTIONS)
    conn = get_connection()
    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT role, username FROM users WHERE id = %s", (user_id,))
            target = cur.fetchone()
    conn.close()
    if target and target['role'] == 'admin' and count_admins() <= 1:
        users = list_users()
        return render_page('users', "Utilisateurs", USERS_CONTENT, users=users,
                            error="Impossible de supprimer le dernier compte administrateur.",
                            all_actions=ALL_PERMISSION_ACTIONS)
    delete_user(user_id)
    if target:
        write_log("auth", "warning", f"Compte supprime : {target['username']} (par {session.get('username')})")
    return redirect(url_for('users_page'))


@app.route('/users', methods=['GET'])
@admin_required
def users_page():
    users = list_users()
    return render_page('users', "Utilisateurs", USERS_CONTENT, users=users, error=None, all_actions=ALL_PERMISSION_ACTIONS)


@app.route('/users/create', methods=['POST'])
@admin_required
def users_create():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    role = request.form.get('role', 'viewer')
    if role not in ('viewer', 'admin', 'custom'):
        role = 'viewer'

    permissions = {}
    if role == 'custom':
        actions = request.form.getlist('actions')
        actions = [a for a in actions if a in dict(ALL_PERMISSION_ACTIONS)]
        devices_raw = request.form.get('devices', '')
        devices = [d.strip() for d in devices_raw.split(',') if d.strip()]
        permissions = {"actions": actions, "devices": devices}

    error = None
    if not username or not password:
        error = "Identifiant et mot de passe requis."
    elif get_user_by_username(username):
        error = "Ce nom d'utilisateur existe déjà."

    if error:
        users = list_users()
        return render_page('users', "Utilisateurs", USERS_CONTENT, users=users, error=error, all_actions=ALL_PERMISSION_ACTIONS)

    create_user(username, password, role, permissions)
    write_log("users", "info", f"{session.get('username')} a créé le compte {username} (rôle : {role})")
    return redirect(url_for('users_page'))


# ════════════════════════════════════════
# ASSISTANT SOC (chat)
# ════════════════════════════════════════

ASSISTANT_CONTENT = """
<div class="page-head">
  <h2>Assistant SOC</h2>
  <p>Répond uniquement à partir des alertes et actions réelles du système.</p>
</div>
<div class="panel terminal">
  <div class="panel-head"><h3>Assistant</h3><span class="count-badge">Groq · llama-3.1</span></div>
  <div id="chat-box"><div class="hint">Pose une question — ex : « quelles IP ont été bloquées aujourd'hui ? »</div></div>
  <div class="chat-input-row">
    <input id="chat-input" type="text" placeholder="Écris ta question...">
    <button class="send" onclick="sendChat()">Envoyer</button>
  </div>
</div>
<script>
function appendMsg(cls, text) {
  const box = document.getElementById('chat-box');
  const div = document.createElement('div');
  div.className = cls; div.textContent = text;
  box.appendChild(div); box.scrollTop = box.scrollHeight;
}
async function sendChat() {
  const input = document.getElementById('chat-input');
  const question = input.value.trim();
  if (!question) return;
  appendMsg('msg-user', question);
  input.value = '';
  appendMsg('msg-bot', '…');
  try {
    const resp = await fetch('/api/chat', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({message: question}) });
    const data = await resp.json();
    document.querySelector('#chat-box .msg-bot:last-child').textContent = data.answer || ('Erreur : ' + data.error);
  } catch (e) {
    document.querySelector('#chat-box .msg-bot:last-child').textContent = 'Connexion au service impossible.';
  }
}
document.getElementById('chat-input').addEventListener('keydown', function(e) { if (e.key === 'Enter') sendChat(); });
</script>
"""


@app.route('/assistant', methods=['GET'])
@login_required
def assistant_page():
    return render_page('assistant', "Assistant SOC", ASSISTANT_CONTENT)


# ════════════════════════════════════════
# ACTIONS (proxy vers le service blocker)
# ════════════════════════════════════════

@app.route('/api/block', methods=['POST'])
@login_required
def api_block():
    ip = (request.get_json(silent=True) or {}).get('ip')
    if not ip:
        return jsonify({"status": "error", "message": "IP manquante"}), 400
    if not check_action_allowed('block', ip):
        return jsonify({"status": "error", "message": "Action non autorisée pour ce compte"}), 403
    try:
        resp = requests.get(f"{BLOCKER_URL}/block-ip", params={"ip": ip}, timeout=5)
        return jsonify(resp.json()), resp.status_code
    except requests.exceptions.RequestException as e:
        logger.error(f"Erreur appel blocker : {e}")
        return jsonify({"status": "error", "message": "Service de blocage injoignable"}), 502


@app.route('/api/unblock', methods=['POST'])
@login_required
def api_unblock():
    ip = (request.get_json(silent=True) or {}).get('ip')
    if not ip:
        return jsonify({"status": "error", "message": "IP manquante"}), 400
    if not check_action_allowed('block', ip):
        return jsonify({"status": "error", "message": "Action non autorisée pour ce compte"}), 403
    try:
        resp = requests.get(f"{BLOCKER_URL}/unblock-ip", params={"ip": ip}, timeout=5)
        return jsonify(resp.json()), resp.status_code
    except requests.exceptions.RequestException as e:
        logger.error(f"Erreur appel blocker : {e}")
        return jsonify({"status": "error", "message": "Service de blocage injoignable"}), 502


@app.route('/api/isolate', methods=['POST'])
@login_required
def api_isolate():
    ip = (request.get_json(silent=True) or {}).get('ip')
    if not ip:
        return jsonify({"status": "error", "message": "IP manquante"}), 400
    if not check_action_allowed('isolate', ip):
        return jsonify({"status": "error", "message": "Action non autorisée pour ce compte"}), 403
    try:
        resp = requests.get(f"{BLOCKER_URL}/isolate-host", params={"ip": ip}, timeout=15)
        return jsonify(resp.json()), resp.status_code
    except requests.exceptions.RequestException as e:
        logger.error(f"Erreur appel blocker (isolate) : {e}")
        return jsonify({"status": "error", "message": "Service de blocage injoignable"}), 502


@app.route('/api/unisolate', methods=['POST'])
@login_required
def api_unisolate():
    ip = (request.get_json(silent=True) or {}).get('ip')
    if not ip:
        return jsonify({"status": "error", "message": "IP manquante"}), 400
    if not check_action_allowed('isolate', ip):
        return jsonify({"status": "error", "message": "Action non autorisée pour ce compte"}), 403
    try:
        resp = requests.get(f"{BLOCKER_URL}/unisolate-host", params={"ip": ip}, timeout=15)
        return jsonify(resp.json()), resp.status_code
    except requests.exceptions.RequestException as e:
        logger.error(f"Erreur appel blocker (unisolate) : {e}")
        return jsonify({"status": "error", "message": "Service de blocage injoignable"}), 502


# ════════════════════════════════════════
# CHATBOT (Groq)
# ════════════════════════════════════════

def build_context():
    alerts = fetch_recent_alerts(15)
    actions = fetch_recent_actions(15)
    lines = ["ALERTES RÉCENTES :"]
    for a in alerts:
        lines.append(f"- [{a['created_at']}] {a['src_ip']} -> {a['dest_ip']} | {a['signature']} | {a['threat_level']} ({a['threat_score']})")
    lines.append("\nACTIONS RÉCENTES :")
    for a in actions:
        lines.append(f"- [{a['created_at']}] {a['action_type']} sur {a['target_ip']} | {a['status']} | déclenché par : {a['triggered_by']}")
    return "\n".join(lines)


@app.route('/api/chat', methods=['POST'])
@login_required
def api_chat():
    question = (request.get_json(silent=True) or {}).get('message', '').strip()
    if not question:
        return jsonify({"error": "Message vide"}), 400
    if not GROQ_API_KEY:
        return jsonify({"error": "Clé GROQ_API_KEY non configurée côté serveur"}), 500

    try:
        context = build_context()
    except Exception as e:
        logger.error(f"Erreur lecture base pour le chat : {e}")
        context = "(base de données indisponible)"

    system_prompt = (
        "Tu es l'assistant d'un SOC (Security Operations Center). "
        "Réponds en français, de façon concise et factuelle, en te basant "
        "UNIQUEMENT sur les données ci-dessous. Si la réponse n'est pas dans "
        "les données, dis-le clairement plutôt que d'inventer.\n\n" + context
    )

    try:
        resp = requests.post(
            GROQ_URL,
            headers={"Authorization": f"Bearer {GROQ_API_KEY}", "Content-Type": "application/json"},
            json={"model": GROQ_MODEL, "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": question},
            ]},
            timeout=20,
        )
        resp.raise_for_status()
        answer = resp.json()["choices"][0]["message"]["content"]
        return jsonify({"answer": answer})
    except requests.exceptions.RequestException as e:
        logger.error(f"Erreur appel Groq : {e}")
        return jsonify({"error": "Erreur lors de l'appel au modèle IA"}), 502


# ════════════════════════════════════════
# EXPORT PDF
# ════════════════════════════════════════

@app.route('/report.pdf', methods=['GET'])
@login_required
def report_pdf():
    if not get_action_permissions()['can_view_reports']:
        return Response("Accès non autorisé à cette section.", status=403)
    limit = request.args.get('limit', default=30, type=int)
    try:
        alerts = fetch_recent_alerts(limit)
        actions = fetch_recent_actions(limit)
        severity_counts = fetch_severity_counts()
    except Exception as e:
        logger.error(f"Erreur lecture base pour le PDF : {e}")
        alerts, actions, severity_counts = [], [], {}

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("Rapport SIEM-AI", styles['Title']))
    elements.append(Paragraph(f"Généré le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}", styles['Normal']))
    elements.append(Spacer(1, 0.5*cm))

    elements.append(Paragraph("Répartition des alertes par sévérité", styles['Heading2']))
    sev_data = [["Sévérité", "Nombre"]] + [[k, str(v)] for k, v in severity_counts.items()]
    sev_table = Table(sev_data, colWidths=[6*cm, 4*cm])
    sev_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#164e46")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    elements.append(sev_table)
    elements.append(Spacer(1, 0.8*cm))

    elements.append(Paragraph("Dernières alertes", styles['Heading2']))
    alert_data = [["Heure", "IP source", "Signature", "Sévérité"]]
    for a in alerts:
        alert_data.append([a['created_at'].strftime('%Y-%m-%d %H:%M'), a['src_ip'] or '-', (a['signature'] or '-')[:40], a['threat_level'] or '-'])
    alert_table = Table(alert_data, colWidths=[3.5*cm, 3.5*cm, 6*cm, 3*cm])
    alert_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#164e46")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('FONTSIZE', (0, 0), (-1, -1), 8),
    ]))
    elements.append(alert_table)
    elements.append(Spacer(1, 0.8*cm))

    elements.append(Paragraph("Dernières actions", styles['Heading2']))
    action_data = [["Heure", "Action", "IP cible", "Statut"]]
    for a in actions:
        action_data.append([a['created_at'].strftime('%Y-%m-%d %H:%M'), a['action_type'], a['target_ip'] or '-', a['status']])
    action_table = Table(action_data, colWidths=[3.5*cm, 3.5*cm, 4*cm, 3*cm])
    action_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#164e46")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('FONTSIZE', (0, 0), (-1, -1), 8),
    ]))
    elements.append(action_table)

    doc.build(elements)
    buffer.seek(0)
    return Response(buffer.read(), mimetype='application/pdf',
                     headers={'Content-Disposition': 'attachment; filename=rapport_siem_ai.pdf'})


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})


ensure_users_table()
ensure_devices_table()
ensure_logs_table()

if __name__ == '__main__':
    logger.info("🚀 Service compagnon démarré sur le port 8080")
    app.run(host='0.0.0.0', port=8080, debug=False)
