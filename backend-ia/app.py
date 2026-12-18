"""
API Flask - Cerveau IA du système SIEM
Point d'entrée pour l'analyse des menaces

NOUVEAU :
- Compteur anti-volumétrie par (signature, src_ip) sur fenêtre glissante de 60s.
- Si une même signature+IP dépasse 100 occurrences dans la fenêtre de 60s,
  un webhook "multiple_attacks" est envoyé à n8n (en plus de l'alerte
  individuelle classique qui continue d'être envoyée normalement).
- Le compteur ne se réinitialise PAS après l'envoi du seuil : il continue
  à compter et renvoie un nouveau webhook tous les 100 supplémentaires
  (100, 200, 300...) tant qu'on reste dans la fenêtre glissante de 60s.
  Si plus aucune occurrence n'arrive pendant 60s, la fenêtre expire et
  le compteur repart de zéro à la prochaine occurrence.
"""
from flask import Flask, request, jsonify
import pandas as pd
import numpy as np
import joblib
import json
import os
import logging
import threading
import requests
from datetime import datetime, timezone
from db import insert_alert, write_log

# Configuration du journal d'événements
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# ════════════════════════════════════════
# CONFIGURATION WEBHOOK N8N
# ════════════════════════════════════════

N8N_WEBHOOK_URL = os.environ.get(
    'N8N_WEBHOOK_URL',
    'http://127.0.0.1:5678/webhook-test/siem-ai'
)
N8N_TIMEOUT_SECONDS = 5

# Seuil de déclenchement du regroupement anti-volumétrie
VOLUMETRY_THRESHOLD = 100
# Fenêtre glissante en secondes pour considérer les attaques comme "rapprochées"
VOLUMETRY_WINDOW_SECONDS = 60

# ── Chargement des modèles au démarrage ──
models = {}

def load_models():
    """Charger les modèles IA depuis le disque"""
    model_files = {
        'isolation_forest': '/app/models/isolation_forest.pkl',
        'network_scaler':   '/app/models/network_scaler.pkl',
        'random_forest':    '/app/models/random_forest.pkl',
        'nlp_model':        '/app/models/nlp_model.pkl',
        'tfidf':            '/app/models/tfidf_vectorizer.pkl',
    }
    for name, path in model_files.items():
        if os.path.exists(path):
            models[name] = joblib.load(path)
            logger.info(f"✅ Modèle chargé : {name}")
        else:
            logger.warning(f"⚠️  Modèle manquant : {name}")

load_models()

# ════════════════════════════════════════
# COMPTEUR ANTI-VOLUMÉTRIE (thread-safe)
# ════════════════════════════════════════
#
# Structure interne :
# _volumetry_state = {
#     (signature, src_ip): {
#         "count": int,            -> nb d'occurrences dans la fenêtre actuelle
#         "window_start": float,   -> timestamp epoch du début de la fenêtre
#         "last_seen": float,      -> timestamp epoch de la dernière occurrence
#         "last_threshold_sent": int  -> dernier multiple de 100 déjà notifié
#     }
# }

_volumetry_state = {}
_volumetry_lock = threading.Lock()


def _now_ts():
    return datetime.now(timezone.utc).timestamp()


def _iso_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


INDIVIDUAL_ALERT_COOLDOWN_SECONDS = int(os.environ.get('INDIVIDUAL_ALERT_COOLDOWN_SECONDS', '60'))
_last_individual_alert_sent = {}


def register_event_and_check_volumetry(signature, src_ip):
    """
    Enregistre une occurrence (signature, src_ip) et retourne un dict
    'multiple_attacks' SI ET SEULEMENT SI un nouveau multiple de
    VOLUMETRY_THRESHOLD vient d'être atteint dans la fenêtre glissante
    de VOLUMETRY_WINDOW_SECONDS.

    Retourne None si aucun seuil n'est franchi.
    """
    if not signature or not src_ip:
        return None

    key = (str(signature), str(src_ip))
    now = _now_ts()
    payload_to_send = None

    with _volumetry_lock:
        state = _volumetry_state.get(key)

        if state is None or (now - state["window_start"]) > VOLUMETRY_WINDOW_SECONDS:
            # Nouvelle fenêtre (soit première occurrence, soit l'ancienne
            # fenêtre a expiré car plus rien n'est arrivé depuis 60s)
            state = {
                "count": 1,
                "window_start": now,
                "last_seen": now,
                "last_threshold_sent": 0,
            }
        else:
            state["count"] += 1
            state["last_seen"] = now

        # A-t-on franchi un nouveau multiple de 100 dans cette fenêtre ?
        current_threshold = (state["count"] // VOLUMETRY_THRESHOLD) * VOLUMETRY_THRESHOLD
        if current_threshold > 0 and current_threshold > state["last_threshold_sent"]:
            state["last_threshold_sent"] = current_threshold
            payload_to_send = {
                "type": "multiple_attacks",
                "signature": str(signature),
                "count": int(current_threshold),
                "src_ip": str(src_ip),
                "last_seen": _iso_now(),
            }

        _volumetry_state[key] = state

    return payload_to_send


def cleanup_volumetry_state():
    """Supprime les entrées dont la fenêtre est largement expirée (ménage mémoire)."""
    now = _now_ts()
    with _volumetry_lock:
        expired_keys = [
            k for k, v in _volumetry_state.items()
            if (now - v["last_seen"]) > (VOLUMETRY_WINDOW_SECONDS * 10)
        ]
        for k in expired_keys:
            del _volumetry_state[k]


# ════════════════════════════════════════
# ENVOI WEBHOOK N8N (asynchrone, ne bloque pas la réponse HTTP)
# ════════════════════════════════════════

def get_device_label(ip):
    """Retourne 'Jean (192.168.64.55)' si l'IP a un owner_name configure
    dans companion, sinon retourne l'IP telle quelle."""
    if not ip or ip in ('unknown', 'N/A'):
        return ip
    try:
        import psycopg2
        db_config = {
            'host': os.environ.get('DB_HOST', 'db'),
            'port': os.environ.get('DB_PORT', '5432'),
            'dbname': os.environ.get('DB_NAME', 'siemai'),
            'user': os.environ.get('DB_USER', 'siemai'),
            'password': os.environ.get('DB_PASSWORD', ''),
        }
        conn = psycopg2.connect(connect_timeout=2, **db_config)
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT owner_name FROM devices WHERE ip = %s AND owner_name IS NOT NULL AND owner_name != ''",
                    (str(ip),)
                )
                row = cur.fetchone()
        conn.close()
        if row and row[0]:
            return f"{row[0]} ({ip})"
    except Exception as e:
        logger.warning(f"get_device_label({ip}) a echoue, repli sur l'IP brute : {e}")
    return ip


def send_to_n8n(payload):
    """Envoie un payload JSON au webhook n8n, dans un thread separe."""
    if payload.get('src_ip'):
        payload['src_ip_label'] = get_device_label(payload['src_ip'])
    if payload.get('dest_ip'):
        payload['dest_ip_label'] = get_device_label(payload['dest_ip'])

    def _do_send():
        try:
            resp = requests.post(
                N8N_WEBHOOK_URL,
                json=payload,
                timeout=N8N_TIMEOUT_SECONDS,
                headers={"Content-Type": "application/json"}
            )
            logger.info(
                f"📡 Webhook n8n envoyé ({payload.get('type', 'alert')}) "
                f"-> statut {resp.status_code}"
            )
        except requests.exceptions.RequestException as e:
            logger.error(f"⚠️ Échec envoi webhook n8n : {e}")

    threading.Thread(target=_do_send, daemon=True).start()


# ════════════════════════════════════════
# FONCTIONS UTILITAIRES
# ════════════════════════════════════════

def extract_network_features(data):
    """Extraire les features importantes d'un log Suricata"""
    flow = data.get('flow', {})
    return {
        'duration':       float(flow.get('age', 0) or 0),
        'bytes_sent':     float(flow.get('bytes_toserver', 0) or 0),
        'bytes_received': float(flow.get('bytes_toclient', 0) or 0),
        'packets':        float((flow.get('pkts_toserver', 0) or 0) +
                                (flow.get('pkts_toclient', 0) or 0)),
        'dest_port':      float(data.get('dest_port', 0) or 0),
        'conn_count':     float(flow.get('pkts_toserver', 1) or 1)
    }

def get_threat_level(score):
    """Convertir un score en niveau de menace"""
    score = float(score)
    if score >= 80:   return "CRITICAL"
    elif score >= 60: return "HIGH"
    elif score >= 40: return "MEDIUM"
    elif score >= 20: return "LOW"
    else:             return "NORMAL"

def save_alert_to_json(result_data):
    """Enregistrer l'alerte (base de donnees + trace JSON) selon sa gravite :
    - NORMAL : silence total, aucune ecriture (economie de ressources).
    - LOW : une ligne informative dans la table `logs` (visible companion -> Logs),
      pas d'alerte ni d'email.
    - MEDIUM/HIGH/CRITICAL : comportement d'origine, inchange (table alerts + fichier JSON)."""
    threat_level = result_data.get("threat_level")

    if threat_level == "LOW":
        src_ip = result_data.get("src_ip", "N/A")
        dest_ip = result_data.get("dest_ip", "N/A")
        score = result_data.get("threat_score", result_data.get("confidence", 0))
        write_log(
            "backend-ia", "info",
            f"Comportement de faible gravite observe : {src_ip} -> {dest_ip} "
            f"(score {score})"
        )
        return

    # On n'enregistre que si une anomalie ou un phishing est détecté (Menace moyenne à critique)
   # On n'enregistre que si une anomalie ou un phishing est détecté (Menace moyenne à critique)
    if result_data.get("threat_level") in ["MEDIUM", "HIGH", "CRITICAL"]:
        try:
            alert_path = '/app/alerts.json'

            # Structuration du log pour Wazuh
            log_line = {
                "timestamp": result_data.get("timestamp"),
                "integration": "backend-ia",
                "threat_level": result_data.get("threat_level"),
                "threat_score": result_data.get("threat_score") if result_data.get("threat_score") is not None else result_data.get("confidence", 0),
                "src_ip": result_data.get("src_ip", "N/A"),
                "dest_ip": result_data.get("dest_ip", "N/A"),
                "critical_remediation": result_data.get("critical_remediation", False),
                "alerts_details": result_data.get("alerts") or [result_data.get("alert")]
            }

            # Écriture en mode append (nouvelle ligne)
            try:
                with open(alert_path, 'a') as f:
                    f.write(json.dumps(log_line) + '\n')
            except Exception as e:
                logger.error(f"⚠️ Impossible d'écrire l'alerte JSON : {e}")

            # Écriture en base de données (ajout, ne bloque jamais le flux existant)
            insert_alert(result_data)

        except Exception as e:
            logger.error(f"⚠️ Erreur lors de l'enregistrement de l'alerte : {e}")


def handle_volumetry_for_result(result_data, default_signature=None): 
    """
    À appeler après calcul du résultat d'une analyse (network, email, suricata).
    - N'agit QUE si threat_level est MEDIUM, HIGH ou CRITICAL (cohérent avec
      l'envoi individuel des alertes vers n8n).
    - Envoie l'alerte individuelle à n8n (comportement existant, conservé).
    - Met à jour le compteur anti-volumétrie pour (signature, src_ip) et,
      si un nouveau multiple de 100 est atteint dans la fenêtre de 60s,
      envoie EN PLUS un webhook "multiple_attacks" à n8n.
    """
    threat_level = result_data.get("threat_level")
    if threat_level not in ("MEDIUM", "HIGH", "CRITICAL"):
        return

    src_ip = result_data.get("src_ip", "unknown")

    # Déterminer une "signature" représentative de l'alerte pour le regroupement.
    # Priorité : signature Suricata fournie en amont, sinon type du 1er modèle déclenché,
    # sinon une valeur par défaut passée par l'appelant (ex: "PHISHING_EMAIL").
    signature = None
    alerts_list = result_data.get("alerts")
    if alerts_list and isinstance(alerts_list, list) and len(alerts_list) > 0:
        signature = alerts_list[0].get("type")
    elif result_data.get("alert"):
        signature = result_data["alert"].get("type")
    if not signature:
        signature = default_signature or "UNKNOWN_THREAT"

    # 1) Alerte individuelle -> webhook n8n, avec anti-repetition :
    # si un email a deja ete envoye pour cette (signature, IP) il y a moins de
    # INDIVIDUAL_ALERT_COOLDOWN_SECONDS, on saute l'envoi individuel (le compteur
    # de volumetrie plus bas continue de tourner et enverra l'alerte groupee).
    dedup_key = (str(signature), str(src_ip))
    now_ts = _now_ts()
    with _volumetry_lock:
        last_sent = _last_individual_alert_sent.get(dedup_key)
        should_send_individual = (last_sent is None) or (now_ts - last_sent > INDIVIDUAL_ALERT_COOLDOWN_SECONDS)
        if should_send_individual:
            _last_individual_alert_sent[dedup_key] = now_ts

    individual_payload = {
        "type": "single_alert",
        "signature": str(signature),
        "src_ip": str(src_ip),
        "dest_ip": str(result_data.get("dest_ip", "N/A")),
        "threat_level": threat_level,
        "threat_score": result_data.get("threat_score", result_data.get("confidence", 0)),
        "timestamp": result_data.get("timestamp", _iso_now()),
    }
    if should_send_individual:
        send_to_n8n(individual_payload)

    # 2) Mise à jour du compteur anti-volumétrie + webhook groupé si seuil atteint
    multiple_payload = register_event_and_check_volumetry(signature, src_ip)
    if multiple_payload:
        logger.warning(
            f"🚨 Volumétrie détectée : {multiple_payload['count']} occurrences de "
            f"'{signature}' depuis {src_ip} en moins de {VOLUMETRY_WINDOW_SECONDS}s"
        )
        send_to_n8n(multiple_payload)


# ════════════════════════════════════════
# ROUTE 1 : Santé de l'API
# ════════════════════════════════════════

@app.route('/health', methods=['GET'])
def health():
    """Vérifier que l'API fonctionne"""
    return jsonify({
        "status": "ok",
        "timestamp": datetime.now().isoformat(),
        "models_loaded": list(models.keys()),
        "models_ready": bool(len(models) == 5),
        "n8n_webhook_url": N8N_WEBHOOK_URL,
        "volumetry_threshold": VOLUMETRY_THRESHOLD,
        "volumetry_window_seconds": VOLUMETRY_WINDOW_SECONDS,
    })

# ════════════════════════════════════════
# ROUTE 2 : Analyse d'un événement réseau
# ════════════════════════════════════════

@app.route('/analyze/network', methods=['POST'])
def analyze_network():
    """
    Analyser un événement réseau Suricata
    Utilise : Isolation Forest + Random Forest
    """
    data = request.get_json()
    if not data:
        return jsonify({"error": "Données manquantes"}), 400

    try:
        features = extract_network_features(data)
        feature_array = np.array([[
            features['duration'],
            features['bytes_sent'],
            features['bytes_received'],
            features['packets'],
            features['dest_port'],
            features['conn_count']
        ]])

        result = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": str(data.get('src_ip', 'unknown')),
            "dest_ip": str(data.get('dest_ip', 'unknown')),
            "event_type": str(data.get('event_type', 'unknown')),
            "features": features,
            "alerts": []
        }

        # ── Analyse 1 : Isolation Forest ──
        if 'isolation_forest' in models and 'network_scaler' in models:
            scaled = models['network_scaler'].transform(feature_array)
            prediction = models['isolation_forest'].predict(scaled)
            score = models['isolation_forest'].score_samples(scaled)[0]

            is_anomaly = bool(prediction[0] == -1)
            confidence = float(round((1 - (score + 0.5)) * 100, 1))
            confidence = float(max(0, min(100, confidence)))

            if is_anomaly:
                result["alerts"].append({
                    "model": "IsolationForest",
                    "type": "INTRUSION",
                    "confidence": confidence,
                    "message": "Comportement réseau anormal détecté",
                    "critical_remediation": bool(confidence > 70)
                })

        # ── Analyse 2 : Random Forest ──
        if 'random_forest' in models:
            rf_pred = models['random_forest'].predict(feature_array)[0]
            rf_proba = models['random_forest'].predict_proba(feature_array)[0]
            confidence_rf = float(round(float(rf_proba[1]) * 100, 1))

            if bool(rf_pred == 1) and confidence_rf > 50:
                result["alerts"].append({
                    "model": "RandomForest",
                    "type": "EXFILTRATION",
                    "confidence": confidence_rf,
                    "message": "Possible exfiltration de données",
                    "critical_remediation": bool(confidence_rf > 75)
                })

        # ── Score global ──
        if result["alerts"]:
            max_conf = float(max(a["confidence"] for a in result["alerts"]))
            result["threat_score"] = max_conf
            result["threat_level"] = get_threat_level(max_conf)
            result["critical_remediation"] = bool(any(
                a.get("critical_remediation") for a in result["alerts"]
            ))
        else:
            result["threat_score"] = 0.0
            result["threat_level"] = "NORMAL"
            result["critical_remediation"] = False

        # Exportation de l'alerte pour trace locale
        save_alert_to_json(result)

        # Gestion anti-volumétrie + envoi n8n (alerte individuelle + groupée si seuil atteint)
        handle_volumetry_for_result(result, default_signature="NETWORK_THREAT")

        logger.info(
            f"Analyse réseau : {data.get('src_ip')} → "
            f"{result['threat_level']} ({result['threat_score']}%)"
        )
        return jsonify(result)

    except Exception as e:
        logger.error(f"Erreur analyse réseau : {e}")
        return jsonify({"error": str(e)}), 500

# ════════════════════════════════════════
# ROUTE 3 : Analyse d'un email (phishing)
# ════════════════════════════════════════

@app.route('/analyze/email', methods=['POST'])
def analyze_email():
    """
    Analyser un email pour détecter le phishing
    Utilise : NLP (TF-IDF + Régression Logistique)
    """
    data = request.get_json()
    if not data or 'text' not in data:
        return jsonify({"error": "Champ 'text' manquant"}), 400

    try:
        email_text = str(data['text'])

        if 'nlp_model' not in models or 'tfidf' not in models:
            return jsonify({"error": "Modèle NLP non chargé"}), 503

        # Vectoriser le texte
        X = models['tfidf'].transform([email_text])

        # Prédire
        prediction = models['nlp_model'].predict(X)[0]
        probabilities = models['nlp_model'].predict_proba(X)[0]
        confidence = float(round(float(probabilities[1]) * 100, 1))
        is_phishing = bool(prediction == 1)

        result = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": str(data.get('src_ip', 'unknown')),
            "dest_ip": str(data.get('dest_ip', 'N/A')),
            "text_preview": email_text[:100] + "..." if len(email_text) > 100 else email_text,
            "is_phishing": is_phishing,
            "confidence": confidence,
            "threat_level": get_threat_level(confidence) if is_phishing else "NORMAL",
            "critical_remediation": bool(is_phishing and confidence > 80),
            "alert": {
                "model": "NLP",
                "type": "PHISHING",
                "confidence": confidence,
                "message": "Email de phishing détecté !" if is_phishing else "Email normal"
            } if is_phishing else None
        }

        # Exportation de l'alerte pour trace locale
        save_alert_to_json(result)

        # Gestion anti-volumétrie + envoi n8n (alerte individuelle + groupée si seuil atteint)
        handle_volumetry_for_result(result, default_signature="PHISHING_EMAIL")

        logger.info(
            f"Analyse email : {'PHISHING' if is_phishing else 'Normal'} "
            f"({confidence}%)"
        )
        return jsonify(result)

    except Exception as e:
        logger.error(f"Erreur analyse email : {e}")
        return jsonify({"error": str(e)}), 500

# ════════════════════════════════════════
# ROUTE 4 : Analyser un log Suricata brut
# ════════════════════════════════════════

def _run_network_analysis(data):
    """
    Exécute la même logique que analyze_network() mais en appel interne
    direct (sans passer par test_request_context, qui est instable).
    Retourne le tuple (dict_result, status_code).
    """
    try:
        features = extract_network_features(data)
        feature_array = np.array([[
            features['duration'],
            features['bytes_sent'],
            features['bytes_received'],
            features['packets'],
            features['dest_port'],
            features['conn_count']
        ]])

        result = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": str(data.get('src_ip', 'unknown')),
            "dest_ip": str(data.get('dest_ip', 'unknown')),
            "event_type": str(data.get('event_type', 'unknown')),
            "features": features,
            "alerts": []
        }

        suricata_alert = data.get('alert')
        if suricata_alert and suricata_alert.get('signature_id'):
            result["alerts"].append({
                "model": "SuricataSignature",
                "type": suricata_alert.get('category', 'INTRUSION'),
                "confidence": 45.0,
                "message": suricata_alert.get('signature', 'Regle Suricata declenchee'),
                "critical_remediation": False
            })
        if 'isolation_forest' in models and 'network_scaler' in models:
            scaled = models['network_scaler'].transform(feature_array)
            prediction = models['isolation_forest'].predict(scaled)
            score = models['isolation_forest'].score_samples(scaled)[0]

            is_anomaly = bool(prediction[0] == -1)
            confidence = float(round((1 - (score + 0.5)) * 100, 1))
            confidence = float(max(0, min(100, confidence)))

            if is_anomaly:
                result["alerts"].append({
                    "model": "IsolationForest",
                    "type": "INTRUSION",
                    "confidence": confidence,
                    "message": "Comportement réseau anormal détecté",
                    "critical_remediation": bool(confidence > 70)
                })

        if 'random_forest' in models:
            rf_pred = models['random_forest'].predict(feature_array)[0]
            rf_proba = models['random_forest'].predict_proba(feature_array)[0]
            confidence_rf = float(round(float(rf_proba[1]) * 100, 1))

            if bool(rf_pred == 1) and confidence_rf > 50:
                result["alerts"].append({
                    "model": "RandomForest",
                    "type": "EXFILTRATION",
                    "confidence": confidence_rf,
                    "message": "Possible exfiltration de données",
                    "critical_remediation": bool(confidence_rf > 75)
                })

        if result["alerts"]:
            max_conf = float(max(a["confidence"] for a in result["alerts"]))
            result["threat_score"] = max_conf
            result["threat_level"] = get_threat_level(max_conf)
            result["critical_remediation"] = bool(any(
                a.get("critical_remediation") for a in result["alerts"]
            ))
        else:
            result["threat_score"] = 0.0
            result["threat_level"] = "NORMAL"
            result["critical_remediation"] = False

        save_alert_to_json(result)

        # Pour Suricata, la signature réelle (ex: règle déclenchée) est plus
        # pertinente que "NETWORK_THREAT" si elle est disponible dans l'event brut.
        suricata_signature = None
        alert_block = data.get('alert', {})
        if isinstance(alert_block, dict):
            suricata_signature = alert_block.get('signature')

        if result["threat_level"] in ("HIGH", "CRITICAL") and suricata_signature:
            # On force la signature Suricata dans le résultat pour un regroupement
            # plus pertinent (ex: "ET SCAN Nmap" plutôt que "INTRUSION" générique)
            for a in result["alerts"]:
                a.setdefault("suricata_signature", suricata_signature)
            handle_volumetry_for_result(result, default_signature=suricata_signature)
        else:
            handle_volumetry_for_result(result, default_signature="NETWORK_THREAT")

        return result, 200

    except Exception as e:
        logger.error(f"Erreur analyse réseau (via suricata) : {e}")
        return {"error": str(e)}, 500


def _run_email_analysis(text, src_ip="unknown", dest_ip="N/A"):
    """
    Exécute la même logique que analyze_email() mais en appel interne direct.
    Retourne le tuple (dict_result, status_code).
    """
    try:
        email_text = str(text)

        if 'nlp_model' not in models or 'tfidf' not in models:
            return {"error": "Modèle NLP non chargé"}, 503

        X = models['tfidf'].transform([email_text])
        prediction = models['nlp_model'].predict(X)[0]
        probabilities = models['nlp_model'].predict_proba(X)[0]
        confidence = float(round(float(probabilities[1]) * 100, 1))
        is_phishing = bool(prediction == 1)

        result = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": str(src_ip),
            "dest_ip": str(dest_ip),
            "text_preview": email_text[:100] + "..." if len(email_text) > 100 else email_text,
            "is_phishing": is_phishing,
            "confidence": confidence,
            "threat_level": get_threat_level(confidence) if is_phishing else "NORMAL",
            "critical_remediation": bool(is_phishing and confidence > 80),
            "alert": {
                "model": "NLP",
                "type": "PHISHING",
                "confidence": confidence,
                "message": "Email de phishing détecté !" if is_phishing else "Email normal"
            } if is_phishing else None
        }

        save_alert_to_json(result)
        handle_volumetry_for_result(result, default_signature="PHISHING_EMAIL")

        return result, 200

    except Exception as e:
        logger.error(f"Erreur analyse email (via suricata) : {e}")
        return {"error": str(e)}, 500


@app.route('/analyze/suricata', methods=['POST'])
def analyze_suricata():
    """
    Analyser directement un événement EVE JSON de Suricata.
    Route principale utilisée par n8n.

    CORRECTIF : n'utilise plus app.test_request_context() (instable, source
    de l'erreur "did not return a valid response"). Appelle directement les
    fonctions internes _run_network_analysis() / _run_email_analysis().
    """
    data = request.get_json()
    if not data:
        return jsonify({"error": "Données manquantes"}), 400

    event_type = str(data.get('event_type', ''))

    if event_type in ['alert', 'flow', 'http', 'dns', 'tls']:
        result, status_code = _run_network_analysis(data)
        return jsonify(result), status_code

    elif event_type == 'smtp':
        subject = str(data.get('smtp', {}).get('subject', ''))
        body    = str(data.get('smtp', {}).get('body', ''))
        result, status_code = _run_email_analysis(
            f"{subject} {body}",
            src_ip=data.get('src_ip', 'unknown'),
            dest_ip=data.get('dest_ip', 'N/A')
        )
        return jsonify(result), status_code

    else:
        return jsonify({
            "event_type": event_type,
            "threat_level": "UNKNOWN",
            "message": "Type d'événement non supporté"
        }), 200


if __name__ == '__main__':
    logger.info("🚀 Démarrage de l'API SIEM-IA sur le port 5000")
    logger.info(f"📡 Webhook n8n configuré : {N8N_WEBHOOK_URL}")
    logger.info(
        f"🛡️  Anti-volumétrie : seuil={VOLUMETRY_THRESHOLD}, "
        f"fenêtre={VOLUMETRY_WINDOW_SECONDS}s"
    )
    app.run(host='0.0.0.0', port=5000, debug=False)
