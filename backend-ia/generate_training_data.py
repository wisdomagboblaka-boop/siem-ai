"""
Générateur de données d'entraînement pour les modèles IA
Analogie : créer des exemples de "bons" et "mauvais" comportements
pour apprendre à l'IA à les distinguer
"""
import numpy as np
import pandas as pd
import json
import os

# Fixer la graine aléatoire (pour reproduire les mêmes résultats)
np.random.seed(42)

print("🔧 Génération des données d'entraînement...")

# ============================================================
# 1. DONNÉES RÉSEAU (pour Isolation Forest + Random Forest)
# ============================================================
n_normal = 1000   # 1000 connexions normales
n_attack = 100    # 100 connexions suspectes

# -- Trafic NORMAL --
# Analogie : clients habituels du marché
normal_data = {
    # Durée de connexion : entre 1 et 300 secondes
    'duration': np.random.exponential(30, n_normal),
    # Octets envoyés : petites quantités
    'bytes_sent': np.random.exponential(5000, n_normal),
    # Octets reçus
    'bytes_received': np.random.exponential(15000, n_normal),
    # Nombre de paquets
    'packets': np.random.poisson(50, n_normal),
    # Port de destination (80=web, 443=https, 53=dns...)
    'dest_port': np.random.choice(
        [80, 443, 53, 22, 25, 110, 143], n_normal,
        p=[0.3, 0.4, 0.15, 0.05, 0.04, 0.03, 0.03]
    ),
    # Nombre de connexions depuis cette IP (faible pour normal)
    'conn_count': np.random.poisson(5, n_normal),
    # Label : 0 = normal
    'label': np.zeros(n_normal, dtype=int),
    'attack_type': ['normal'] * n_normal
}

# -- Trafic INTRUSION (scan de ports) --
# Analogie : quelqu'un qui essaie toutes les portes de l'immeuble
n_intrusion = 40
intrusion_data = {
    'duration': np.random.exponential(0.5, n_intrusion),      # Très court
    'bytes_sent': np.random.exponential(100, n_intrusion),    # Peu de données
    'bytes_received': np.random.exponential(50, n_intrusion),
    'packets': np.random.poisson(3, n_intrusion),             # Peu de paquets
    'dest_port': np.random.randint(1, 65535, n_intrusion),    # Ports aléatoires !
    'conn_count': np.random.poisson(200, n_intrusion),        # BEAUCOUP de connexions
    'label': np.ones(n_intrusion, dtype=int),
    'attack_type': ['intrusion'] * n_intrusion
}

# -- Trafic EXFILTRATION (vol de données) --
# Analogie : quelqu'un qui sort avec des sacs énormes
n_exfil = 30
exfil_data = {
    'duration': np.random.exponential(120, n_exfil),
    'bytes_sent': np.random.exponential(500000, n_exfil),     # ÉNORME quantité !
    'bytes_received': np.random.exponential(1000, n_exfil),
    'packets': np.random.poisson(500, n_exfil),
    'dest_port': np.random.choice([443, 80, 8080, 4444], n_exfil),
    'conn_count': np.random.poisson(20, n_exfil),
    'label': np.ones(n_exfil, dtype=int),
    'attack_type': ['exfiltration'] * n_exfil
}

# -- Trafic DDoS --
# Analogie : 10000 personnes qui bloquent l'entrée du marché
n_ddos = 30
ddos_data = {
    'duration': np.random.exponential(1, n_ddos),
    'bytes_sent': np.random.exponential(200, n_ddos),
    'bytes_received': np.random.exponential(100, n_ddos),
    'packets': np.random.poisson(1000, n_ddos),               # Masse de paquets !
    'dest_port': np.random.choice([80, 443], n_ddos),
    'conn_count': np.random.poisson(1000, n_ddos),            # Connexions massives !
    'label': np.ones(n_ddos, dtype=int),
    'attack_type': ['ddos'] * n_ddos
}

# Assembler toutes les données
all_data = {}
for key in normal_data.keys():
    all_data[key] = np.concatenate([
        normal_data[key],
        intrusion_data[key],
        exfil_data[key],
        ddos_data[key]
    ])

df_network = pd.DataFrame(all_data)
df_network.to_csv('/app/data/network_training.csv', index=False)
print(f"  ✅ Données réseau : {len(df_network)} lignes")
print(f"     - Normal : {n_normal}, Intrusion : {n_intrusion}")
print(f"     - Exfiltration : {n_exfil}, DDoS : {n_ddos}")

# ============================================================
# 2. DONNÉES EMAILS (pour NLP - détection phishing)
# ============================================================
emails = []

# Emails normaux
emails_normaux = [
    {"text": "Bonjour, voici le rapport mensuel de notre équipe.", "label": 0},
    {"text": "La réunion est prévue pour demain à 14h.", "label": 0},
    {"text": "Merci pour votre commande, livraison sous 3 jours.", "label": 0},
    {"text": "Votre facture du mois est disponible en pièce jointe.", "label": 0},
    {"text": "Compte rendu de la réunion du projet SIEM.", "label": 0},
    {"text": "Les résultats du trimestre sont positifs.", "label": 0},
    {"text": "Mise à jour du planning de développement.", "label": 0},
    {"text": "Invitation à la conférence annuelle de sécurité.", "label": 0},
    {"text": "Votre abonnement a été renouvelé avec succès.", "label": 0},
    {"text": "Documentation technique mise à jour disponible.", "label": 0},
]

# Emails de phishing
emails_phishing = [
    {"text": "URGENT: Votre compte sera suspendu! Cliquez ici pour vérifier.", "label": 1},
    {"text": "Vous avez gagné 1000€! Vérifiez votre compte bancaire maintenant!", "label": 1},
    {"text": "Action requise: Confirmez votre mot de passe immédiatement.", "label": 1},
    {"text": "Suspicious login detected. Verify your account urgently.", "label": 1},
    {"text": "Your password expires today. Click here to update now!", "label": 1},
    {"text": "ALERTE SÉCURITÉ: Activité suspecte détectée sur votre compte.", "label": 1},
    {"text": "Félicitations! Vous êtes sélectionné. Entrez vos coordonnées.", "label": 1},
    {"text": "Votre carte bancaire a été compromise. Agissez maintenant!", "label": 1},
    {"text": "Free prize winner! Claim your reward. Verify identity now.", "label": 1},
    {"text": "IMPORTANT: Votre compte PayPal est limité. Vérifiez ici.", "label": 1},
]

# Multiplier les données pour avoir plus d'exemples
for i in range(10):
    emails.extend(emails_normaux)
    emails.extend(emails_phishing)

df_emails = pd.DataFrame(emails)
df_emails = df_emails.sample(frac=1).reset_index(drop=True)  # Mélanger
df_emails.to_csv('/app/data/email_training.csv', index=False)
print(f"  ✅ Données emails : {len(df_emails)} lignes")
print(f"     - Normaux : {len(df_emails[df_emails.label==0])}")
print(f"     - Phishing : {len(df_emails[df_emails.label==1])}")

print("\n✅ Données d'entraînement générées avec succès !")
