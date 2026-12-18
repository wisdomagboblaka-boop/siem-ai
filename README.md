# SIEM-AI — Système libre de cyberdéfense autonome

Détection d'intrusions et réponse automatisée aux incidents réseau, 100 % open-source, conçu pour du matériel modeste (4 Go de RAM).

> **English summary.** SIEM-AI is an open-source detection-and-response prototype built for resource-constrained environments. Suricata monitors the network, a Python backend scores events with three ML models (Isolation Forest, Random Forest, TF-IDF), an LLM summarises each alert and proposes a remediation, and an n8n "Fail-Safe" workflow asks a human operator before blocking an attacker — blocking automatically after two minutes without an answer. Actions are limited to a closed list. Results below come from a controlled two-machine lab and do not measure real-world performance. Documentation is in French.

Projet réalisé dans le cadre d'un mémoire de licence professionnelle en Réseaux, Systèmes et Sécurité (IPNET Institute of Technology, Lomé, Togo, 2026).

## Pourquoi ce projet

Les SIEM et SOAR commerciaux (Splunk, IBM QRadar) sont hors de portée de la plupart des organisations d'Afrique subsaharienne, et les solutions libres n'intègrent généralement ni IA ni réponse automatisée. SIEM-AI explore une alternative légère et libre, avec un garde-fou : l'humain reste dans la boucle.

## Architecture 

| Service | Rôle | Port |
|---|---|---|
| `suricata` | Surveillance réseau (IDS), écrit les événements dans `eve.json` | — |
| `watcher` | Lit les événements Suricata (alertes, flux, SMTP) et les envoie au backend | — |
| `backend-ia` | API Flask : Isolation Forest (anomalies), Random Forest (classification des attaques), TF-IDF (hameçonnage) | 5000 |
| `n8n` | Orchestration : résumé et remédiation par LLM, e-mail, workflow « Fail-Safe » | 5678 |
| `blocker` | Réponse : blocage d'IP et isolation d'une machine par SSH | 9000 |
| `companion` | Plateforme web de supervision : alertes, actions, appareils, rapports PDF, assistant LLM | 8080 |
| `netscan` | Détection automatique des appareils du réseau | — |
| `db` | PostgreSQL (alertes, actions) | 5432 |
| `grafana` | Tableaux de bord | 3000 |
| `victim-vm` | Machine de test pour les scénarios d'attaque (isolation) | — |

Flux : **Suricata → watcher → backend-ia → n8n (LLM + validation humaine) → blocker**, avec journalisation dans PostgreSQL.

Le workflow n8n `n8n/workflows/siem-ai-failsafe.json` implémente le « Fail-Safe » : une alerte critique déclenche un e-mail à l'opérateur ; sans réponse sous 2 minutes, l'IP source est bloquée automatiquement.

## Installation

Prérequis : Linux (testé sous Ubuntu 22.04), Docker et Docker Compose.

```bash
git clone https://github.com/wisdomagboblaka-boop/siem-ai.git
cd siem-ai
chmod +x *.sh tests/*.sh

# 1. Configuration
cp .env.example .env              # puis remplissez toutes les valeurs

# 2. Clé SSH pour l'isolation de la machine de test
ssh-keygen -t ed25519 -f victim/id_isolate -N ""

# 3. Démarrage
./start.sh
```

**Entraîner les modèles** (non fournis) :

```bash
cd backend-ia
python3 generate_training_data.py
python3 train_models.py
```

**Importer le workflow n8n** : ouvrez n8n (`http://HOST_IP:5678`), importez `n8n/workflows/siem-ai-failsafe.json`, puis recréez deux identifiants dans n8n : un compte SMTP (pour l'e-mail) et un modèle LLM compatible API OpenAI (nœud « OpenAI Chat Model »). Remplacez enfin `admin@example.com` et `HOST_IP` dans les nœuds par vos valeurs.

Utilisez `./status.sh` pour l'état des conteneurs et `./stop.sh` pour arrêter.

## Tester

Les scénarios du dossier `tests/` simulent des attaques :

```bash
./tests/test_all.sh
```

Scénarios individuels : `test_intrusion.sh`, `test_exfiltration.sh`, `test_phishing.sh`, `test_email_alert.sh`, `test_suricata.sh`.

## Résultats (environnement contrôlé)

| Mesure | Résultat |
|---|---|
| Précision sur les intrusions et exfiltrations testées | 100 % |
| Précision sur 230 courriels d'hameçonnage | 82,6 % |
| Temps de réponse moyen | 27,5 secondes |
| Déploiement | moins de 2 heures, 4 Go de RAM |

## Limites connues

Ces résultats viennent d'un laboratoire de deux machines, où l'entraînement et le test partagent la même source, avec seulement quatre types de menaces. Ils ne mesurent pas la généralisation à un trafic réel. Autres limites :

- communications internes non chiffrées entre conteneurs ;
- règles de blocage permanentes (pas d'expiration) ;
- pas de réentraînement automatique ni de renseignement sur les menaces ;
- risque d'injection d'instructions dans les journaux analysés par le LLM (non évalué).

Suite prévue : évaluation sur des jeux de données publics (CICIDS2017, UNSW-NB15), tests de robustesse face à des attaques discrètes, calibrage du niveau d'autonomie de la réponse.

## Sécurité

Prototype de recherche et d'apprentissage : ne l'exposez pas tel quel sur un réseau de production. Choisissez des mots de passe forts dans `.env`, ne publiez jamais ce fichier ni la clé `victim/id_isolate`, limitez l'accès aux ports (notamment 5432, 5000 et 9000) par un pare-feu, et gardez la validation humaine activée.

## Licence

À définir (MIT ou Apache 2.0 recommandées).

## Auteur

Wisdom Agboblaka — Lomé, Togo
