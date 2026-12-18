#!/bin/bash
# Démarrage de SIEM-AI. Usage : ./start.sh
set -e
cd "$(dirname "$0")"

if [ ! -f .env ]; then
  echo "❌ Fichier .env introuvable. Copiez .env.example en .env et remplissez-le."
  exit 1
fi

mkdir -p backend-ia/data backend-ia/models backend-ia/logs

echo "🚀 Démarrage de la base de données..."
docker compose up -d --build db
until docker compose exec -T db pg_isready -U siemai >/dev/null 2>&1; do
  echo "⏳ Attente de la base de données..."
  sleep 2
done

echo "🚀 Démarrage des autres services..."
docker compose up -d --build

if [ ! -f backend-ia/models/isolation_forest.pkl ]; then
  echo "🤖 Premier démarrage : entraînement des modèles (1 à 2 minutes)..."
  docker compose exec -T backend-ia python generate_training_data.py
  docker compose exec -T backend-ia python train_models.py
  docker compose restart backend-ia
fi

sleep 5
docker compose ps

echo ""
echo "Interfaces (remplacez HOST_IP par l'adresse de la machine) :"
echo "  Plateforme de supervision : http://HOST_IP:8080"
echo "  Grafana                   : http://HOST_IP:3000"
echo "  n8n                       : http://HOST_IP:5678"
