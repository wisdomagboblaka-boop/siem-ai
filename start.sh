#!/bin/bash
# Démarrage de SIEM-AI. Usage : ./start.sh
set -e
cd "$(dirname "$0")"

if [ ! -f .env ]; then
  echo "❌ Fichier .env introuvable. Copiez .env.example en .env et remplissez-le."
  exit 1
fi

echo "🚀 Démarrage de SIEM-AI..."
docker compose up -d --build
sleep 5
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}" | grep -E "NAMES|suricata|backend-ia|watcher|n8n|blocker|db|grafana|companion|victim-vm|netscan"

echo ""
echo "Interfaces (remplacez HOST_IP par l'adresse de la machine) :"
echo "  Plateforme de supervision : http://HOST_IP:8080"
echo "  Grafana                   : http://HOST_IP:3000"
echo "  n8n                       : http://HOST_IP:5678"
