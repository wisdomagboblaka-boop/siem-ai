#!/bin/bash
# Arrêt de SIEM-AI. Usage : ./stop.sh
cd "$(dirname "$0")"
echo "🛑 Arrêt de SIEM-AI..."
docker compose down
echo "✅ Système arrêté."
