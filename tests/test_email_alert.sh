#!/bin/bash
# ================================================
# TEST EMAIL : Vérifier que les alertes Gmail
# arrivent bien dans ta boite email
# ================================================

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║   TEST EMAIL : Alertes Gmail SIEM-AI     ║"
echo "╚══════════════════════════════════════════╝"
echo ""

# Étape 1 : Vérifier n8n
echo "▶ Étape 1 : Vérification de n8n..."
CODE=$(curl -s -o /dev/null -w "%{http_code}" http://${HOST_IP:-127.0.0.1}:5678)
if [ "$CODE" = "200" ] || [ "$CODE" = "301" ] || [ "$CODE" = "302" ]; then
    echo "  ✅ n8n est en ligne : http://${HOST_IP:-127.0.0.1}:5678"
else
    echo "  ❌ n8n ne répond pas (code $CODE)"
    echo "     Lance : cd ~/siem-ai-project && docker compose up -d n8n"
    exit 1
fi

echo ""

# Étape 2 : Vérifier l'API IA
echo "▶ Étape 2 : Vérification du Backend IA..."
HEALTH=$(curl -s http://localhost:5000/health)
READY=$(echo "$HEALTH" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('models_ready',False))" 2>/dev/null)
if [ "$READY" = "True" ]; then
    echo "  ✅ API IA opérationnelle — tous les modèles chargés"
else
    echo "  ❌ API IA non prête"
    exit 1
fi

echo ""

# Étape 3 : Générer une alerte CRITICAL
echo "▶ Étape 3 : Génération d'une alerte CRITICAL..."
echo "  → Simulation exfiltration 9.5MB vers IP suspecte"
echo ""

RESULT=$(curl -s -X POST http://localhost:5000/analyze/network \
  -H "Content-Type: application/json" \
  -d '{"src_ip":"10.0.0.5","dest_ip":"185.220.101.5","dest_port":4444,"flow":{"bytes_toserver":9500000,"bytes_toclient":100,"pkts_toserver":8000,"pkts_toclient":2,"age":30}}')

LEVEL=$(echo "$RESULT" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('threat_level','?'))" 2>/dev/null)
SCORE=$(echo "$RESULT" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('threat_score',0))" 2>/dev/null)

echo "  Niveau détecté : $LEVEL"
echo "  Score          : $SCORE%"

if [ "$LEVEL" = "CRITICAL" ]; then
    echo "  ✅ Alerte CRITICAL générée avec succès !"
else
    echo "  ⚠️  Niveau inattendu : $LEVEL"
fi

echo ""

# Étape 4 : Instructions pour tester dans n8n
echo "▶ Étape 4 : Tester l'envoi email dans n8n"
echo "  ─────────────────────────────────────────"
echo "  1. Ouvre Firefox sur : http://${HOST_IP:-127.0.0.1}:5678"
echo "  2. Clique sur le workflow 'SIEM-AI Alertes Email'"
echo "  3. Clique sur le bouton 'Test workflow' (triangle)"
echo "  4. Vérifie ta boite Gmail : votre adresse e-mail"
echo ""
echo "  Email attendu :"
echo "  Objet : 🚨 ALERTE SIEM-AI : CRITICAL détecté !"
echo "  ─────────────────────────────────────────"
echo ""

# Étape 5 : Activer le workflow automatique
echo "▶ Étape 5 : Activer le workflow automatique"
echo "  Dans n8n :"
echo "  → Clique sur le bouton toggle en haut à droite du workflow"
echo "  → Il doit passer de INACTIF à ACTIF (vert)"
echo "  → Désormais toutes les 30 secondes, le système vérifie"
echo "    les alertes et envoie un email si nécessaire"
echo ""
echo "╔══════════════════════════════════════════╗"
echo "║  ✅ TEST EMAIL PRÊT — Suis les étapes 4  ║"
echo "║     et 5 dans le navigateur              ║"
echo "╚══════════════════════════════════════════╝"
echo ""
