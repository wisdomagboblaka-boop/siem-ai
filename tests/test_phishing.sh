#!/bin/bash
# ================================================
# TEST 2 : L'IA détecte-t-elle le phishing ?
# Analogie : Envoyer une fausse arnaque à notre
#            expert NLP et voir s'il la repère
# ================================================

echo ""
echo "╔══════════════════════════════════════╗"
echo "║   TEST 2 : PHISHING - Détection NLP  ║"
echo "╚══════════════════════════════════════╝"
echo ""

# Vérifier que l'API tourne
echo "▶ Vérification de l'API IA..."
STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:5000/health)
if [ "$STATUS" = "200" ]; then
    echo "  ✅ API Backend IA : EN LIGNE"
else
    echo "  ❌ API Backend IA : HORS LIGNE (code $STATUS)"
    exit 1
fi

echo ""
echo "▶ Envoi d'un email de PHISHING à l'IA..."
echo "  Email : 'URGENT votre compte sera suspendu! Cliquez ici!'"
echo ""

RESULT=$(curl -s -X POST http://localhost:5000/analyze/email \
  -H "Content-Type: application/json" \
  -d '{"text":"URGENT votre compte bancaire sera suspendu! Cliquez ici pour verifier votre mot de passe maintenant!"}')

echo "$RESULT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
phishing = d.get('is_phishing', False)
conf     = d.get('confidence', 0)
level    = d.get('threat_level', '?')
critical = d.get('critical_remediation', False)

print('  ─────────────────────────────────────────')
print(f'  Verdict    : {\"🚨 PHISHING DÉTECTÉ !\" if phishing else \"✅ Email normal\"}')
print(f'  Confiance  : {conf}%')
print(f'  Niveau     : {level}')
print(f'  Critique   : {\"OUI - Action requise !\" if critical else \"NON\"}')
print('  ─────────────────────────────────────────')

if phishing and conf > 70:
    print()
    print('  ✅ TEST 2 RÉUSSI : Phishing détecté avec succès')
else:
    print()
    print('  ❌ TEST 2 ÉCHOUÉ : Phishing non détecté')
"

echo ""

# Bonus : tester un email NORMAL
echo "▶ Envoi d'un email NORMAL (vérifier pas de fausse alerte)..."
echo "  Email : 'Bonjour, voici le compte rendu de la réunion'"
echo ""

RESULT2=$(curl -s -X POST http://localhost:5000/analyze/email \
  -H "Content-Type: application/json" \
  -d '{"text":"Bonjour, voici le compte rendu de notre reunion de ce matin. Cordialement."}')

echo "$RESULT2" | python3 -c "
import sys, json
d = json.load(sys.stdin)
phishing = d.get('is_phishing', False)
conf     = d.get('confidence', 0)
level    = d.get('threat_level', '?')

print('  ─────────────────────────────────────────')
print(f'  Verdict    : {\"🚨 PHISHING\" if phishing else \"✅ Email normal\"}')
print(f'  Confiance  : {conf}%')
print(f'  Niveau     : {level}')
print('  ─────────────────────────────────────────')

if not phishing:
    print()
    print('  ✅ BONUS RÉUSSI : Pas de fausse alerte sur email normal')
else:
    print()
    print('  ⚠️  ATTENTION : Fausse alerte sur email normal !')
"
echo ""
