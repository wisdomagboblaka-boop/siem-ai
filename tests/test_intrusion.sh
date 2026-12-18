#!/bin/bash
# ================================================
# TEST 3 : L'IA détecte-t-elle une intrusion ?
# Analogie : Simuler quelqu'un qui essaie
#            500 portes en 2 secondes
# ================================================

echo ""
echo "╔══════════════════════════════════════╗"
echo "║  TEST 3 : INTRUSION - Isolation Forest║"
echo "╚══════════════════════════════════════╝"
echo ""

echo "▶ Simulation d'un scan de ports (comportement anormal)..."
echo "  → 500 paquets en 2 secondes depuis IP inconnue"
echo ""

RESULT=$(curl -s -X POST http://localhost:5000/analyze/network \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "10.0.0.99",
    "dest_ip": "10.0.0.5",
    "dest_port": 22,
    "event_type": "flow",
    "flow": {
      "bytes_toserver": 150,
      "bytes_toclient": 50,
      "pkts_toserver": 500,
      "pkts_toclient": 10,
      "age": 2
    }
  }')

echo "$RESULT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
alerts   = d.get('alerts', [])
level    = d.get('threat_level', '?')
score    = d.get('threat_score', 0)
critical = d.get('critical_remediation', False)

print('  ─────────────────────────────────────────')
print(f'  Source     : {d.get(\"src_ip\",\"?\")}')
print(f'  Dest       : {d.get(\"dest_ip\",\"?\")}')
print(f'  Niveau     : {level}')
print(f'  Score      : {score}%')
print()

if alerts:
    print('  Alertes détectées :')
    for a in alerts:
        print(f'    🚨 [{a[\"model\"]}] {a[\"type\"]} - {a[\"confidence\"]}% confiance')
else:
    print('  Aucune alerte générée')

print('  ─────────────────────────────────────────')

if alerts:
    print()
    print('  ✅ TEST 3 RÉUSSI : Intrusion détectée')
else:
    print()
    print('  ❌ TEST 3 ÉCHOUÉ : Intrusion non détectée')
"
echo ""
