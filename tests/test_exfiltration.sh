#!/bin/bash
# ================================================
# TEST 4 : L'IA détecte-t-elle l'exfiltration ?
# Analogie : Simuler quelqu'un qui sort du bureau
#            avec 9,5 millions d'octets de données
# ================================================

echo ""
echo "╔══════════════════════════════════════╗"
echo "║  TEST 4 : EXFILTRATION - Random Forest║"
echo "╚══════════════════════════════════════╝"
echo ""

echo "▶ Simulation d'une exfiltration de données..."
echo "  → 9.5 MB envoyés vers IP externe suspecte"
echo "  → Port 4444 (port non standard)"
echo ""

RESULT=$(curl -s -X POST http://localhost:5000/analyze/network \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "10.0.0.5",
    "dest_ip": "185.220.101.5",
    "dest_port": 4444,
    "event_type": "flow",
    "flow": {
      "bytes_toserver": 9500000,
      "bytes_toclient": 100,
      "pkts_toserver": 8000,
      "pkts_toclient": 2,
      "age": 30
    }
  }')

echo "$RESULT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
alerts   = d.get('alerts', [])
level    = d.get('threat_level', '?')
score    = d.get('threat_score', 0)
critical = d.get('critical_remediation', False)
features = d.get('features', {})

print('  ─────────────────────────────────────────')
print(f'  Source       : {d.get(\"src_ip\",\"?\")}')
print(f'  Destination  : {d.get(\"dest_ip\",\"?\")}')
print(f'  Port         : {features.get(\"dest_port\",\"?\")}')
print(f'  Données env. : {features.get(\"bytes_sent\",0):,.0f} octets')
print(f'  Niveau       : {level}')
print(f'  Score        : {score}%')
print(f'  Critique     : {\"OUI\" if critical else \"NON\"}')
print()

if alerts:
    print('  Alertes détectées :')
    for a in alerts:
        print(f'    🚨 [{a[\"model\"]}] {a[\"type\"]} - {a[\"confidence\"]}%')
else:
    print('  Aucune alerte générée')

print('  ─────────────────────────────────────────')

if any(a['type'] == 'EXFILTRATION' for a in alerts):
    print()
    print('  ✅ TEST 4 RÉUSSI : Exfiltration détectée')
else:
    print()
    print('  ❌ TEST 4 ÉCHOUÉ : Exfiltration non détectée')
"
echo ""
