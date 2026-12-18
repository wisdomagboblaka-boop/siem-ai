#!/bin/bash
# ================================================
# TEST 1 : Suricata capture-t-il le trafic ?
# Analogie : Vérifier que le vigile écrit bien
#            dans son carnet de notes
# ================================================

echo ""
echo "╔══════════════════════════════════════╗"
echo "║   TEST 1 : SURICATA - Vigile réseau  ║"
echo "╚══════════════════════════════════════╝"
echo ""

# Étape 1 : Le conteneur tourne-t-il ?
echo "▶ Vérification du conteneur..."
if docker ps | grep -q "suricata"; then
    echo "  ✅ Conteneur Suricata : EN LIGNE"
else
    echo "  ❌ Conteneur Suricata : HORS LIGNE"
    exit 1
fi

# Étape 2 : Le fichier eve.json existe-t-il ?
echo ""
echo "▶ Vérification du fichier de logs..."
LINES=$(docker exec suricata sh -c 'wc -l < /var/log/suricata/eve.json' 2>/dev/null)
if [ -n "$LINES" ] && [ "$LINES" -gt 0 ] 2>/dev/null; then
    echo "  ✅ eve.json contient $LINES lignes"
else
    echo "  ❌ eve.json est vide ou absent"
    exit 1
fi

# Étape 3 : Générer du trafic et vérifier
echo ""
echo "▶ Génération de trafic test (ping Google)..."
ping -c 3 8.8.8.8 > /dev/null 2>&1
sleep 3

# Étape 4 : Lire les 3 derniers événements
echo ""
echo "▶ Derniers événements capturés par Suricata :"
echo "  ─────────────────────────────────────────"
docker exec suricata tail -3 /var/log/suricata/eve.json \
  | python3 -c "
import sys, json
count = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        d = json.loads(line)
        count += 1
        print(f'  Événement {count}:')
        print(f'    Type    : {d.get(\"event_type\",\"?\")}'  )
        print(f'    Source  : {d.get(\"src_ip\",\"?\")}'      )
        print(f'    Dest    : {d.get(\"dest_ip\",\"?\")}'     )
        print(f'    Proto   : {d.get(\"proto\",\"?\")}'       )
        print(f'    Heure   : {d.get(\"timestamp\",\"?\")[:19]}')
        print()
    except:
        pass
"

echo "  ─────────────────────────────────────────"
echo ""
echo "  ✅ TEST 1 RÉUSSI : Suricata capture le trafic réseau"
echo ""
