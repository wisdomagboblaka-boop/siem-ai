#!/bin/bash
# ================================================
# LANCER TOUS LES TESTS D'UN COUP
# ================================================

TESTS_DIR="$(dirname "$0")"
PASS=0
FAIL=0

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║     SUITE COMPLÈTE DE TESTS - SIEM-AI    ║"
echo "╚══════════════════════════════════════════╝"
echo ""
echo "  Démarrage : $(date '+%d/%m/%Y %H:%M:%S')"
echo ""

run_test() {
    local name="$1"
    local file="$2"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    bash "$TESTS_DIR/$file"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
}

run_test "Suricata"     "test_suricata.sh"
run_test "Phishing"     "test_phishing.sh"
run_test "Intrusion"    "test_intrusion.sh"
run_test "Exfiltration" "test_exfiltration.sh"

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║           FIN DES TESTS SIEM-AI          ║"
echo "╚══════════════════════════════════════════╝"
echo ""
echo "  Fin : $(date '+%d/%m/%Y %H:%M:%S')"
echo ""
echo "  🤖 API IA          : http://${HOST_IP:-127.0.0.1}:5000/health"
echo ""
