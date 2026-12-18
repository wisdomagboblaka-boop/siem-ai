#!/bin/bash
# État des conteneurs SIEM-AI. Usage : ./status.sh
cd "$(dirname "$0")"
docker compose ps
