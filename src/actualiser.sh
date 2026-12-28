#!/usr/bin/env bash
# Récupère les alertes du lab dans Wazuh et met à jour les données locales de CTI Board.
#   bash src/actualiser.sh       # une fois
#   bash src/actualiser.sh 5     # toutes les 5 minutes, jusqu'à Ctrl+C
# Si OKTA_DOMAIN et OKTA_API_TOKEN sont définis, les rôles sont aussi lus dans Okta.
# Rien n'est publié : le résultat va dans docs/data/local.js, ignoré par Git.
set -eu
cd "$(dirname "$0")/.."

# Fichier temporaire lisible par soi seul, supprimé à la sortie quoi qu'il arrive.
alertes=$(mktemp /tmp/alertes-XXXXXX.jsonl)
trap 'rm -f "$alertes"' EXIT

okta=""
if [ -n "${OKTA_DOMAIN:-}" ] && [ -n "${OKTA_API_TOKEN:-}" ]; then okta="--okta"; fi

actualiser() {
  : > "$alertes"
  for p in master worker; do
    kubectl exec -n wazuh "wazuh-manager-$p-0" -c wazuh-manager -- sh -c \
      'cd /var/ossec/logs/alerts; find . -mindepth 2 -name "*.json" -exec cat {} +; find . -name "*.json.gz" -exec zcat {} +' |
      { grep -E '"id":"(100201|100211|100212|100303|100304|100312|100313|100401|100502)"' || true; } >> "$alertes"
  done
  PYTHONDONTWRITEBYTECODE=1 python3 src/build_board.py --alerts "$alertes" $okta
}

if [ -z "${1:-}" ]; then
  actualiser
else
  while true; do
    actualiser || echo "Échec : nouvel essai au prochain tour."
    sleep "$(($1 * 60))"
  done
fi
