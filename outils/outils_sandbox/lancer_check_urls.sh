#!/usr/bin/env bash
# lancer_check_urls.sh - Lance check_urls_up.py dans un conteneur jetable de la sandbox
#
# A lancer DANS LA VM, dans le dossier qui contient check_urls_up.py :
#   bash lancer_check_urls.sh web                         interface web (port 8765)
#   bash lancer_check_urls.sh urls.csv                    mode terminal
#   bash lancer_check_urls.sh urls.csv -o resultats.csv   mode terminal + CSV de sortie
#
# Le conteneur est detruit a la fin (--rm) et son trafic passe par le pare-feu
# de la sandbox (installe par setup_sandbox.sh).
# Mode web : l'interface s'ouvre depuis le navigateur de l'ordinateur hote, a l'adresse
# affichee (http://127.0.0.1:8765/?t=...), grace a la redirection de port VirtualBox
# decrite dans docs/sandbox/installation_vm.md.

set -euo pipefail

DIR=$(pwd)
if [[ ! -f "$DIR/check_urls_up.py" ]]; then
  echo "check_urls_up.py introuvable dans $DIR"
  echo "Telecharge-le d'abord : curl -fsSLO \$U/check_urls_up.py"
  exit 1
fi
if [[ $# -lt 1 ]]; then
  echo "Usage : bash lancer_check_urls.sh web  |  bash lancer_check_urls.sh urls.csv [-o resultats.csv]"
  exit 1
fi

IMG=python:3-slim
OPTS=(--rm -it
      --read-only --tmpfs /tmp
      --cap-drop ALL --security-opt no-new-privileges
      --user "$(id -u):$(id -g)"
      --memory 1g --pids-limit 256
      -v "$DIR":/data -w /data)

if [[ "$1" == "web" ]]; then
  docker run "${OPTS[@]}" --name check-urls-web -p 8765:8765 "$IMG" \
    python3 check_urls_up.py --web --host 0.0.0.0 --port 8765 --i-am-in-vm
else
  docker run "${OPTS[@]}" "$IMG" \
    python3 check_urls_up.py "$@" --i-am-in-vm
fi
