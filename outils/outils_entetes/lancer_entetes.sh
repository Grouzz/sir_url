#!/usr/bin/env bash
# Métriques d'en-têtes HTTP (tâche #21) dans la VM d'analyse.
# A lancer DANS LA VM, depuis une copie du dépôt (git clone https://github.com/Grouzz/sir_url.git) :
#   bash outils/outils_entetes/lancer_entetes.sh MODE
#     test        jeu artificiel avec le serveur de test, sans Internet : attendu 30/30 lignes conformes
#     legit       collecteur sur data/50_legitimes_v0.csv
#     phishing    collecteur sur data/50_phishing_urls.csv
#     resultats   vérifie le format et affiche le taux de déclenchement de chaque métrique
#     voir ID     détail des métriques d'une URL, ex. : voir L012
# Les résultats sont écrits dans ~/resultats. Le collecteur tourne dans un conteneur jetable.
set -euo pipefail

DEPOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SORTIE="${SORTIE:-$HOME/resultats}"
IMAGE="python:3-slim"
mkdir -p "$SORTIE"

OPTS=(--rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges
      --user "$(id -u):$(id -g)" --memory 512m --pids-limit 256
      -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONWARNINGS=ignore -v "$DEPOT:/depot:ro" -v "$SORTIE:/sortie")
COLLECTEUR=/depot/outils/outils_entetes/collecteur_entetes.py

reel() {  # $1 = fichier du jeu, $2 = fichier de sortie
  docker run "${OPTS[@]}" "$IMAGE" sh -c "pip install -q --no-cache-dir --target /tmp/libs tldextract 2>/dev/null; \
    PYTHONPATH=/tmp/libs python $COLLECTEUR --csv /depot/data/$1 --sortie /sortie/$2 --i-am-in-vm"
}

case "${1:-}" in
  test)
    # --network none : le conteneur n'a aucun accès au réseau, seul le serveur de test local répond
    docker run "${OPTS[@]}" --network none "$IMAGE" sh -c \
      "python /depot/outils/outils_entetes/serveur_test_entetes.py >/dev/null 2>&1 & sleep 1; \
       python $COLLECTEUR --csv /depot/data/artificiel/entetes/entetes.csv --serveur-test --verifier \
              --sortie /sortie/res_entetes_artificiel.csv" ;;
  legit)
    reel 50_legitimes_v0.csv res_entetes_legit.csv ;;
  phishing)
    reel 50_phishing_urls.csv res_entetes_phishing.csv ;;
  resultats)
    FICHIERS=(); JEUX=()
    for j in legit:50_legitimes_v0 phishing:50_phishing_urls; do
      f="$SORTIE/res_entetes_${j%%:*}.csv"
      [ -f "$f" ] && FICHIERS+=("$f") && JEUX+=("$DEPOT/data/${j##*:}.csv")
    done
    [ "${#FICHIERS[@]}" -gt 0 ] || { echo "aucun résultat dans $SORTIE : lancer d'abord legit ou phishing"; exit 1; }
    cd "$DEPOT/outils"
    python3 format_commun.py verifier "${FICHIERS[@]}"
    python3 format_commun.py fusionner "${FICHIERS[@]}" --sortie "$SORTIE/entetes_tout.csv"
    python3 format_commun.py evaluer "$SORTIE/entetes_tout.csv" "${JEUX[@]}" ;;
  voir)
    id="${2:?donner un identifiant, par exemple L012}"
    python3 - "$id" "$SORTIE"/res_entetes_*.csv <<'PY'
import csv, sys
for f in sys.argv[2:]:
    for r in csv.DictReader(open(f, encoding="utf-8")):
        if r["id"] == sys.argv[1]:
            print(r["url_defanged"], "| code final", r.get("code_final"), "|", r.get("erreur", ""))
            print("chaîne :", r.get("chaine_redirections", ""))
            for k in (c for c in r if c[0] == "H" and c[1:].isdigit()):
                print(f"  {k:<4}{r[k]:<3}{r[k + '_valeur'][:30]:<31}{r[k + '_detail'][:70]}")
PY
    ;;
  *)
    sed -n '2,10p' "${BASH_SOURCE[0]}" ;;
esac
