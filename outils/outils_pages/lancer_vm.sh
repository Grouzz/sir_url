#!/usr/bin/env bash
# Lancement des analyses de pages (tâche #22) dans la VM d'analyse.
# Usage : bash lancer_vm.sh MODE
#   filtrage    test du pare-feu de la sandbox
#   en-ligne    pages de phishing encore en ligne (check_urls_up.py)
#   artificiel  jeu artificiel : attendu 64/64 pages conformes
#   phishing    page_features.py sur les 50 URL de phishing
#   legit       page_features.py sur les 50 URL légitimes
#   resultats   taux par métrique (evaluer) et état de la collecte
#   voir ID     détail d'une ligne et début de son code source (texte seul), ex. : voir P003
# Les résultats sont écrits dans ~/resultats. Le script d'analyse tourne dans un conteneur jetable.
set -euo pipefail

DEPOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SORTIE="${SORTIE:-$HOME/resultats}"
IMAGE="python:3.12-slim"
mkdir -p "$SORTIE"

analyse() {
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges --memory 512m \
    -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "$DEPOT:/depot:ro" -v "$SORTIE:/sortie" "$IMAGE" \
    sh -c "pip install -q --no-cache-dir --target /tmp/libs beautifulsoup4 requests tldextract \
           && PYTHONPATH=/tmp/libs python /depot/outils/outils_pages/page_features.py $1"
}

case "${1:-}" in
  filtrage)
    bash "$DEPOT/outils/test_sandbox.sh" ;;
  en-ligne)
    python3 "$DEPOT/outils/check_urls_up.py" "$DEPOT/data/50_phishing_urls.csv" --i-am-in-vm -o "$SORTIE/en_ligne.csv" ;;
  artificiel)
    analyse "--csv /depot/data/artificiel/pages/liam.csv --verifier" ;;
  phishing)
    analyse "--csv /depot/data/50_phishing_urls.csv --sortie /sortie/res_phishing.csv --i-am-in-vm" ;;
  legit)
    analyse "--csv /depot/data/50_legitimes_provisoire.csv --sortie /sortie/res_legit.csv --i-am-in-vm" ;;
  resultats)
    cd "$DEPOT/outils"
    python3 format_commun.py verifier "$SORTIE/res_phishing.csv" "$SORTIE/res_legit.csv"
    python3 format_commun.py fusionner "$SORTIE/res_phishing.csv" "$SORTIE/res_legit.csv" --sortie "$SORTIE/tout.csv"
    python3 format_commun.py evaluer "$SORTIE/tout.csv" ../data/50_phishing_urls.csv ../data/50_legitimes_provisoire.csv
    echo
    python3 - "$SORTIE/res_phishing.csv" "$SORTIE/res_legit.csv" <<'PY'
import collections, csv, sys
for f in sys.argv[1:]:
    comptes = collections.Counter(r["collecte"] for r in csv.DictReader(open(f, encoding="utf-8")))
    print(f.split("/")[-1], dict(comptes))
PY
    ;;
  voir)
    id="${2:?donner un identifiant, par exemple P003}"
    url="$(python3 - "$id" "$DEPOT/data/50_phishing_urls.csv" "$DEPOT/data/50_legitimes_provisoire.csv" <<'PY'
import csv, sys
for f in sys.argv[2:]:
    for r in csv.DictReader(open(f, encoding="utf-8-sig")):
        if r["id"] == sys.argv[1]:
            print(r["url_defanged"].replace("hxxp", "http").replace("[.]", "."))
PY
)"
    [ -n "$url" ] || { echo "identifiant inconnu : $id"; exit 1; }
    echo "== métriques de $id"
    python3 - "$id" "$SORTIE/tout.csv" <<'PY'
import csv, sys
for r in csv.DictReader(open(sys.argv[2], encoding="utf-8")):
    if r["id"] == sys.argv[1]:
        print("collecte :", r.get("collecte"), r.get("erreur", ""))
        for k in (c for c in r if c[0] == "P" and c[1:].isdigit()):
            print(f"  {k:<4}{r[k]:<3}{r[k + '_detail']}")
PY
    echo "== début du code source (texte seul)"
    { docker run --rm curlimages/curl -s -m 10 -L --max-filesize 200000 "$url" | head -c 4000 | cat -v; } || true
    echo ;;
  *)
    sed -n '2,11p' "${BASH_SOURCE[0]}" ;;
esac
