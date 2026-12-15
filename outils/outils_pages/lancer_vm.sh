#!/usr/bin/env bash
# Lancement des analyses de pages (tâche #22) dans la VM d'analyse.
# Usage : bash lancer_vm.sh MODE
#   filtrage         test du pare-feu de la sandbox
#   en-ligne         pages de phishing encore en ligne (check_urls_up.py)
#   artificiel       jeu artificiel : attendu 67/67 pages conformes
#   phishing         page_features.py sur les 50 URL de phishing
#   legit            page_features.py sur les 50 URL légitimes
#   resultats        taux par métrique (evaluer) et état de la collecte, sur les résultats disponibles
#   declenches MET   pages qui déclenchent une métrique, ex. : declenches P5
#   voir ID          détail d'une page et début de son code source (texte seul), ex. : voir L012
# Les résultats sont écrits dans ~/resultats. Le script d'analyse tourne dans un conteneur jetable.
set -euo pipefail

DEPOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SORTIE="${SORTIE:-$HOME/resultats}"
IMAGE="python:3.12-slim"
mkdir -p "$SORTIE"

RESULTATS=()
JEUX=()
for jeu in phishing:50_phishing_urls legit:50_legitimes_provisoire; do
  fichier="$SORTIE/res_${jeu%%:*}.csv"
  if [ -f "$fichier" ]; then
    RESULTATS+=("$fichier")
    JEUX+=("$DEPOT/data/${jeu##*:}.csv")
  fi
done

analyse() {
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges --memory 512m \
    -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "$DEPOT:/depot:ro" -v "$SORTIE:/sortie" "$IMAGE" \
    sh -c "pip install -q --no-cache-dir --target /tmp/libs beautifulsoup4 requests tldextract \
           && PYTHONPATH=/tmp/libs python /depot/outils/outils_pages/page_features.py $1"
}

exiger_resultats() {
  [ "${#RESULTATS[@]}" -gt 0 ] || { echo "aucun résultat dans $SORTIE : lancer d'abord legit ou phishing"; exit 1; }
}

case "${1:-}" in
  filtrage)
    bash "$DEPOT/outils/outils_sandbox/test_sandbox.sh" ;;
  en-ligne)
    python3 "$DEPOT/outils/check_urls_up.py" "$DEPOT/data/50_phishing_urls.csv" --i-am-in-vm -o "$SORTIE/en_ligne.csv" ;;
  artificiel)
    analyse "--csv /depot/data/artificiel/pages/liam.csv --verifier" ;;
  phishing)
    analyse "--csv /depot/data/50_phishing_urls.csv --sortie /sortie/res_phishing.csv --i-am-in-vm" ;;
  legit)
    analyse "--csv /depot/data/50_legitimes_provisoire.csv --sortie /sortie/res_legit.csv --i-am-in-vm" ;;
  resultats)
    exiger_resultats
    cd "$DEPOT/outils"
    python3 format_commun.py verifier "${RESULTATS[@]}"
    python3 format_commun.py fusionner "${RESULTATS[@]}" --sortie "$SORTIE/tout.csv"
    python3 format_commun.py evaluer "$SORTIE/tout.csv" "${JEUX[@]}"
    echo
    python3 - "${RESULTATS[@]}" <<'PY'
import collections, csv, sys
for f in sys.argv[1:]:
    comptes = collections.Counter(r["collecte"] for r in csv.DictReader(open(f, encoding="utf-8")))
    print(f.split("/")[-1], dict(comptes))
PY
    ;;
  declenches)
    exiger_resultats
    metrique="${2:?donner une métrique, par exemple P5}"
    python3 - "$metrique" "${RESULTATS[@]}" <<'PY'
import csv, sys
metrique = sys.argv[1]
for f in sys.argv[2:]:
    for r in csv.DictReader(open(f, encoding="utf-8")):
        if metrique not in r:
            sys.exit(f"métrique inconnue : {metrique}")
        if r[metrique] == "1":
            print(f"{r['id']:<6}{r['url_defanged']}\n      {r[metrique + '_detail']}")
PY
    ;;
  voir)
    exiger_resultats
    id="${2:?donner un identifiant, par exemple L012}"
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
    python3 - "$id" "${RESULTATS[@]}" <<'PY'
import csv, sys
for f in sys.argv[2:]:
    for r in csv.DictReader(open(f, encoding="utf-8")):
        if r["id"] == sys.argv[1]:
            print("collecte :", r.get("collecte"), r.get("erreur", ""))
            for k in (c for c in r if c[0] == "P" and c[1:].isdigit()):
                print(f"  {k:<4}{r[k]:<3}{r[k + '_detail']}")
PY
    echo "== début du code source (texte seul)"
    { docker run --rm curlimages/curl -s -m 10 -L --max-filesize 200000 "$url" | head -c 4000 | cat -v; } || true
    echo ;;
  *)
    sed -n '2,13p' "${BASH_SOURCE[0]}" ;;
esac
