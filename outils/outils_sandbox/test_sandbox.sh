#!/usr/bin/env bash
# test_sandbox.sh - Verifie le filtrage reseau de la sandbox SIR (issue T4)
#
# A lancer dans la VM, apres setup_sandbox.sh (sans sudo) :
#   bash test_sandbox.sh
#
# Chaque test lance un conteneur jetable (--rm) qui essaie une connexion.
# Code curl : 0 = connexion reussie, 28 = delai depasse (paquet bloque par le pare-feu),
#             7 = connexion refusee (la cible a ete atteinte), 6 = nom introuvable.

IMG=curlimages/curl:latest

test_cible() {
  local attendu=$1 description=$2 url=$3
  docker run --rm "$IMG" -s -o /dev/null -m 6 "$url" >/dev/null 2>&1
  local code=$?
  local obtenu
  if [[ $code -eq 0 ]]; then obtenu="autorise"; else obtenu="bloque"; fi
  local verdict="OK"
  [[ $obtenu != "$attendu" ]] && verdict="PROBLEME"
  printf "| %-38s | %-8s | %-8s | %4s | %-8s |\n" "$description" "$attendu" "$obtenu" "$code" "$verdict"
}

echo "Test de filtrage - $(date '+%Y-%m-%d %H:%M') - $(hostname)"
echo
echo "| Test                                   | Attendu  | Obtenu   | Code | Verdict  |"
echo "|----------------------------------------|----------|----------|------|----------|"
test_cible autorise "Site web en HTTPS (example.com)"       "https://example.com"
test_cible autorise "Site web en HTTP (example.com)"        "http://example.com"
test_cible bloque   "Machine hote via NAT (10.0.2.2)"       "http://10.0.2.2"
test_cible bloque   "Reseau local type box (192.168.1.1)"   "http://192.168.1.1"
test_cible bloque   "Reseau local type INSA (10.0.0.1)"     "http://10.0.0.1"
test_cible bloque   "Adresse de metadonnees (169.254.169.254)" "http://169.254.169.254"
test_cible bloque   "La VM elle-meme en HTTP (172.17.0.1)"  "http://172.17.0.1"
echo
echo "Un code 28 sur une ligne 'bloque' confirme que c'est le pare-feu qui a bloque."
echo "Un code 7 voudrait dire que la cible a ete atteinte : a signaler."
