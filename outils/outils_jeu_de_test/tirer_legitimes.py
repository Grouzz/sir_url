#!/usr/bin/env python3
"""
tirer_legitimes.py - Tire au hasard les URL legitimes du jeu de test v0 (#11).

Source : liste CrUX France (https://github.com/zakird/crux-top-lists,
fichier data/country/fr/AAAAMM.csv.gz). Les rangs CrUX sont des tranches
(1000, 5000, 10000, 50000, 100000...) : "rangs 5 000 a 100 000" = tranches
10000, 50000 et 100000.

Regles appliquees (feuille de route phase 2, #11) :
  - tirage aleatoire, graine fixee (reproductible) ;
  - hors liste de reference (domaines officiels de cibles_prioritaires.csv) ;
  - au plus 1 URL par domaine enregistre ;
  - sites pour adultes et jeux d'argent ecartes (mots-cles dans le nom d'hote) ;
  - controle : au moins 10 URL hors .fr dans le jeu principal.

Ce que le script ne fait PAS (a faire a la main, dans la VM) :
  - trouver la page de connexion quand elle existe (type_page) ;
  - verifier que le site repond (statut_en_ligne, date_verification) ;
  - controler l'etiquette (label_verifie_par), remplir categorie et marque_ciblee.

Usage :
  python3 tirer_legitimes.py 202611.csv.gz ../data/reference/cibles_prioritaires.csv \
      --sortie ../data/50_legitimes_v0.csv --reserve ../data/legitimes_reserve.csv
"""
import argparse
import csv
import fnmatch
import gzip
import random
import re
from datetime import date
from urllib.parse import urlsplit

import tldextract

EXTRACTEUR = tldextract.TLDExtract(suffix_list_urls=())   # liste integree, pas de reseau

EXCLUS = re.compile(r"porn|xxx|sex|hentai|fap|escort|erot|nsfw|milf|nude|casino|poker|betting")

COLONNES = ["id", "url_defanged", "label", "categorie", "marque_ciblee", "source",
            "date_collecte", "fiabilite_label", "technique_ou_remarque",
            "mode_selection", "type_page", "statut_en_ligne", "date_verification",
            "label_verifie_par", "https"]


def defang(url):
    p = urlsplit(url)
    hote = p.hostname
    url = url.replace(p.scheme + "://", p.scheme.replace("http", "hxxp") + "://", 1)
    return url.replace(hote, hote.replace(".", "[.]"), 1)


def domaines_officiels(chemin):
    motifs = []
    with open(chemin, encoding="utf-8") as f:
        for ligne in csv.DictReader(f):
            motifs += [d.strip().lower() for d in ligne["domaines_officiels"].split(";") if d.strip()]
    return motifs


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("crux_gz")
    p.add_argument("cibles_csv")
    p.add_argument("--sortie", required=True)
    p.add_argument("--reserve", required=True)
    p.add_argument("-n", type=int, default=50)
    p.add_argument("--nb-reserve", type=int, default=30)
    p.add_argument("--seed", type=int, default=20261215)
    p.add_argument("--rang-min", type=int, default=5000, help="rang exclu")
    p.add_argument("--rang-max", type=int, default=100000, help="rang inclus")
    a = p.parse_args()

    officiels = domaines_officiels(a.cibles_csv)
    mois = re.search(r"(\d{6})", a.crux_gz)
    mois = mois.group(1) if mois else "?"

    candidats = []
    with gzip.open(a.crux_gz, "rt", encoding="utf-8") as f:
        for ligne in csv.DictReader(f):
            rang = int(ligne["rank"])
            if not (a.rang_min < rang <= a.rang_max):
                continue
            origine = ligne["origin"].strip()
            hote = (urlsplit(origine).hostname or "").lower()
            e = EXTRACTEUR(hote)
            if not e.suffix or not e.domain:          # IP ou nom invalide
                continue
            domaine = e.top_domain_under_public_suffix
            if any(fnmatch.fnmatch(domaine, m) or fnmatch.fnmatch(hote, m) for m in officiels):
                continue
            if EXCLUS.search(hote):
                continue
            candidats.append((origine, rang, domaine, e.suffix))

    candidats.sort()                       # ordre stable avant le melange
    random.Random(a.seed).shuffle(candidats)

    choisis, vus = [], set()
    for c in candidats:
        if c[2] in vus:
            continue
        vus.add(c[2])
        choisis.append(c)
        if len(choisis) == a.n + a.nb_reserve:
            break

    principal, reserve = choisis[:a.n], choisis[a.n:]
    hors_fr = sum(1 for c in principal if c[3] not in ("fr", "gouv.fr"))
    print(f"{len(candidats)} origines eligibles (rangs {a.rang_min + 1} a {a.rang_max}, CrUX {mois})")
    print(f"Jeu principal : {len(principal)} URL dont {hors_fr} hors .fr (minimum demande : 10)")

    aujourdhui = date.today().isoformat()

    def ecrire(chemin, lignes, prefixe):
        with open(chemin, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(COLONNES)
            for i, (origine, rang, domaine, suffixe) in enumerate(lignes, 1):
                w.writerow([f"{prefixe}{i:03d}", defang(origine + "/"), "legitime", "", "",
                            f"CrUX France {mois} (tranche {rang})", aujourdhui,
                            "non vérifié (tirage aléatoire) ; disponibilité non testée",
                            f"tirage aléatoire, graine {a.seed}",
                            "aleatoire", "accueil", "", "", "",
                            "oui" if origine.startswith("https://") else "non"])

    ecrire(a.sortie, principal, "L")
    ecrire(a.reserve, reserve, "R")
    print(f"Ecrit : {a.sortie} ({len(principal)}) et {a.reserve} ({len(reserve)})")


if __name__ == "__main__":
    main()
