"""Construit la liste des domaines .fr / gouv.fr populaires en France à partir du classement Chrome (CrUX).

Source : https://github.com/zakird/crux-top-lists (fichier data/country/fr/AAAAMM.csv.gz),
origines les plus visitées par les utilisateurs de Chrome en France, classées par tranche
(1 000, 5 000, 10 000, ...). Le fichier se télécharge sans compte.

Utilisation :
    pip install tldextract
    python construire_reference.py 202611.csv.gz ../data/reference/populaires_fr_crux_202611.csv --rang-max 5000
"""
import argparse
import csv
import gzip

import tldextract

EXTRACTEUR = tldextract.TLDExtract(suffix_list_urls=())   # liste des suffixes intégrée, pas de réseau
SUFFIXES_GARDES = {"fr", "gouv.fr"}
# Sites pour adultes retirés de la liste (sans intérêt comme cibles d'hameçonnage, et dépôt public)
MOTS_EXCLUS = ("porn", "sex", "xxx", "xhamster", "tube8", "drague", "gay", "rencontre", "escort", "nu-")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("crux_gz")
    p.add_argument("sortie")
    p.add_argument("--rang-max", type=int, default=5000)
    a = p.parse_args()

    meilleurs = {}   # domaine -> plus petite tranche de rang
    with gzip.open(a.crux_gz, "rt", encoding="utf-8") as f:
        for ligne in csv.DictReader(f):
            rang = int(ligne["rank"])
            if rang > a.rang_max:
                continue
            hote = ligne["origin"].split("://", 1)[-1].split(":", 1)[0].lower()
            e = EXTRACTEUR(hote)
            domaine = e.top_domain_under_public_suffix
            if not domaine or e.suffix not in SUFFIXES_GARDES:
                continue
            if any(m in domaine for m in MOTS_EXCLUS):
                continue
            meilleurs[domaine] = min(rang, meilleurs.get(domaine, rang))

    with open(a.sortie, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domaine", "nom", "suffixe", "tranche_crux"])
        for domaine, rang in sorted(meilleurs.items(), key=lambda x: (x[1], x[0])):
            e = EXTRACTEUR(domaine)
            w.writerow([domaine, e.domain, e.suffix, rang])
    print(f"{len(meilleurs)} domaines écrits dans {a.sortie}")


if __name__ == "__main__":
    main()
