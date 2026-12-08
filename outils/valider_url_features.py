"""Validation des métriques U1 à U11 (issue #18).

Pour chaque métrique : part des URL de phishing et part des URL légitimes qui la déclenchent.

Utilisation :
    python valider_url_features.py ../data/50_phishing_urls.csv ../data/50_legitimes_provisoire.csv
    # options : --phishing-large phishing-links-ACTIVE.txt  (échantillon élargi, Phishing.Database)
    #           --crux 202611.csv.gz                        (faux positifs sur des domaines .fr populaires)
Aucune URL n'est chargée : seule la chaîne est analysée.
"""
import argparse
import csv
import gzip
import random
import statistics

import tldextract
from url_features import INDICATEURS, analyser

LIBELLES = {
    "U1_domaine_officiel": "U1 domaine officiel d'une marque de la liste (confiance)",
    "U1_domaine_populaire_fr": "U1 domaine .fr très visité en France (confiance)",
    "U1_hebergement_partage": "U1 hébergement partagé d'une marque (sites.google.com…)",
    "U6_idn": "U6 nom internationalisé (IDN), seul",
    "U2_ip": "U2 IP à la place du nom",
    "U3_arobase": "U3 @ dans l'hôte",
    "U4_marque_hors_domaine": "U4 marque hors du domaine officiel",
    "U5_typosquatting": "U5 typosquatting (1-2 fautes)",
    "U6_homoglyphe_punycode": "U6 marque imitée par homoglyphes",
    "U7_mots_sensibles": "U7 mots sensibles",
    "U8_raccourcisseur": "U8 raccourcisseur",
    "U9_declenche": "U9 tirets (2+), chiffres (3+) ou http dans le nom",
    "U10_tld_a_risque": "U10 extension à risque",
    "U11_declenche": "U11 URL longue, profonde ou très découpée",
}


def taux(resultats, cle):
    n = len(resultats)
    k = sum(1 for r in resultats if r[cle])
    return k, n, (100 * k / n if n else 0.0)


def lire(chemin, colonne="url_defanged"):
    return [analyser(l[colonne]) for l in csv.DictReader(open(chemin, encoding="utf-8"))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phishing")
    ap.add_argument("legitimes")
    ap.add_argument("--phishing-large")
    ap.add_argument("--n-large", type=int, default=5000)
    ap.add_argument("--crux")
    ap.add_argument("--detail", help="CSV de sortie avec toutes les métriques par URL")
    a = ap.parse_args()

    ph, lg = lire(a.phishing), lire(a.legitimes)
    print(f"## Jeu v0 : {len(ph)} URL de phishing, {len(lg)} URL légitimes\n")
    print("| Métrique | Phishing | Légitimes |")
    print("|---|---|---|")
    for cle in INDICATEURS:
        kp, np_, tp = taux(ph, cle)
        kl, nl, tl = taux(lg, cle)
        print(f"| {LIBELLES[cle]} | {kp}/{np_} ({tp:.0f} %) | {kl}/{nl} ({tl:.0f} %) |")
    # au moins un signal d'usurpation (U4, U5 ou U6)
    usurp = lambda r: r["U4_marque_hors_domaine"] or r["U5_typosquatting"] or r["U6_homoglyphe_punycode"]
    print(f"| U4 ou U5 ou U6 (usurpation) | {sum(map(usurp, ph))}/{len(ph)} | {sum(map(usurp, lg))}/{len(lg)} |")

    print("\nMédianes (phishing / légitimes) :")
    for cle in ["U11_longueur", "U11_sous_domaines", "U11_profondeur", "U11_encodage_pct", "U11_entropie_nom"]:
        print(f"- {cle} : {statistics.median(r[cle] for r in ph)} / {statistics.median(r[cle] for r in lg)}")

    print("\nURL de phishing sans aucun signal d'usurpation :")
    for r in ph:
        if not usurp(r):
            print(f"- {r['url']}")
    print("\nURL légitimes qui déclenchent U4, U5, U6, U9 ou U10 :")
    for r in lg:
        hits = [c for c in ("U4_marque_hors_domaine", "U5_typosquatting", "U6_homoglyphe_punycode",
                            "U9_declenche", "U10_tld_a_risque") if r[c]]
        if hits:
            det = r["U4_detail"] or r["U5_detail"] or r["U6_detail"]
            print(f"- {r['url']} : {', '.join(hits)} {det}")

    if a.detail:
        with open(a.detail, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["classe"] + list(ph[0].keys()))
            w.writeheader()
            w.writerows([{"classe": "phishing", **r} for r in ph] + [{"classe": "legitime", **r} for r in lg])

    if a.phishing_large:
        urls = [l.strip() for l in open(a.phishing_large, encoding="utf-8", errors="ignore")
                if l.strip().lower().startswith("http")]
        random.seed(18)
        ech = [analyser(u) for u in random.sample(urls, min(a.n_large, len(urls)))]
        print(f"\n## Échantillon élargi : {len(ech)} URL de phishing tirées au hasard (Phishing.Database)\n")
        print("| Métrique | Phishing |")
        print("|---|---|")
        for cle in INDICATEURS:
            k, n, t = taux(ech, cle)
            print(f"| {LIBELLES[cle]} | {k}/{n} ({t:.1f} %) |")
        print(f"| U4 ou U5 ou U6 (usurpation) | {sum(map(usurp, ech))}/{len(ech)} ({100*sum(map(usurp, ech))/len(ech):.1f} %) |")

    if a.crux:
        ex = tldextract.TLDExtract(suffix_list_urls=())
        doms = set()
        with gzip.open(a.crux, "rt", encoding="utf-8") as f:
            for l in csv.DictReader(f):
                if 5000 < int(l["rank"]) <= 100000:
                    h = l["origin"].split("://", 1)[-1].split(":", 1)[0]
                    e = ex(h)
                    if e.suffix in ("fr", "gouv.fr"):
                        doms.add(e.top_domain_under_public_suffix)
        random.seed(18)
        ech = [analyser(f"https://{d}/") for d in random.sample(sorted(doms), min(3000, len(doms)))]
        print(f"\n## Faux positifs sur {len(ech)} domaines .fr populaires hors liste (CrUX France, rangs 5 000 à 100 000)\n")
        print("| Métrique | Domaines légitimes signalés |")
        print("|---|---|")
        for cle in ("U4_marque_hors_domaine", "U5_typosquatting", "U6_homoglyphe_punycode", "U9_declenche"):
            k, n, t = taux(ech, cle)
            print(f"| {LIBELLES[cle]} | {k}/{n} ({t:.1f} %) |")
        print("\nExemples :")
        for cle, det in (("U4_marque_hors_domaine", "U4_detail"), ("U5_typosquatting", "U5_detail")):
            ex_ = [f"{r['U1_domaine_reel']} ({r[det]})" for r in ech if r[cle]][:12]
            print(f"- {cle} : {', '.join(ex_)}")


if __name__ == "__main__":
    main()
