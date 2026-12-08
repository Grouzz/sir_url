"""Entrées, cache et sorties des collecteurs RDAP et DNS"""
import argparse
import csv
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import tldextract

_EXTRACTEUR = tldextract.TLDExtract(suffix_list_urls=())
FORMAT_DOMAINE = re.compile(
    r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"
)

def maintenant():
    return datetime.now(timezone.utc)

def horodatage():
    return maintenant().strftime("%Y-%m-%dT%H:%M:%SZ")

def age_secondes(date_iso):
    """calcule le nombre de secondes écoulées depuis une date précise"""
    if not date_iso:
        return None
    try:
        date = datetime.fromisoformat(date_iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    return (maintenant() - date).total_seconds()

def age_jours(date_iso):
    secondes = age_secondes(date_iso)
    return None if secondes is None else max(0, int(secondes // 86400))

def refang(texte):
    """hxxps://exemple[.]com -> https://exemple.com"""
    texte = re.sub(r"^hxxp", "http", texte.strip(), flags=re.IGNORECASE)
    return texte.replace("[.]", ".").replace("(.)", ".")

def analyser_entree(entree):
    """nettoie les URL d'entrée pour qu'elle ait toute la meme forme"""
    texte = re.sub(r"^[a-z][a-z0-9+.-]*://", "", refang(entree), flags=re.IGNORECASE)
    hote = re.split(r"[/?#]", texte, maxsplit=1)[0]
    hote = hote.rsplit("@", 1)[-1].split(":", 1)[0].lower().strip(".")
    try:
        hote = hote.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    extrait = _EXTRACTEUR(hote)
    domaine = getattr(extrait, "top_domain_under_public_suffix", None) or extrait.registered_domain
    if domaine and FORMAT_DOMAINE.match(domaine) and FORMAT_DOMAINE.match(hote):
        return hote, domaine
    return None
    
def lire_lignes(chemin, colonne="url_defanged"):
    """renvoie les URL brutes d'un fichier .csv (une colonne) ou texte (une par ligne)"""
    chemin = Path(chemin)
    with open(chemin, newline="", encoding="utf-8-sig") as fichier:
        if chemin.suffix.lower() != ".csv":
            return fichier.read().splitlines()
        lecteur = csv.DictReader(fichier)
        if colonne not in (lecteur.fieldnames or []):
            sys.exit(f"Colonne '{colonne}' absente de {chemin} : {lecteur.fieldnames}")
        return [ligne[colonne] or "" for ligne in lecteur]

def lire_entrees(chemin):
    """lire et traiter le fichier d'entrée (.txt ou .csv) avec analyser_entree"""
    entrees, invalides, vus = [], [], set()
    for ligne in lire_lignes(chemin):
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#"):
            continue
        analyse = analyser_entree(ligne)
        if analyse is None:
            invalides.append(ligne)
        elif analyse[0] not in vus:
            vus.add(analyse[0])
            entrees.append(analyse)
    return entrees, invalides

class Cache:
    """Cache JSON partagé"""

    def __init__(self, chemin):
        self.chemin, self.entrees = Path(chemin), {}
        if self.chemin.exists():
            try:
                self.entrees = json.loads(self.chemin.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                pass

    def lire(self, cle, ttl_secondes):
        entree = self.entrees.get(cle)
        if not isinstance(entree, dict) or "valeur" not in entree:
            return None
        age = age_secondes(entree.get("date"))
        return dict(entree["valeur"]) if age is not None and age < ttl_secondes else None

    def ecrire(self, cle, valeur):
        self.entrees[cle] = {"valeur": valeur, "date": horodatage()}
        self.chemin.write_text(json.dumps(self.entrees, ensure_ascii=False, indent=2),
                               encoding="utf-8")

def ecrire_sorties(resultats, chemin_json, chemin_csv=None):
    Path(chemin_json).write_text(
        json.dumps(resultats, ensure_ascii=False, indent=2), encoding="utf-8")
    if chemin_csv:
        colonnes = list(dict.fromkeys(cle for r in resultats for cle in r))
        with open(chemin_csv, "w", newline="", encoding="utf-8") as fichier:
            ecrivain = csv.DictWriter(fichier, fieldnames=colonnes)
            ecrivain.writeheader()
            for r in resultats:
                ecrivain.writerow(
                    {k: ";".join(v) if isinstance(v, list) else v for k, v in r.items()})

def cli(description, collecteurs):
    """Interface en Ligne de Commande, gére les fichiers"""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("entree", help="fichier texte : une URL ou un domaine par ligne")
    parser.add_argument("--sortie", default="resultats.json", help="fichier JSON de sortie")
    parser.add_argument("--csv", help="écrit aussi un CSV (mêmes colonnes)")
    parser.add_argument("--cache", default="cache.json", help="fichier de cache")
    for collecteur in collecteurs:
        collecteur.options(parser)
    args = parser.parse_args()

    entrees, invalides = lire_entrees(args.entree)
    print(f"{len(entrees)} nom(s) d'hôte à traiter, {len(invalides)} entrée(s) invalide(s)",
          file=sys.stderr)
    cache, fusion = Cache(args.cache), {}
    for collecteur in collecteurs:  # à la suite, dans l'ordre de la liste
        for ligne in collecteur.lancer(entrees, cache, args):
            fusion.setdefault(ligne["hote"], {}).update(ligne)
    for entree in invalides:
        fusion[entree] = {"hote": entree, "erreur": "entrée non reconnue comme domaine",
                          **{c.CLE_ETAT: "domaine_invalide" for c in collecteurs}}

    resultats = list(fusion.values())
    ecrire_sorties(resultats, args.sortie, args.csv)
    for collecteur in collecteurs:
        bilan = Counter(r[collecteur.CLE_ETAT] for r in resultats if collecteur.CLE_ETAT in r)
        print(f"Bilan {collecteur.CLE_ETAT} : {dict(bilan)}", file=sys.stderr)
    print(f"Résultats dans {args.sortie}", file=sys.stderr)
