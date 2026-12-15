
import argparse
import base64
import csv
import gzip
import io
import os
import random
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
import requests
import tldextract

UA = {"User-Agent": "projet-sir-etudiant/1.0 (recherche, analyse passive)"}
SOURCES = {
    "OpenPhish": "https://openphish.com/feed.txt",
    "PhishTank": "https://data.phishtank.com/data/online-valid.csv.gz",
    "Phishing.Database": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
}
SECOURS = {"Phishing.Database": "https://phish.co.za/latest/phishing-links-ACTIVE.txt"}
MOTEURS_VT = ["OpenPhish", "Phishtank", "Phishing Database", "Google Safebrowsing"]
_EXTRACTEUR = tldextract.TLDExtract(suffix_list_urls=())


def lire_texte(contenu, nom):
    if nom == "PhishTank":
        texte = contenu.decode("utf-8", errors="replace")
        return [l["url"] for l in csv.DictReader(io.StringIO(texte)) if l.get("url")]
    return [l.strip() for l in contenu.decode("utf-8", errors="replace").splitlines()
            if l.strip().lower().startswith("http")]


def telecharger(nom):
    """Adresse principale, puis adresse de secours. Affiche le code HTTP en cas d'échec."""
    erreur = None
    for adresse in (SOURCES[nom], SECOURS.get(nom)):
        if not adresse:
            continue
        try:
            reponse = requests.get(adresse, headers=UA, timeout=120)
            reponse.raise_for_status()
            return reponse.content
        except requests.RequestException as e:
            code = getattr(e.response, "status_code", None)
            print(f"{nom} : échec sur {adresse.split('/')[2]} ({code or e.__class__.__name__})",
                  file=sys.stderr)
            erreur = e
    raise erreur


def charger(nom, chemin=None):
    """Liste d'URL d'un service, ou None si elle est indisponible"""
    try:
        if chemin:
            contenu = open(chemin, "rb").read()
        else:
            contenu = telecharger(nom)
        if contenu[:2] == b"\x1f\x8b":
            contenu = gzip.decompress(contenu)
        return lire_texte(contenu, nom)
    except (OSError, requests.RequestException) as erreur:
        print(f"{nom} indisponible : {erreur.__class__.__name__}", file=sys.stderr)
        return None


def normaliser(url):
    p = urlsplit(url.strip())
    return f"{p.scheme.lower()}://{(p.hostname or '').lower()}{p.path}{'?' + p.query if p.query else ''}".rstrip("/")


def domaine(url):
    hote = urlsplit(url.strip()).hostname or ""
    e = _EXTRACTEUR(hote)
    if hasattr(e, "top_domain_under_public_suffix"):
        return e.top_domain_under_public_suffix or hote
    return e.registered_domain or hote


def tableau(titre, ensembles):
    noms = list(ensembles)
    print(f"\n{titre} (part de la ligne retrouvée dans la colonne)\n")
    print("| Service (taille) | " + " | ".join(noms) + " |")
    print("| --- | " + " | ".join("---" for _ in noms) + " |")
    for a in noms:
        cases = []
        for b in noms:
            if a == b:
                cases.append("-")
            else:
                commun = len(ensembles[a] & ensembles[b])
                cases.append(f"{100 * commun / len(ensembles[a]):.0f} % ({commun})" if ensembles[a] else "n/a")
        print(f"| {a} ({len(ensembles[a])}) | " + " | ".join(cases) + " |")


def verifier_vt(echantillons, cle):
    print("\nVirusTotal : moteurs qui signalent un échantillon de chaque liste\n")
    print("| Liste testée | URL connues de VT | " + " | ".join(MOTEURS_VT) + " |")
    print("| --- | --- | " + " | ".join("---" for _ in MOTEURS_VT) + " |")
    for nom, urls in echantillons.items():
        connues, signales = 0, dict.fromkeys(MOTEURS_VT, 0)
        for url in urls:
            ident = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            r = requests.get(f"https://www.virustotal.com/api/v3/urls/{ident}",
                             headers={"x-apikey": cle}, timeout=30)
            time.sleep(16)  # environ 4 requêtes par minute
            if r.status_code != 200:
                continue
            connues += 1
            res = r.json()["data"]["attributes"].get("last_analysis_results", {})
            for moteur in MOTEURS_VT:
                if res.get(moteur, {}).get("category") in ("malicious", "suspicious"):
                    signales[moteur] += 1
        print(f"| {nom} ({len(urls)} testées) | {connues} | "
              + " | ".join(f"{signales[m]} sur {connues}" for m in MOTEURS_VT) + " |")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vt", type=int, default=0, help="taille de l'échantillon par liste pour VirusTotal")
    parser.add_argument("--fichier", action="append", default=[], help="NOM=chemin d'une liste locale")
    args = parser.parse_args()
    locaux = dict(f.split("=", 1) for f in args.fichier)
    listes = {n: charger(n, locaux.get(n)) for n in SOURCES}
    listes = {n: u for n, u in listes.items() if u}
    print(f"# Recouvrement mesuré le {datetime.now(timezone.utc):%d/%m/%Y %H:%M} UTC")
    tableau("Recouvrement par URL exacte", {n: {normaliser(u) for u in l} for n, l in listes.items()})
    tableau("Recouvrement par domaine", {n: {domaine(u) for u in l} for n, l in listes.items()})
    if args.vt:
        cle = os.environ.get("VT_KEY")
        if not cle:
            sys.exit("Clé VirusTotal absente : export VT_KEY=... (ne la mettez jamais dans le dépôt)")
        random.seed(1)
        verifier_vt({n: random.sample(l, min(args.vt, len(l))) for n, l in listes.items()}, cle)


if __name__ == "__main__":
    main()
