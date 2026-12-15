"""Métriques d'URL et de typosquatting (U1 à U11 du tableau docs/metriques.md).

Analyse passive : seule la chaîne de l'URL est lue, le site n'est jamais contacté.

Installation : pip install tldextract
Utilisation :
    python url_features.py "https://exemple.com/login" ["<autre url>" ...]
    python url_features.py --csv ../data/50_phishing_urls.csv --sortie resultats_url.csv
La sortie --sortie suit le format commun des collecteurs (docs/format_commun.md).
Les URL défanguées (hxxps://exemple[.]com) sont acceptées.
"""
import argparse
import csv
import fnmatch
import ipaddress
import math
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

import unicodedata

import tldextract

EXTRACTEUR = tldextract.TLDExtract(suffix_list_urls=())   # liste des suffixes intégrée, pas de réseau
DOSSIER_REF = Path(__file__).resolve().parent.parent / "data" / "reference"

MOTS_SENSIBLES = ["login", "signin", "sign-in", "logon", "verify", "verification", "account", "update",
                  "secure", "security", "banking", "confirm", "password", "webscr", "support", "billing",
                  "wallet", "recover", "unlock", "suspend", "connexion", "identifiant", "compte",
                  "securite", "remboursement", "paiement", "facture", "colis", "amende"]
RACCOURCISSEURS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly",
                   "shorturl.at", "rb.gy", "t.ly", "s.id", "tiny.cc", "lnkd.in", "buff.ly"}
# Extensions au moins 5 fois plus fréquentes parmi les domaines de phishing (Phishing.Database)
# que parmi les sites visités en France (CrUX), et >= 0,3 % des domaines de phishing.
# Extensions génériques et extensions gratuites Freenom (tk, ml, ga, cf, gq) seulement :
# les extensions de pays (.cn, .br, .in...) sont exclues pour ne pas pénaliser les étudiants internationaux.
# Détail : docs/validation_URL_typosquatting.md
TLD_A_RISQUE = {"top", "xyz", "info", "icu", "click", "buzz", "club", "vip", "cyou", "cfd",
                "tk", "ml", "ga", "cf", "gq"}
# Hôtes de marques officielles où n'importe qui peut publier du contenu : le domaine officiel
# ne prouve rien (vu dans le phishing : sites.google.com, *.hosting.ovh.net). Voir aussi H14.
HEBERGEMENT_PARTAGE = ["sites.google.com", "docs.google.com", "drive.google.com", "forms.gle",
                       "storage.googleapis.com", "*.sharepoint.com", "onedrive.live.com",
                       "*.web.app", "*.firebaseapp.com", "*.github.io", "*.hosting.ovh.net"]
# Caractères visuellement proches d'une lettre latine -> lettre imitée
HOMOGLYPHES = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s",
                             "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "і": "i", "ј": "j",
                             "ԁ": "d", "ӏ": "l", "ɡ": "g", "ν": "v", "ο": "o", "α": "a"})

# Seuils de U11 (justifiés dans docs/validation_URL_typosquatting.md)
SEUIL_LONGUEUR = 75
SEUIL_SOUS_DOMAINES = 3
SEUIL_PROFONDEUR = 4


# ---------------------------------------------------------------- référentiel
def charger_reference(dossier=DOSSIER_REF):
    """Charge les cibles prioritaires (#17) et les domaines .fr populaires (CrUX)."""
    marques, officiels = [], {}
    chemin = Path(dossier) / "cibles_prioritaires.csv"
    if chemin.exists():
        for r in csv.DictReader(chemin.open(encoding="utf-8")):
            mots = [m.strip().lower() for m in r["mots_cles"].split(";") if m.strip()]
            doms = [d.strip().lower() for d in r["domaines_officiels"].split(";") if d.strip()]
            marques.append({"id": r["id"], "marque": r["marque"], "mots": mots, "domaines": set(doms)})
            for d in doms:
                officiels[d] = r["marque"]   # un motif comme crous-*.fr est accepté (voir est_officiel)
    populaires = {}
    for chemin in Path(dossier).glob("populaires_fr_*.csv"):
        for r in csv.DictReader(chemin.open(encoding="utf-8")):
            populaires[r["domaine"]] = r["nom"]
    return marques, officiels, populaires


MARQUES, OFFICIELS, POPULAIRES = charger_reference()


def est_officiel(domaine, domaines):
    """Domaine exact ou motif (crous-*.fr, insa-*.fr)."""
    return domaine in domaines or any("*" in d and fnmatch.fnmatch(domaine, d) for d in domaines)


def marque_officielle(domaine):
    for m in MARQUES:
        if est_officiel(domaine, m["domaines"]):
            return m["marque"]
    return ""


# ---------------------------------------------------------------- outils
def refang(texte):
    texte = re.sub(r"^hxxp", "http", texte.strip(), flags=re.IGNORECASE)
    return texte.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def entropie(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def jetons(texte):
    """Découpe sur . - _ et chiffres : 'steam-gift2024.top' -> ['steam', 'gift', 'top']."""
    return [j for j in re.split(r"[^a-zÀ-ɏЀ-ӿ]+", texte.lower()) if j]


def contient_mot(texte, mot):
    """Mot court (sfr, caf, ovh...) : jeton entier seulement.
    Mot de 5 lettres ou plus : jeton entier, début ou fin d'un jeton (steamcommunnity, isupportsapple),
    mais pas au milieu d'un mot (« antai » dans « nantais », « orange » dans « lorangebleue »)."""
    mot = mot.lower()
    if "-" in mot:                       # mot composé (credit-agricole) : recherche directe
        return mot in texte
    js = jetons(texte)
    if len(mot) < 5:
        return mot in js
    return any(j == mot or j.startswith(mot) or j.endswith(mot) for j in js)


def distance_max(mot):
    n = len(mot)
    return 0 if n < 5 else (1 if n <= 8 else 2)


# ---------------------------------------------------------------- analyse
def analyser(url_brute):
    url = refang(url_brute)
    if "://" not in url:
        url = "http://" + url
    p = urlsplit(url)
    hote = (p.hostname or "").lower().strip(".")
    try:
        ip = ipaddress.ip_address(hote)
        est_ip, ip_privee = True, ip.is_private or ip.is_loopback
    except ValueError:
        est_ip, ip_privee = False, False

    hote_unicode = hote
    if "xn--" in hote:
        try:
            hote_unicode = hote.encode("ascii").decode("idna")
        except UnicodeError:
            pass
    e = EXTRACTEUR(hote)
    domaine = hote if est_ip else (e.top_domain_under_public_suffix or hote)
    nom = "" if est_ip else e.domain
    nom_unicode = EXTRACTEUR(hote_unicode).domain if hote_unicode != hote else nom
    sous_domaine = "" if est_ip else e.subdomain
    sous_domaines = [s for s in sous_domaine.split(".") if s and s != "www"]
    identifiant = (p.username or "").lower()
    chemin = unquote(p.path + ("?" + p.query if p.query else "")).lower()

    r = {"url": url_brute}

    # U1 domaine réel + signal de confiance si domaine officiel d'une marque de la liste
    r["hote"] = hote
    r["est_ip"] = est_ip
    r["U1_domaine_reel"] = domaine
    partage = any(fnmatch.fnmatch(hote, h) for h in HEBERGEMENT_PARTAGE)
    r["U1_hebergement_partage"] = partage
    r["U1_domaine_officiel"] = "" if (est_ip or partage) else marque_officielle(domaine)
    officiel = bool(r["U1_domaine_officiel"])
    r["U1_domaine_populaire_fr"] = domaine in POPULAIRES   # top 5 000 CrUX France (.fr / gouv.fr)

    # U2, U3
    r["U2_ip"] = est_ip and not ip_privee   # une IP privée (box, 192.168.x.x) n'est pas signalée
    r["U3_arobase"] = "@" in p.netloc

    # U4 marque visible alors que le domaine n'est pas un domaine officiel de cette marque
    positions, marques_vues = [], []
    sans_accents = "".join(c for c in unicodedata.normalize("NFKD", nom_unicode) if not unicodedata.combining(c))
    canon_nom = sans_accents.translate(HOMOGLYPHES)
    for m in MARQUES:
        if est_officiel(domaine, m["domaines"]):
            continue
        ou = []
        if any(contient_mot(nom, k) for k in m["mots"]):
            ou.append("nom de domaine")
        if any(contient_mot(sous_domaine, k) for k in m["mots"]):
            ou.append("sous-domaine")
        if identifiant and any(contient_mot(identifiant, k) for k in m["mots"]):
            ou.append("avant @")
        if any(contient_mot(chemin, k) for k in m["mots"] if len(k) >= 5):
            ou.append("chemin")
        if ou:
            marques_vues.append(m["marque"])
            positions.extend(ou)
    r["U4_marque_hors_domaine"] = bool(marques_vues)
    r["U4_detail"] = "; ".join(sorted(set(marques_vues))) + (f" ({', '.join(sorted(set(positions)))})" if positions else "")

    # U5 typosquatting : nom à 1 faute (marque de 5 à 8 lettres) ou 2 fautes (9 lettres et plus)
    # d'un mot-clé de la liste de référence (#17). Un jeton du nom n'est comparé qu'aux mots-clés
    # de 7 lettres et plus : en dessous, trop de mots ordinaires sont proches (appli/apple, imports/impots).
    typo = []
    if not officiel and nom:
        for m in MARQUES:
            for k in m["mots"]:
                d_max = distance_max(k)
                if not d_max:
                    continue
                candidats = [nom] + (jetons(nom) if len(k) >= 7 else [])
                if any(0 < levenshtein(c, k) <= d_max for c in candidats if abs(len(c) - len(k)) <= d_max):
                    typo.append(f"{m['marque']} ({k})")
                    break
    r["U5_typosquatting"] = bool(typo)
    r["U5_detail"] = "; ".join(typo)

    # U6 homoglyphes : le nom ramené aux lettres latines imite une marque (pаypal, micros0ft).
    # Un nom internationalisé (IDN) seul est noté à part : beaucoup de sites légitimes en utilisent.
    r["U6_idn"] = "xn--" in hote or any(ord(ch) > 127 for ch in hote_unicode)
    homo = []
    if not officiel and nom:
        for m in MARQUES:
            if any(len(k) >= 4 and contient_mot(canon_nom, k) and not contient_mot(nom_unicode, k) for k in m["mots"]):
                homo.append(f"{m['marque']} imité par caractères proches")
                break
    if r["U6_idn"] and hote_unicode != hote:
        homo = [f"affiché « {hote_unicode} »: " + h for h in homo]
    r["U6_homoglyphe_punycode"] = bool(homo)
    r["U6_detail"] = "; ".join(homo)

    # U7 mots sensibles (dans tout l'URL, hors domaine officiel)
    texte = unquote(url).lower()
    mots = [m for m in MOTS_SENSIBLES if m in texte]
    r["U7_mots_sensibles"] = bool(mots)
    r["U7_detail"] = ";".join(mots)

    # U8 raccourcisseur
    r["U8_raccourcisseur"] = domaine in RACCOURCISSEURS

    # U9 tirets, chiffres, "http" dans le nom
    n_tirets = nom_unicode.count("-")
    n_chiffres = 0 if est_ip else sum(ch.isdigit() for ch in nom_unicode)
    http_nom = "http" in hote or "www-" in hote
    r["U9_tirets"] = n_tirets
    r["U9_chiffres"] = n_chiffres
    r["U9_http_dans_nom"] = http_nom
    r["U9_declenche"] = (n_tirets >= 2) or (n_chiffres >= 3) or http_nom

    # U10 extension à risque
    r["U10_tld"] = "" if est_ip else e.suffix
    r["U10_tld_a_risque"] = (not est_ip) and e.suffix.split(".")[-1] in TLD_A_RISQUE

    # U11 longueur, sous-domaines, profondeur, encodage
    r["U11_longueur"] = len(url)
    r["U11_sous_domaines"] = len(sous_domaines)
    r["U11_profondeur"] = len([x for x in p.path.split("/") if x])
    r["U11_encodage_pct"] = len(re.findall(r"%[0-9a-fA-F]{2}", url))
    r["U11_entropie_nom"] = round(entropie(nom), 2)
    r["U11_declenche"] = (r["U11_longueur"] > SEUIL_LONGUEUR or r["U11_sous_domaines"] >= SEUIL_SOUS_DOMAINES
                          or r["U11_profondeur"] >= SEUIL_PROFONDEUR)
    return r


INDICATEURS = ["U1_domaine_officiel", "U1_domaine_populaire_fr", "U1_hebergement_partage", "U2_ip", "U3_arobase", "U4_marque_hors_domaine", "U5_typosquatting",
               "U6_homoglyphe_punycode", "U6_idn", "U7_mots_sensibles", "U8_raccourcisseur", "U9_declenche",
               "U10_tld_a_risque", "U11_declenche"]


def vers_format_commun(entree, r):
    """Traduit le résultat d'analyser() au format commun (docs/format_commun.md).
    U1 est découpé en trois signaux : U1a domaine officiel, U1b site .fr populaire (confiance),
    U1c hébergement partagé (suspect). U6 en deux : U6a imitation par homoglyphes, U6b nom IDN seul."""
    from format_commun import ligne_sortie, metrique

    domaine = r["U1_domaine_reel"]
    if not domaine:
        m = {i: metrique(None, detail="adresse illisible : aucun nom d'hôte")
             for i in ("U1a", "U1b", "U1c", "U2", "U3", "U4", "U5", "U6a", "U6b",
                       "U7", "U8", "U9", "U10", "U11")}
        return ligne_sortie(entree, "url_features", m, erreur="adresse illisible")
    est_ip = r["est_ip"]
    sans_nom = "le site n'a pas de nom de domaine (adresse IP)"
    suffixe = EXTRACTEUR(domaine).suffix if not est_ip else ""
    m = {
        "U1a": metrique(bool(r["U1_domaine_officiel"]), r["U1_domaine_officiel"],
                        f"site officiel de {r['U1_domaine_officiel']}" if r["U1_domaine_officiel"] else ""),
        "U1b": (metrique(r["U1_domaine_populaire_fr"], domaine,
                         "parmi les sites .fr les plus visités en France" if r["U1_domaine_populaire_fr"] else "")
                if suffixe in ("fr", "gouv.fr")
                else metrique(None, detail="liste des sites populaires limitée aux .fr et gouv.fr")),
        "U1c": metrique(r["U1_hebergement_partage"], domaine if r["U1_hebergement_partage"] else "",
                        "plateforme où n'importe qui peut publier une page" if r["U1_hebergement_partage"] else ""),
        "U2": metrique(r["U2_ip"], domaine if est_ip else "",
                       "adresse IP publique à la place d'un nom" if r["U2_ip"] else ""),
        "U3": metrique(r["U3_arobase"], detail=f"le vrai site est {domaine}" if r["U3_arobase"] else ""),
        "U4": metrique(r["U4_marque_hors_domaine"], detail=r["U4_detail"]),
        "U5": metrique(None, detail=sans_nom) if est_ip else metrique(r["U5_typosquatting"], detail=r["U5_detail"]),
        "U6a": metrique(None, detail=sans_nom) if est_ip else metrique(r["U6_homoglyphe_punycode"], detail=r["U6_detail"]),
        "U6b": metrique(None, detail=sans_nom) if est_ip else metrique(r["U6_idn"]),
        "U7": metrique(r["U7_mots_sensibles"], r["U7_detail"]),
        "U8": metrique(r["U8_raccourcisseur"], detail="destination cachée : suivre la redirection dans la sandbox"
                       if r["U8_raccourcisseur"] else ""),
        "U9": (metrique(None, detail=sans_nom) if est_ip else
               metrique(r["U9_declenche"], f"tirets={r['U9_tirets']};chiffres={r['U9_chiffres']}",
                        "« http » dans le nom" if r["U9_http_dans_nom"] else "")),
        "U10": metrique(None, detail=sans_nom) if est_ip else metrique(r["U10_tld_a_risque"], r["U10_tld"]),
        "U11": metrique(r["U11_declenche"],
                        f"longueur={r['U11_longueur']};sous_domaines={r['U11_sous_domaines']};"
                        f"profondeur={r['U11_profondeur']};encodage={r['U11_encodage_pct']};"
                        f"entropie={r['U11_entropie_nom']}"),
    }
    return ligne_sortie(entree, "url_features", m, hote=r["hote"], domaine=domaine)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("urls", nargs="*")
    ap.add_argument("--csv", help="jeu de test (colonnes id et url_defanged, ou .txt : une URL par ligne)")
    ap.add_argument("--sortie", help="fichier de sortie au format commun (docs/format_commun.md)")
    ap.add_argument("--brut", action="store_true", help="sortie brute de analyser(), sans le format commun")
    a = ap.parse_args()

    if a.csv:
        from format_commun import ecrire_sortie, lire_entree
        entrees = lire_entree(a.csv)
        if a.brut:
            res = [{"id": e["id"], **analyser(e["url_defanged"])} for e in entrees]
        else:
            res = [vers_format_commun(e, analyser(e["url_defanged"])) for e in entrees]
        if a.sortie:
            ecrire_sortie(res, a.sortie)
            print(f"{len(res)} URL analysées -> {a.sortie}")
        else:
            w = csv.DictWriter(sys.stdout, fieldnames=list(res[0].keys()))
            w.writeheader()
            w.writerows(res)
        return
    for u in a.urls:
        print(u)
        for k, v in analyser(u).items():
            if k != "url" and v not in (False, 0, "", 0.0):
                print(f"   {k}: {v}")
        print()


if __name__ == "__main__":
    main()
