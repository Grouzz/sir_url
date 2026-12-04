import re
import shutil
import subprocess
import sys
import time
import requests

from entrees_sorties import age_jours, cli, horodatage

SERVEUR_RDAP = "https://rdap.org/domain/"
USER_AGENT = "projet-sir-etudiant/1.0 (recherche, analyse passive)"
CLE_ETAT = "etat_requete"
ETATS_MIS_EN_CACHE = {"ok", "introuvable"}  

def normaliser_statut(statut):
    """'client hold' (RDAP) et 'clientHold https://...' (whois) -> 'clientHold'."""
    mots = [m for m in statut.split() if not m.lower().startswith("http")]
    if len(mots) <= 1:
        return mots[0] if mots else ""
    return mots[0].lower() + "".join(m.capitalize() for m in mots[1:])


def lire_rdap(donnees):
    """Champs utiles d'une réponse RDAP"""
    evenements = {e.get("eventAction"): e.get("eventDate") for e in donnees.get("events", [])}
    registrar = None
    for entite in donnees.get("entities", []):
        if "registrar" in entite.get("roles", []):
            try:
                registrar = next(i[3] for i in entite["vcardArray"][1] if i and i[0] == "fn")
            except (KeyError, IndexError, TypeError, StopIteration):
                pass
            break
    statuts = [normaliser_statut(s) for s in donnees.get("status", [])]
    serveurs = {n["ldhName"].lower() for n in donnees.get("nameservers", []) if n.get("ldhName")}
    return {"date_creation": evenements.get("registration"), "registrar": registrar,
            "statuts": [s for s in statuts if s], "serveurs_noms": sorted(serveurs)}


def _champ_whois(texte, motif):
    return re.findall(rf"^\s*(?:{motif})\s*:\s*(\S.*?)\s*$", texte, flags=re.I | re.M)


def lire_whois(texte):
    creation = _champ_whois(texte, "creation date|created on|domain registration date")
    if not creation:
        return None
    registrar = _champ_whois(texte, "registrar")
    statuts = (normaliser_statut(s) for s in _champ_whois(texte, "(?:domain )?status"))
    serveurs = {n.split()[0].lower().rstrip(".") for n in _champ_whois(texte, "name server")}
    return {"date_creation": creation[0].split()[0],
            "registrar": registrar[0] if registrar else None,
            "statuts": list(dict.fromkeys(s for s in statuts if s)),
            "serveurs_noms": sorted(serveurs)}


def est_suspendu(etat, statuts, serveurs):
    if etat != "ok":
        return "inconnu"
    signal = any(s.lower() in {"clienthold", "serverhold"} for s in statuts)
    return "oui" if signal or any("suspended" in s for s in serveurs) else "non"


def interroger_rdap(session, domaine, tentatives=3, timeout=20):
    """Retourne (etat, donnees, message). Réessaie après une erreur 429."""
    for essai in range(1, tentatives + 1):
        try:
            reponse = session.get(SERVEUR_RDAP + domaine, timeout=timeout, allow_redirects=True)
        except requests.RequestException as erreur:
            return "erreur", None, f"réseau : {erreur.__class__.__name__}"
        if reponse.status_code == 200:
            try:
                return "ok", reponse.json(), None
            except ValueError:
                return "erreur", None, "réponse RDAP non JSON"
        if reponse.status_code == 404:
            return "introuvable", None, "RDAP 404 : domaine inexistant ou extension sans RDAP"
        if reponse.status_code != 429:
            return "erreur", None, f"RDAP HTTP {reponse.status_code}"
        if essai == tentatives:
            return "limite_atteinte", None, f"RDAP 429 après {tentatives} essais"
        conseil = reponse.headers.get("Retry-After", "")
        time.sleep(int(conseil) if conseil.isdigit() else 10 * essai)
    return "erreur", None, "aucune réponse"


def interroger_whois(domaine, timeout=20):
    """Retourne (donnees ou None, message d'erreur ou None)."""
    if not shutil.which("whois"):
        return None, "whois non installé"
    try:
        sortie = subprocess.run(["whois", domaine], capture_output=True, text=True,
                                timeout=timeout).stdout
    except subprocess.TimeoutExpired:
        return None, "whois : délai dépassé"
    return lire_whois(sortie), None


def _resultat(domaine, etat, source, donnees=None, erreur=None):
    donnees = donnees or {}
    statuts, serveurs = donnees.get("statuts", []), donnees.get("serveurs_noms", [])
    date_creation = donnees.get("date_creation")
    return {"domaine": domaine, "etat_requete": etat, "source": source, "depuis_cache": False,
            "date_creation": date_creation, "age_jours": age_jours(date_creation),
            "registrar": donnees.get("registrar"), "statuts": statuts, "serveurs_noms": serveurs,
            "suspendu": est_suspendu(etat, statuts, serveurs), "erreur": erreur,
            "date_requete": horodatage()}


def collecter_un(session, domaine, utiliser_whois=True, timeout=20):
    """RDAP puis, en cas d'échec, whois"""
    etat, donnees, message = interroger_rdap(session, domaine, timeout=timeout)
    if etat == "ok":
        return _resultat(domaine, "ok", "rdap", lire_rdap(donnees))
    if utiliser_whois:
        donnees_whois, erreur_whois = interroger_whois(domaine, timeout)
        if donnees_whois:
            return _resultat(domaine, "ok", "whois", donnees_whois)
        if erreur_whois:
            message = f"{message} ; {erreur_whois}"
    return _resultat(domaine, etat, "rdap", erreur=message)


def options(parser):
    parser.add_argument("--ttl-jours", type=float, default=7, help="validité du cache RDAP (jours)")
    parser.add_argument("--delai", type=float, default=1.0, help="secondes entre deux requêtes RDAP")
    parser.add_argument("--timeout", type=int, default=20, help="délai maximal par requête RDAP")
    parser.add_argument("--sans-whois", action="store_true", help="désactive le repli whois")


def lancer(entrees, cache, args):
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
    par_domaine, requete_faite, lignes = {}, False, []
    for numero, (hote, domaine) in enumerate(entrees, start=1):
        if domaine not in par_domaine:
            rdap = cache.lire(f"rdap|{domaine}", args.ttl_jours * 86400)
            if rdap:
                rdap.update(depuis_cache=True, age_jours=age_jours(rdap["date_creation"]))
            else:
                if requete_faite:
                    time.sleep(args.delai)  # délai entre 2 requetes pour éviter les erreurs du à la limites d'RDAP
                rdap = collecter_un(session, domaine, not args.sans_whois, args.timeout)
                requete_faite = True
                if rdap["etat_requete"] in ETATS_MIS_EN_CACHE:
                    cache.ecrire(f"rdap|{domaine}", rdap)
            par_domaine[domaine] = rdap
        lignes.append({"hote": hote, **par_domaine[domaine]})
        print(f"[{numero}/{len(entrees)}] RDAP {domaine} : {par_domaine[domaine]['etat_requete']} "
              f"({par_domaine[domaine]['source']})", file=sys.stderr)
    return lignes


if __name__ == "__main__":
    cli("Collecteur RDAP (analyse passive).", [sys.modules[__name__]])
