import json
import time
from collections import Counter
from pathlib import Path
import requests


def contacts(objet):
    """E-mails des entites 'abuse', meme imbriquees"""
    trouves = set()
    for entite in objet.get("entities", []):
        if "abuse" in entite.get("roles", []):
            champs = entite.get("vcardArray", [None, []])[1]
            trouves.update(c[3] for c in champs if c[0] == "email")
        trouves |= contacts(entite)
    return trouves


def chercher(ip):
    try:
        reponse = requests.get(f"https://rdap.org/ip/{ip}", timeout=20)
        reponse.raise_for_status()
        return ",".join(sorted(contacts(reponse.json()))) or "aucun"
    except (requests.RequestException, ValueError):
        return "erreur"


for nom, fichier in (("phishing", "p.json"), ("legitimes", "l.json")):
    sites = json.loads((Path.home() / fichier).read_text(encoding="utf-8"))
    ips = [s["dns_a"][0] for s in sites if s.get("dns_a")]
    resultats = []
    for numero, ip in enumerate(ips, start=1):
        print(f"{nom} {numero}/{len(ips)}", end="\r", flush=True)
        resultats.append(chercher(ip))
        time.sleep(1)
    avec = sum(r not in ("aucun", "erreur") for r in resultats)
    print(f"== {nom} : {len(ips)} sites testes, {avec} avec contact, "
          f"{resultats.count('aucun')} sans, {resultats.count('erreur')} erreurs")
    for contact, total in Counter(resultats).most_common(8):
        print(f"{total:>4}  {contact}")
