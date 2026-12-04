import sys
import dns.exception
import dns.resolver
from entrees_sorties import cli, horodatage

CLE_ETAT = "dns_etat"
FORMATS_DNS = {
    "A": lambda r: str(r.address),
    "MX": lambda r: f"{r.preference} {str(r.exchange).rstrip('.').lower()}",
    "NS": lambda r: str(r.target).rstrip(".").lower(),
    "CNAME": lambda r: str(r.target).rstrip(".").lower(),
    "TXT": lambda r: b"".join(r.strings).decode("utf-8", errors="replace"),
}
CIBLES = {"A": "hote", "CNAME": "hote", "MX": "domaine", "NS": "domaine", "TXT": "domaine"}

def requete_dns(resolveur, nom, type_enregistrement):
    """Interroge un type d'enregistrement précis (A, MX, NS, CNAME ou TXT)"""
    try:
        reponse = resolveur.resolve(nom, type_enregistrement)
    except dns.resolver.NXDOMAIN:
        return "inexistant", [], None
    except dns.resolver.NoAnswer:
        return "vide", [], None
    except dns.exception.DNSException as erreur:
        return "erreur", [], f"{type_enregistrement} : {erreur.__class__.__name__}"
    return "ok", sorted({FORMATS_DNS[type_enregistrement](r) for r in reponse}), None

def collecter_dns(resolveur, hote, domaine):
    """Regroupe les 5 requêtes DNS d'un hôte"""
    noms = {"hote": hote, "domaine": domaine}
    rep = {t: requete_dns(resolveur, noms[cible], t) for t, cible in CIBLES.items()}
    etats = [r[0] for r in rep.values()]
    etat = next((e for e in ("ok", "erreur", "inexistant") if e in etats), "vide")
    spf = [t for t in rep["TXT"][1] if t.lower().startswith("v=spf1")]
    if rep["TXT"][0] not in ("ok", "vide"):
        spf_present = "inconnu"  # panne : on ne conclut pas à l'absence de SPF
    else:
        spf_present = "oui" if spf else "non"
    return {"hote": hote, "dns_etat": etat, "dns_a": rep["A"][1], "dns_cname": rep["CNAME"][1],
            "dns_mx": rep["MX"][1], "dns_ns": rep["NS"][1], "dns_spf": spf,
            "spf_present": spf_present,
            "dns_erreur": " ; ".join(r[2] for r in rep.values() if r[2]) or None,
            "date_dns": horodatage()}


def options(parser):
    parser.add_argument("--ttl-dns-heures", type=float, default=6, help="validité du cache DNS (heures)")
    parser.add_argument("--timeout-dns", type=int, default=5, help="délai maximal par requête DNS")
    parser.add_argument("--resolveur", help="adresse du résolveur DNS (défaut : celui du système)")


def lancer(entrees, cache, args):
    """Gère la boucle et vérifie le cache DNS"""
    resolveur = dns.resolver.Resolver()
    resolveur.timeout = resolveur.lifetime = args.timeout_dns
    if args.resolveur:
        resolveur.nameservers = [args.resolveur]
    lignes = []
    for numero, (hote, domaine) in enumerate(entrees, start=1):
        ligne = cache.lire(f"dns|{hote}", args.ttl_dns_heures * 3600)
        if not ligne:
            ligne = collecter_dns(resolveur, hote, domaine)
            if ligne["dns_etat"] != "erreur":  # une panne passagère n'est pas mise en cache
                cache.ecrire(f"dns|{hote}", ligne)
        lignes.append(ligne)
        print(f"[{numero}/{len(entrees)}] DNS {hote} : {ligne['dns_etat']}", file=sys.stderr)
    return lignes


if __name__ == "__main__":
    cli("Collecteur DNS (analyse passive).", [sys.modules[__name__]])
