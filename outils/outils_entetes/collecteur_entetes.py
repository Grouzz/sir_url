"""Métriques d'en-têtes HTTP et de redirections H1 à H11 et H14
(docs/metriques_certificat_contenu.md, section 3 ; tâche #21).

Pour chaque URL, le collecteur suit les redirections une par une (5 au maximum) et lit les en-têtes
de chaque réponse. Le corps des pages n'est jamais lu ni exécuté, aucun cookie n'est conservé.
Sortie au format commun (docs/format_commun.md) : chaque métrique X a trois colonnes
X (1 déclenchée, 0 non déclenchée, NA non mesurable), X_valeur et X_detail.

Aucune bibliothèque à installer (tldextract est utilisé s'il est présent, pour le calcul du domaine).

Utilisation :
    # URL réelles : dans la VM d'analyse uniquement
    python collecteur_entetes.py --csv ../../data/50_legitimes_v0.csv --sortie res_entetes_legit.csv --i-am-in-vm
    # jeu artificiel : avec serveur_test_entetes.py lancé à côté, sans accès à Internet
    python collecteur_entetes.py --csv ../../data/artificiel/entetes/entetes.csv --serveur-test --verifier
"""
import argparse
import http.client
import ipaddress
import re
import socket
import ssl
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from format_commun import DECLENCHEE, ecrire_sortie, lire_entree, ligne_sortie, metrique  # noqa: E402

try:
    import tldextract
    EXTRACTEUR = tldextract.TLDExtract(suffix_list_urls=())
except ImportError:  # repli : deux derniers labels (trois pour co.uk, gouv.fr...)
    EXTRACTEUR = None

OUTIL = "entetes_http"
METRIQUES = ["H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8", "H9", "H10", "H11", "H14"]
MAX_REDIRECTIONS = 5
SEUIL_H1 = 3                      # déclenchée au-delà de 3 redirections
TIMEOUT = 10
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
CODES_REDIRECTION = {301, 302, 303, 307, 308}
HOTES_TEST = {"127.0.0.1", "localhost"}
PORT_TEST = 8766

RACCOURCISSEURS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "v.gd", "qrco.de", "lnkd.in", "bl.ink",
    "short.io", "shorturl.gg", "urlz.fr", "x.co", "clck.ru", "u.to", "trib.al", "surl.li", "linktr.ee",
}
PLATEFORMES = [  # hébergement gratuit ou partagé : le contenu appartient à n'importe qui
    "*.github.io", "*.web.app", "*.firebaseapp.com", "*.pages.dev", "*.workers.dev", "*.r2.dev",
    "*.netlify.app", "*.vercel.app", "*.herokuapp.com", "*.glitch.me", "*.replit.app", "*.onrender.com",
    "*.weebly.com", "*.wixsite.com", "*.webflow.io", "*.square.site", "*.godaddysites.com", "*.carrd.co",
    "*.framer.website", "*.blogspot.com", "*.000webhostapp.com", "*.wordpress.com", "*.gitbook.io",
    "*.myshopify.com", "*.ipfs.dweb.link", "sites.google.com", "docs.google.com", "forms.gle",
    "storage.googleapis.com", "*.appspot.com", "*.azurewebsites.net", "*.web.core.windows.net",
    "*.s3.amazonaws.com", "*.amplifyapp.com", "*.notion.site",
]
TYPES_DANGEREUX = ("application/octet-stream", "application/x-msdownload", "application/x-msdos-program",
                   "application/x-ms-installer", "application/x-msi", "application/vnd.android.package-archive",
                   "application/zip", "application/x-zip-compressed", "application/x-rar-compressed",
                   "application/vnd.rar", "application/x-7z-compressed", "application/x-iso9660-image",
                   "application/x-sh", "application/hta", "application/javascript", "text/javascript")
EXTENSIONS_DANGEREUSES = (".exe", ".msi", ".js", ".vbs", ".iso", ".lnk", ".scr", ".apk", ".hta", ".bat",
                          ".cmd", ".ps1", ".jar", ".zip", ".rar", ".7z", ".img", ".dmg")
TYPES_PAR_EXTENSION = {  # extension du chemin -> début de Content-Type cohérent (H7)
    ".pdf": ("application/pdf",), ".doc": ("application/msword",),
    ".docx": ("application/vnd.openxmlformats",), ".xls": ("application/vnd.ms-excel",),
    ".xlsx": ("application/vnd.openxmlformats",), ".jpg": ("image/",), ".jpeg": ("image/",),
    ".png": ("image/",), ".gif": ("image/",), ".svg": ("image/svg",), ".mp4": ("video/",),
    ".mp3": ("audio/",), ".txt": ("text/plain",), ".csv": ("text/csv", "text/plain"),
    ".zip": ("application/zip", "application/x-zip"),
}
TAILLE_PETITE, TAILLE_ENORME = 1024, 10_000_000
EN_TETES_SECURITE = ["strict-transport-security", "content-security-policy", "x-frame-options",
                     "x-content-type-options"]
VERSIONS_OBSOLETES = [  # (motif sur Server / X-Powered-By, raison)
    (re.compile(r"php/(5\.|7\.[0-3]\b)", re.I), "PHP plus maintenu"),
    (re.compile(r"apache/(1\.|2\.[0-2]\b)", re.I), "Apache plus maintenu"),
    (re.compile(r"microsoft-iis/([1-7])\.", re.I), "IIS plus maintenu"),
    (re.compile(r"nginx/(0\.|1\.([0-9]|1[0-9])\.)", re.I), "nginx ancien"),
]
RE_REFRESH = re.compile(r"^\s*\d+(?:\.\d+)?\s*[;,]\s*(?:url\s*=\s*)?['\"]?([^'\"]+)", re.I)
RE_FILENAME = re.compile(r"filename\*?\s*=\s*(?:UTF-8'')?\"?([^\";]+)", re.I)


# ------------------------------------------------------------------ outils
def refang(u):
    return u.strip().replace("hxxp", "http").replace("[.]", ".").replace("[:]", ":")


def defang(u):
    return u.replace("http", "hxxp", 1).replace(".", "[.]") if u else ""


def domaine(hote):
    hote = (hote or "").lower().rstrip(".")
    try:
        ipaddress.ip_address(hote)
        return hote
    except ValueError:
        pass
    if EXTRACTEUR is not None:
        r = EXTRACTEUR(hote)
        d = r.top_domain_under_public_suffix if hasattr(r, "top_domain_under_public_suffix") else r.registered_domain
        if d:
            return d
    p = hote.split(".")
    n = 3 if len(p) > 2 and p[-2] in ("co", "com", "gouv", "ac", "org", "net", "gov") and len(p[-1]) == 2 else 2
    return ".".join(p[-n:])


def correspond(hote, motif):
    hote = hote.lower()
    if motif.startswith("*."):
        return hote.endswith(motif[1:]) and hote != motif[2:]
    return hote == motif


def extension(chemin):
    nom = chemin.rsplit("/", 1)[-1].lower()
    return "." + nom.rsplit(".", 1)[-1] if "." in nom else ""


class Refus(Exception):
    """Requête refusée par le collecteur lui-même (adresse privée, hôte hors du serveur de test...)."""


# ------------------------------------------------------------------ collecte
def resoudre(hote, port, mode_test):
    if mode_test:
        if hote not in HOTES_TEST or port != PORT_TEST:
            raise Refus(f"hôte hors du serveur de test ({hote}:{port})")
        return "127.0.0.1"
    try:
        infos = socket.getaddrinfo(hote, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ConnectionError(f"DNS : {e.strerror or e}") from None
    for *_, adresse in infos:
        ip = adresse[0]
        if ipaddress.ip_address(ip).is_global:
            return ip
    raise Refus(f"adresse non publique refusée ({infos[0][4][0]})")


def requete(url, mode_test, cookie=""):
    """Un GET sans suivre les redirections. Renvoie (code, en-têtes en minuscules, ip, cookies reçus)."""
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise Refus(f"URL non HTTP : {p.scheme}")
    port = p.port or (443 if p.scheme == "https" else 80)
    ip = resoudre(p.hostname, port, mode_test)
    sock = socket.create_connection((ip, port), timeout=TIMEOUT)
    try:
        if p.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False          # la validité du certificat est mesurée par le module C
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=p.hostname)
        conn = http.client.HTTPConnection(p.hostname, port, timeout=TIMEOUT)
        conn.sock = sock
        chemin = (p.path or "/") + (f"?{p.query}" if p.query else "")
        conn.putrequest("GET", chemin, skip_host=True, skip_accept_encoding=True)
        defaut = 443 if p.scheme == "https" else 80        # le port n'apparaît que s'il n'est pas standard
        hote_entete = p.hostname if port == defaut else f"{p.hostname}:{port}"
        for k, v in (("Host", hote_entete), ("User-Agent", USER_AGENT), ("Accept", "text/html,*/*"), ("Accept-Language", "fr,en"),
                     ("Connection", "close")) + ((("Cookie", cookie),) if cookie else ()):
            conn.putheader(k, v)
        conn.endheaders()
        r = conn.getresponse()               # le corps n'est pas lu
        en_tetes, recus = {}, []
        for k, v in r.getheaders():
            k = k.lower()
            if k == "set-cookie":
                recus.append(v)
            en_tetes[k] = f"{en_tetes[k]}, {v}" if k in en_tetes else v
        return r.status, en_tetes, ip, recus
    finally:
        sock.close()


def suivre(url, mode_test):
    """Suit la chaîne de redirections. Renvoie la liste des étapes et l'erreur éventuelle.
    Comme un navigateur, les cookies reçus pendant la chaîne sont renvoyés au même domaine
    (beaucoup de sites redirigent vers eux-mêmes pour vérifier qu'un cookie a été gardé).
    Ils sont oubliés à la fin de la chaîne : rien n'est conservé d'une URL à l'autre."""
    etapes, erreur, cookies = [], "", {}           # domaine -> {nom: valeur}
    while True:
        d = domaine(urlsplit(url).hostname or "")
        cookie = "; ".join(f"{n}={v}" for n, v in cookies.get(d, {}).items())
        try:
            code, en_tetes, ip, recus = requete(url, mode_test, cookie)
        except Refus as e:
            return etapes, f"refusé : {e}"
        except (OSError, http.client.HTTPException, ConnectionError) as e:
            return etapes, f"{type(e).__name__} : {e}"[:200]
        etapes.append({"url": url, "code": code, "en_tetes": en_tetes, "ip": ip})
        for c in recus:
            nom, _, valeur = c.split(";", 1)[0].partition("=")
            if nom.strip():
                cookies.setdefault(d, {})[nom.strip()] = valeur.strip()
        location = en_tetes.get("location")
        if code not in CODES_REDIRECTION or not location:
            return etapes, erreur
        if len(etapes) > MAX_REDIRECTIONS:
            return etapes, f"plus de {MAX_REDIRECTIONS} redirections, arrêt"
        url = urljoin(url, location.strip())


# ------------------------------------------------------------------ métriques
def metriques_url(url):
    """H3 et H14 ne dépendent que de l'URL : toujours mesurables."""
    hote = (urlsplit(url).hostname or "").lower()
    m = {}
    racc = hote[4:] if hote.startswith("www.") else hote
    m["H3"] = metrique(racc in RACCOURCISSEURS, hote if racc in RACCOURCISSEURS else "",
                       "raccourcisseur d'URL connu" if racc in RACCOURCISSEURS else "pas un raccourcisseur connu")
    plateforme = next((p for p in PLATEFORMES if correspond(hote, p)), "")
    m["H14"] = metrique(bool(plateforme), plateforme,
                        f"hébergé sur une plateforme gratuite ou partagée ({plateforme})" if plateforme
                        else "pas une plateforme d'hébergement gratuite connue")
    return m


def metriques_reseau(url, etapes, erreur):
    m = {}
    if not etapes:
        raison = f"aucune réponse : {erreur}" if erreur else "aucune réponse"
        return {k: metrique(None, detail=raison) for k in METRIQUES if k not in ("H3", "H14")}

    finale = etapes[-1]
    h, code = finale["en_tetes"], finale["code"]
    inacheve = finale["code"] in CODES_REDIRECTION      # chaîne arrêtée (limite ou refus)
    nb = len(etapes) if inacheve else len(etapes) - 1
    hotes = [urlsplit(e["url"]).hostname or "" for e in etapes]
    if inacheve:
        hotes.append(urlsplit(urljoin(finale["url"], h.get("location", ""))).hostname or "")
    chaine = " > ".join(dict.fromkeys(hotes))

    # H1 nombre de redirections
    m["H1"] = metrique(nb > SEUIL_H1, nb, f"{'au moins ' if inacheve else ''}{nb} redirection(s){' (chaîne interrompue)' if inacheve else ''} : {defang(chaine)}")

    # H2 domaine final différent du domaine initial
    d0, d1 = domaine(hotes[0]), domaine(hotes[-1])
    m["H2"] = metrique(d0 != d1, defang(d1),
                       f"redirige de {defang(d0)} vers {defang(d1)}" if d0 != d1 else "reste sur le même domaine")

    if inacheve:
        raison = f"page finale non atteinte : {erreur or 'chaîne de redirections interrompue'}"
        for k in ("H4", "H5", "H6", "H7", "H8", "H9", "H10", "H11"):
            m[k] = metrique(None, detail=raison)
        return m

    # H4 code de statut final (information : 4xx/5xx = page absente, refusée ou cloaking)
    m["H4"] = metrique(code >= 400, code, "page absente ou refusée (kit mort ou cloaking possible)" if code >= 400
                       else f"code final {code}")

    # H5 type de contenu dangereux
    ctype = h.get("content-type", "").split(";")[0].strip().lower()
    if not ctype:
        m["H5"] = metrique(None, detail="pas d'en-tête Content-Type")
    else:
        m["H5"] = metrique(ctype in TYPES_DANGEREUX, ctype,
                           "fichier exécutable ou archive" if ctype in TYPES_DANGEREUX else "type de contenu ordinaire")

    # H6 téléchargement automatique d'un fichier dangereux
    dispo = h.get("content-disposition", "")
    nom = (RE_FILENAME.search(dispo).group(1).strip() if RE_FILENAME.search(dispo) else "")
    ext_nom, ext_chemin = extension(nom), extension(urlsplit(finale["url"]).path)
    dangereux = [x for x in (ext_nom, ext_chemin) if x in EXTENSIONS_DANGEREUSES]
    piece_jointe = "attachment" in dispo.lower()
    if dangereux and (piece_jointe or code < 400):
        m["H6"] = metrique(True, nom or urlsplit(finale["url"]).path,
                           f"téléchargement d'un fichier {dangereux[0]}" + (" (Content-Disposition: attachment)" if piece_jointe else ""))
    else:
        m["H6"] = metrique(False, nom, "pièce jointe sans extension dangereuse" if piece_jointe
                           else "pas de téléchargement de fichier dangereux")

    # H7 extension du chemin incohérente avec le type MIME
    ext = extension(urlsplit(finale["url"]).path)
    if ext not in TYPES_PAR_EXTENSION:
        m["H7"] = metrique(False, ext, "pas d'extension de fichier à contrôler dans le chemin")
    elif not ctype:
        m["H7"] = metrique(None, detail="pas d'en-tête Content-Type")
    else:
        ok = ctype.startswith(TYPES_PAR_EXTENSION[ext])
        m["H7"] = metrique(not ok, f"{ext} servi en {ctype}",
                           "type cohérent avec l'extension" if ok else f"{ext} servi en {ctype}")

    # H8 taille annoncée anormale
    taille = h.get("content-length", "").strip()
    if code >= 400:
        m["H8"] = metrique(None, detail=f"code final {code} : taille d'une page d'erreur, non significative")
    elif not taille.isdigit():
        m["H8"] = metrique(None, detail="pas de Content-Length (réponse envoyée par morceaux)")
    else:
        t = int(taille)
        anormal = t < TAILLE_PETITE or t > TAILLE_ENORME
        m["H8"] = metrique(anormal, t, ("page minuscule" if t < TAILLE_PETITE else "réponse énorme") if anormal
                           else "taille ordinaire")

    # H9 en-tête Refresh vers un autre domaine (la balise meta refresh relève du module P)
    refresh = h.get("refresh", "")
    cible = RE_REFRESH.match(refresh)
    if not refresh:
        m["H9"] = metrique(False, "", "pas d'en-tête Refresh")
    else:
        hote_cible = urlsplit(urljoin(finale["url"], cible.group(1).strip())).hostname if cible else ""
        autre = bool(hote_cible) and domaine(hote_cible) != domaine(hotes[-1])
        m["H9"] = metrique(autre, defang(hote_cible or ""), "Refresh vers un autre domaine" if autre
                           else "Refresh vers le même domaine ou sans adresse")

    # H10 Server / X-Powered-By obsolète
    logiciel = "; ".join(v for v in (h.get("server", ""), h.get("x-powered-by", "")) if v)
    obsolete = next((r for motif, r in VERSIONS_OBSOLETES if motif.search(logiciel)), "")
    m["H10"] = metrique(bool(obsolete), logiciel[:100], obsolete or ("version récente ou non annoncée" if logiciel
                                                                       else "pas d'en-tête Server ni X-Powered-By"))

    # H11 aucun en-tête de sécurité (mesuré seulement sur une page servie normalement)
    presents = [e for e in EN_TETES_SECURITE if e in h]
    if code >= 400:
        m["H11"] = metrique(None, detail=f"code final {code} : en-têtes d'une page d'erreur, non significatifs")
    elif ctype and ctype != "text/html" and not ctype.startswith("application/xhtml"):
        m["H11"] = metrique(None, detail=f"pas une page HTML ({ctype}) : en-têtes de sécurité non significatifs")
    else:
        m["H11"] = metrique(not presents, f"{len(presents)}/4",
                            "aucun en-tête de sécurité" if not presents else "présents : " + ", ".join(presents))
    return m


def analyser(entree, mode_test):
    url = refang(entree["url_defanged"])
    hote = (urlsplit(url).hostname or "").lower()
    etapes, erreur = suivre(url, mode_test)
    m = metriques_url(url)
    m.update(metriques_reseau(url, etapes, erreur))
    info = {"code_final": str(etapes[-1]["code"]) if etapes else "",
            "chaine_redirections": " > ".join(defang(e["url"]) for e in etapes)[:500]}
    m = {k: m[k] for k in METRIQUES}
    return ligne_sortie(entree, OUTIL, m, hote=defang(hote), domaine=defang(domaine(hote)), erreur=erreur, info=info)


# ------------------------------------------------------------------ jeu artificiel
def verifier(lignes):
    """Compare chaque ligne à cible_test / attendu, affiche les écarts et renvoie leur nombre."""
    ecarts = 0
    for r in lignes:
        cible, attendu = r.get("cible_test", ""), r.get("attendu", "")
        obtenu = r.get(cible, "absent")
        ok = obtenu == attendu
        ecarts += not ok
        print(f"{'OK ' if ok else 'ECART'} {r['id']:<22} {cible:<4} attendu {attendu:<2} obtenu {obtenu:<3} "
              f"{r.get(cible + '_detail', '')[:70]}")
    print(f"\n{len(lignes) - ecarts}/{len(lignes)} lignes conformes")
    return ecarts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", required=True, help="jeu de test (colonnes id et url_defanged)")
    ap.add_argument("--sortie", help="CSV de sortie au format commun")
    ap.add_argument("--i-am-in-vm", action="store_true", help="obligatoire pour analyser des URL réelles")
    ap.add_argument("--serveur-test", action="store_true",
                    help=f"n'autorise que le serveur de test local ({', '.join(sorted(HOTES_TEST))}, port {PORT_TEST})")
    ap.add_argument("--verifier", action="store_true", help="compare le résultat aux colonnes cible_test / attendu")
    a = ap.parse_args()
    if not a.serveur_test and not a.i_am_in_vm:
        ap.error("les URL réelles ne s'analysent que dans la VM : ajouter --i-am-in-vm (ou --serveur-test)")

    entrees = lire_entree(a.csv)
    lignes = []
    for i, e in enumerate(entrees, 1):
        lignes.append(analyser(e, a.serveur_test))
        r = lignes[-1]
        decl = [k for k in METRIQUES if r[k] == DECLENCHEE]
        print(f"[{i}/{len(entrees)}] {r['id']:<6} code {r['code_final'] or '-':<4} "
              f"{'déclenchées : ' + ' '.join(decl) if decl else ''}{' erreur : ' + r['erreur'][:60] if r['erreur'] else ''}",
              file=sys.stderr)
    if a.sortie:
        ecrire_sortie(lignes, a.sortie)
        print(f"Résultats écrits dans : {a.sortie}", file=sys.stderr)
    if a.verifier:
        sys.exit(1 if verifier(lignes) else 0)


if __name__ == "__main__":
    main()
