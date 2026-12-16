"""Métriques de contenu de page P1, P2, P3, P5, P6, P12, P14 et P17 (docs/metriques.md, tâche #22).

Analyse statique : le HTML est lu, jamais exécuté. Sortie au format commun (docs/format_commun.md) :
chaque métrique X a trois colonnes X (1 déclenchée, 0 non déclenchée, NA non mesurable : page absente
ou illisible), X_valeur et X_detail (la raison).

Installation : pip install beautifulsoup4 requests tldextract
Utilisation :
    # un fichier HTML local, sans réseau
    python page_features.py --fichier page.html --url-fictive "hxxps://exemple[.]com/login"
    # un CSV (colonne url_defanged ; colonnes facultatives : id, cible_test, fichier_html)
    python page_features.py --csv jeu.csv --sortie resultats.csv
    # jeu artificiel : compare chaque page à sa colonne cible_test (code de sortie 1 s'il y a un écart)
    python page_features.py --csv ../../data/artificiel/pages/liam.csv --verifier
    # URL réelles : dans la VM d'analyse uniquement
    python page_features.py --csv ../../data/50_phishing_urls.csv --sortie resultats.csv --i-am-in-vm
Une ligne dont fichier_html est rempli est lue depuis ce fichier, sans réseau.
"""
import argparse
import csv
import fnmatch
import ipaddress
import re
import sys
import unicodedata
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
import tldextract
from bs4 import BeautifulSoup

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from format_commun import DECLENCHEE, NON_DECLENCHEE, NON_MESURABLE, ecrire_sortie, ligne_sortie, metrique

EXTRACTEUR = tldextract.TLDExtract(suffix_list_urls=())
DOSSIER_REF = Path(__file__).resolve().parents[2] / "data" / "reference"

LIBELLES = {DECLENCHEE: "declenchee", NON_DECLENCHEE: "non_declenchee", NON_MESURABLE: "non_mesurable"}
METRIQUES = ["P1", "P2", "P3", "P5", "P6", "P12", "P14", "P17"]

# Domaines de ressources (logos, CSS) d'une marque qui ne sont pas dans ses domaines officiels
RESSOURCES_MARQUES = {"PayPal": {"paypalobjects.com"}, "Microsoft": {"msauth.net", "msftauth.net"},
                      "Facebook": {"fbcdn.net"}, "Apple": {"mzstatic.com", "cdn-apple.com"}}
# Domaines d'entités liées à une marque (groupe, filiale, administration) : une page qui y est hébergée peut citer
# la marque sans l'imiter (La Poste cite Chronopost, un site gouv.fr cite Service-Public). Utilisé pour P5 et P6.
DOMAINES_LIES = {"Chronopost": {"laposte.fr", "colissimo.fr", "laposte.net"},
                 "La Poste / Colissimo": {"chronopost.fr"},
                 "Service-Public": {"*.gouv.fr"}}
REL_VISUELS = {"stylesheet", "icon", "apple-touch-icon", "mask-icon"}
EXTENSIONS_DANGEREUSES = (".exe", ".msi", ".apk", ".iso", ".scr", ".js", ".vbs", ".hta", ".lnk", ".zip")
DELAI_REFRESH_MAX = 3
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

RE_REFRESH = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(?:[;,]\s*(?:url\s*=\s*)?['\"]?([^'\"]*)['\"]?)?\s*$", re.I)
RE_REDIRECTION_JS = re.compile(r"\blocation(?:\.href)?\s*=\s*['\"]([^'\"]+)['\"]"
                               r"|\blocation\.(?:replace|assign)\(\s*['\"]([^'\"]+)['\"]")
# Marques dont le nom est aussi un mot courant (couleur, fruit, adjectif) : leur nom dans le texte d'une image
# (alt) n'est pas un signal, car il décrit souvent le produit. Elles restent lues dans le titre, le nom du site et les h1.
MARQUES_MOTS_COURANTS = {"Orange", "Apple", "Free"}
RE_IFRAME_CACHEE = re.compile(r"display:none|visibility:hidden|(?:width|height):0(?:px)?(?:;|$)|(?:left|top):-")


# ---------------------------------------------------------------- outils d'adresse
def refang(texte):
    """hxxps://exemple[.]com -> https://exemple.com"""
    texte = re.sub(r"^hxxp", "http", texte.strip(), flags=re.IGNORECASE)
    return texte.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def defanger(url):
    """https://exemple.com/a -> hxxps://exemple[.]com/a (aucun lien cliquable dans les résultats)."""
    p = urlsplit(url)
    schema = "hxxp" + p.scheme[4:] if p.scheme.startswith("http") else p.scheme
    return urlunsplit((schema, p.netloc.replace(".", "[.]"), p.path, p.query, p.fragment))


def sur(domaine):
    """Domaine défangué pour l'affichage."""
    return domaine.replace(".", "[.]")


def absolu(base, lien):
    """Adresse complète d'un lien relatif ; chaîne vide si le lien est invalide."""
    try:
        return urljoin(base, lien)
    except ValueError:
        return ""


def est_ip(hote):
    try:
        ipaddress.ip_address(hote)
        return True
    except ValueError:
        return False


def domaine_de_url(url):
    """Domaine enregistré (exemple.co.uk pour a.b.exemple.co.uk). Extension inconnue (.test) :
    les deux derniers morceaux. IP ou nom sans point : l'hôte tel quel."""
    try:
        hote = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    ext = EXTRACTEUR(hote)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    if "." in hote and not est_ip(hote):
        return ".".join(hote.split(".")[-2:])
    return hote


def est_officiel(domaine, domaines):
    """Domaine exact ou motif (crous-*.fr)."""
    return domaine in domaines or any("*" in d and fnmatch.fnmatch(domaine, d) for d in domaines)


def page_officielle(domaine_page, marque):
    """Le domaine de la page est un domaine officiel de la marque ou celui d'une entité liée."""
    return est_officiel(domaine_page, marque["domaines"] | marque["lies"])


def normaliser(texte):
    """Minuscules sans accents, pour comparer des noms de marques."""
    return unicodedata.normalize("NFKD", texte).encode("ascii", "ignore").decode().lower()


# ---------------------------------------------------------------- liste de marques
def charger_marques(dossier):
    """Marques de cibles_prioritaires.csv : motifs de recherche dans le texte, domaines officiels et de ressources."""
    chemin = Path(dossier) / "cibles_prioritaires.csv"
    if not chemin.exists():
        return []
    marques = []
    with chemin.open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            mots = [normaliser(m.strip()) for m in r["mots_cles"].split(";") if m.strip()]
            marques.append({
                "marque": r["marque"],
                "motifs": [re.compile(r"(?<![a-z0-9])" + re.escape(m).replace(r"\-", r"[\s-]?") + r"(?![a-z0-9])")
                           for m in mots],
                "domaines": {d.strip().lower() for d in r["domaines_officiels"].split(";") if d.strip()},
                "ressources": RESSOURCES_MARQUES.get(r["marque"], set()),
                "lies": DOMAINES_LIES.get(r["marque"], set()),
            })
    return marques


# ---------------------------------------------------------------- collecte (réseau)
def motif_echec(erreur):
    """Cause lisible d'un échec de requête."""
    for classe, texte in ((requests.exceptions.SSLError, "erreur TLS"),
                          (requests.exceptions.Timeout, "délai dépassé"),
                          (requests.exceptions.TooManyRedirects, "trop de redirections"),
                          (requests.exceptions.ConnectionError, "connexion impossible")):
        if isinstance(erreur, classe):
            return texte
    return "erreur réseau"


def collecter(url, timeout, taille_max):
    """Télécharge une page HTML (rien d'autre, sans JavaScript, sans l'écrire sur le disque).
    Renvoie l'état (lue, vide, pas_html, injoignable), le code HTTP, l'adresse finale et le HTML."""
    res = {"etat": "injoignable", "code": "", "url_finale": url, "redirections": "", "html": "", "detail": ""}
    try:
        with requests.Session() as s:
            s.headers["User-Agent"] = USER_AGENT
            s.max_redirects = 5
            with s.get(url, timeout=timeout, stream=True) as r:
                res.update(code=r.status_code, url_finale=r.url, redirections=len(r.history))
                type_mime = r.headers.get("Content-Type", "").split(";")[0].strip().lower()
                if r.status_code >= 400:
                    res["detail"] = f"HTTP {r.status_code}"
                elif type_mime not in ("text/html", "application/xhtml+xml"):
                    res.update(etat="pas_html", detail=type_mime or "type inconnu")
                else:
                    brut = b""
                    for morceau in r.iter_content(65536):
                        brut += morceau
                        if len(brut) >= taille_max:
                            break
                    encodage = r.encoding if "charset" in r.headers.get("Content-Type", "").lower() else "utf-8"
                    res["html"] = brut[:taille_max].decode(encodage or "utf-8", errors="replace")
                    res["etat"] = "lue" if res["html"].strip() else "vide"
    except requests.exceptions.RequestException as e:
        res["detail"] = motif_echec(e)
    return res


# ---------------------------------------------------------------- métriques
def champs_mot_de_passe(soup):
    return [i for i in soup.find_all("input") if (i.get("type") or "").strip().lower() == "password"]


def formulaires(champs):
    """Formulaires qui contiennent un champ mot de passe, sans doublon."""
    vus, resultat = set(), []
    for c in champs:
        f = c.find_parent("form")
        if f is not None and id(f) not in vus:
            vus.add(id(f))
            resultat.append(f)
    return resultat


def p1(champs):
    """P1 : la page demande un mot de passe (déclencheur des contrôles de formulaire)."""
    return (DECLENCHEE, "champ mot de passe") if champs else (NON_DECLENCHEE, "")


def p2(forms, url_page, domaine_page):
    """P2 : le formulaire de mot de passe envoie les données vers un autre domaine que la page."""
    for f in forms:
        action = absolu(url_page, f.get("action") or "")
        d = domaine_de_url(action)
        if urlsplit(action).scheme in ("http", "https") and d and d != domaine_page:
            return DECLENCHEE, f"formulaire envoyé vers {sur(d)}"
    return NON_DECLENCHEE, ""


def p3(champs, forms, url_page):
    """P3 : le mot de passe est saisi sur une page HTTP ou envoyé vers une adresse HTTP."""
    if not champs:
        return NON_DECLENCHEE, ""
    if urlsplit(url_page).scheme == "http":
        return DECLENCHEE, "page en HTTP"
    if any(urlsplit(absolu(url_page, f.get("action") or "")).scheme == "http" for f in forms):
        return DECLENCHEE, "formulaire envoyé en HTTP"
    return NON_DECLENCHEE, ""


def zones_identite(soup):
    """Textes par lesquels la page dit qui elle est : titre, nom du site, titres h1, texte des images.
    Renvoie des triplets (zone, texte, domaine du lien qui entoure l'image, vide sinon)."""
    zones = []
    if soup.title:
        zones.append(("title", soup.title.get_text(), ""))
    for m in soup.find_all("meta"):
        cle = (m.get("property") or m.get("name") or "").lower()
        if cle in ("og:site_name", "og:title", "application-name") and m.get("content"):
            zones.append((cle, m["content"], ""))
    zones += [("h1", h.get_text(" ", strip=True), "") for h in soup.find_all("h1")]
    for i in soup.find_all("img", alt=True):
        lien = i.find_parent("a", href=True)
        zones.append(("alt d'image", i["alt"], domaine_de_url(lien["href"]) if lien else ""))
    return zones


def p5(soup, domaine_page, marques):
    """P5 : la page cite une marque de la liste alors que son domaine n'est pas un domaine officiel de cette marque
    (ni celui d'une entité liée). Une image dont le lien mène au site officiel de la marque cite en général un
    réseau social ou une boutique d'applications : elle est ignorée."""
    for zone, texte, domaine_lien in zones_identite(soup):
        t = normaliser(texte)
        for m in marques:
            if page_officielle(domaine_page, m):
                continue
            if domaine_lien and est_officiel(domaine_lien, m["domaines"]):
                continue
            if zone == "alt d'image" and m["marque"] in MARQUES_MOTS_COURANTS:
                continue
            if any(p.search(t) for p in m["motifs"]):
                extrait = " ".join(texte.split())[:40]
                return DECLENCHEE, f"{m['marque']} dans {zone} (« {extrait} »), domaine {sur(domaine_page)}"
    return NON_DECLENCHEE, ""


def est_pixel(img):
    """Image de 0 ou 1 pixel (pixel de suivi, sans rapport avec une imitation)."""
    return any((img.get(a) or "").strip().lower().rstrip("px") in ("0", "1") for a in ("width", "height"))


def ressources_visuelles(soup):
    """Adresses des images, feuilles de style et icônes de la page."""
    for i in soup.find_all("img", src=True):
        if not est_pixel(i):
            yield i["src"]
    for lien in soup.find_all("link", href=True):
        if {r.lower() for r in lien.get("rel") or []} & REL_VISUELS:
            yield lien["href"]


def p6(soup, url_page, domaine_page, marques):
    """P6 : la page charge un logo ou un style hébergé chez une marque qui n'est pas son propriétaire."""
    for adresse in ressources_visuelles(soup):
        d = domaine_de_url(absolu(url_page, adresse))
        for m in marques:
            if (est_officiel(d, m["domaines"]) or d in m["ressources"]) and not page_officielle(domaine_page, m):
                return DECLENCHEE, f"fichier de {m['marque']} chargé depuis {sur(d)}"
    return NON_DECLENCHEE, ""


def forme_iframe(f):
    """'cachée', 'plein écran' ou '' d'après les attributs et le style de l'iframe."""
    style = re.sub(r"\s+", "", (f.get("style") or "").lower())
    largeur = (f.get("width") or "").strip().lower().rstrip("px")
    hauteur = (f.get("height") or "").strip().lower().rstrip("px")
    if f.has_attr("hidden") or {largeur, hauteur} & {"0", "1"} or RE_IFRAME_CACHEE.search(style):
        return "cachée"
    if largeur == hauteur == "100%" or ("width:100%" in style and re.search(r"height:100(%|vh)", style)):
        return "plein écran"
    return ""


def p12(soup, url_page, domaine_page):
    """P12 : iframe cachée ou plein écran qui charge un autre domaine (ou un contenu intégré srcdoc)."""
    for f in soup.find_all("iframe"):
        if f.find_parent("noscript"):    # bloc affiché seulement sans JavaScript (ex. Google Tag Manager)
            continue
        forme = forme_iframe(f)
        if not forme:
            continue
        src = f.get("src") or ""
        d = domaine_de_url(absolu(url_page, src)) if src else ""
        if f.has_attr("srcdoc"):
            return DECLENCHEE, f"iframe {forme} avec contenu intégré"
        if d and d != domaine_page:
            return DECLENCHEE, f"iframe {forme} vers {sur(d)}"
    return NON_DECLENCHEE, ""


def p14(soup, url_page, domaine_page):
    """P14 : redirection immédiate (meta refresh) ou script qui envoie le visiteur vers un autre domaine."""
    for m in soup.find_all("meta", attrs={"http-equiv": re.compile("^refresh$", re.I)}):
        r = RE_REFRESH.match(m.get("content") or "")
        if r and r.group(2) and float(r.group(1)) <= DELAI_REFRESH_MAX:
            d = domaine_de_url(absolu(url_page, r.group(2))) or domaine_page
            return DECLENCHEE, f"meta refresh de {r.group(1)} s vers {sur(d)}"
    for s in soup.find_all("script"):
        if s.get("src"):
            continue
        for cible in RE_REDIRECTION_JS.finditer("".join(s.strings)):
            adresse = absolu(url_page, cible.group(1) or cible.group(2))
            d = domaine_de_url(adresse)
            if urlsplit(adresse).scheme in ("http", "https") and d and d != domaine_page:
                return DECLENCHEE, f"script de redirection vers {sur(d)}"
    return NON_DECLENCHEE, ""


def p17(soup, url_page):
    """P17 : lien de téléchargement forcé, lien vers un fichier dangereux, ou fichier fabriqué par JavaScript."""
    for a in soup.find_all("a"):
        if a.has_attr("download"):
            return DECLENCHEE, "lien avec attribut download"
        href = a.get("href") or ""
        chemin = urlsplit(absolu(url_page, href)).path.lower() if href else ""
        if chemin.endswith(EXTENSIONS_DANGEREUSES):
            return DECLENCHEE, f"lien vers un fichier {Path(chemin).suffix}"
    for s in soup.find_all("script"):
        texte = "".join(s.strings)
        if "Blob" in texte and "createObjectURL" in texte:
            return DECLENCHEE, "fichier fabriqué par JavaScript (Blob)"
    return NON_DECLENCHEE, ""


# ---------------------------------------------------------------- assemblage
def analyser(html, url_page, marques):
    """Calcule les 8 métriques d'une page : {métrique: (état, raison)}."""
    soup = BeautifulSoup(html, "html.parser")
    domaine_page = domaine_de_url(url_page)
    champs = champs_mot_de_passe(soup)
    forms = formulaires(champs)
    sans_liste = (NON_MESURABLE, "liste de marques introuvable")
    return {
        "P1": p1(champs),
        "P2": p2(forms, url_page, domaine_page),
        "P3": p3(champs, forms, url_page),
        "P5": p5(soup, domaine_page, marques) if marques else sans_liste,
        "P6": p6(soup, url_page, domaine_page, marques) if marques else sans_liste,
        "P12": p12(soup, url_page, domaine_page),
        "P14": p14(soup, url_page, domaine_page),
        "P17": p17(soup, url_page),
    }


def ligne(entree, marques, args):
    """Une ligne au format commun : collecte (ou lecture du fichier), puis les 8 métriques."""
    url = refang(entree["url_defanged"])
    if "://" not in url:
        url = "http://" + url
    if entree.get("fichier_html"):
        html = Path(entree["fichier_html"]).read_text(encoding="utf-8", errors="replace")
        c = {"etat": "fichier", "code": "na", "url_finale": url, "redirections": "na", "html": html, "detail": ""}
    else:
        c = collecter(url, args.timeout, args.taille_max)
    erreur = ""
    if c["etat"] in ("lue", "fichier"):
        resultats = analyser(c["html"], c["url_finale"], marques)
    else:
        erreur = f"collecte : {c['detail'] or c['etat']}"
        resultats = {m: (NON_MESURABLE, erreur) for m in METRIQUES}
    metriques = {m: metrique({DECLENCHEE: True, NON_DECLENCHEE: False}.get(e), detail=raison)
                 for m, (e, raison) in resultats.items()}
    hote = urlsplit(c["url_finale"]).hostname or ""
    cible = {k: entree[k] for k in ("cible_test", "attendu") if entree.get(k)}
    info = {"collecte": c["etat"], "code_http": c["code"], "url_finale": defanger(c["url_finale"]),
            "redirections": c["redirections"]}
    return ligne_sortie({"id": entree.get("id", ""), "url_defanged": entree["url_defanged"], **cible},
                        "page_features", metriques, hote=sur(hote), domaine=sur(domaine_de_url(c["url_finale"])),
                        erreur=erreur, info=info)


def verifier(lignes):
    """Compare les métriques déclenchées à cible_test, affiche les écarts et renvoie leur nombre."""
    ecarts = 0
    for r in lignes:
        attendu = {m for m in r.get("cible_test", "").split(";") if m}
        obtenu = {m for m in METRIQUES if r[m] == DECLENCHEE}
        illisibles = [m for m in METRIQUES if r[m] == NON_MESURABLE]
        if attendu != obtenu or illisibles:
            ecarts += 1
            ordre = lambda ms: ";".join(sorted(ms, key=lambda m: (len(m), m))) or "-"
            suite = f" | non mesurable : {','.join(illisibles)}" if illisibles else ""
            print(f"ECART {r['id']} : attendu {ordre(attendu)} | obtenu {ordre(obtenu)}{suite}")
    print(f"{len(lignes) - ecarts}/{len(lignes)} pages conformes à cible_test")
    return ecarts


def afficher(r):
    print(f"{r['url_defanged']}  [collecte : {r['collecte']}]")
    for m in METRIQUES:
        print(f"   {m:<4}{LIBELLES[r[m]]}")
    raisons = [f"{m}: {r[m + '_detail']}" for m in METRIQUES if r[m + "_detail"]]
    if r["erreur"]:
        raisons = [r["erreur"]] + [x for x in raisons if r["erreur"] not in x]
    if raisons:
        print(f"   {' | '.join(raisons)}")
    print()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("urls", nargs="*", help="URL à analyser (réseau : VM seulement)")
    ap.add_argument("--csv", help="fichier CSV d'entrée")
    ap.add_argument("--colonne", default="url_defanged", help="colonne des URL dans le CSV")
    ap.add_argument("--fichier", help="fichier HTML local à analyser, sans réseau")
    ap.add_argument("--url-fictive", help="adresse que la page du --fichier est censée avoir")
    ap.add_argument("--sortie", help="CSV de sortie (sinon affichage à l'écran)")
    ap.add_argument("--reference", default=str(DOSSIER_REF), help="dossier data/reference (liste des marques)")
    ap.add_argument("--timeout", type=float, default=10, help="délai maximal par page, en secondes")
    ap.add_argument("--taille-max", type=int, default=2_000_000, help="taille maximale lue par page, en octets")
    ap.add_argument("--verifier", action="store_true", help="compare le résultat à la colonne cible_test du CSV")
    ap.add_argument("--i-am-in-vm", action="store_true", help="confirme que le script tourne dans la VM d'analyse")
    a = ap.parse_args()

    if a.verifier and not a.csv:
        ap.error("--verifier s'utilise avec --csv")
    if a.csv:
        base = Path(a.csv).parent
        with open(a.csv, encoding="utf-8") as f:
            lecteur = csv.DictReader(f)
            if a.verifier and "cible_test" not in (lecteur.fieldnames or []):
                ap.error("--verifier demande une colonne cible_test dans le CSV")
            entrees = [{"id": l.get("id", ""), "url_defanged": l[a.colonne], "cible_test": l.get("cible_test", ""),
                        "fichier_html": str(base / l["fichier_html"]) if l.get("fichier_html") else ""}
                       for l in lecteur]
    elif a.fichier:
        if not a.url_fictive:
            ap.error("--fichier demande --url-fictive")
        entrees = [{"url_defanged": a.url_fictive, "fichier_html": a.fichier}]
    else:
        entrees = [{"url_defanged": u} for u in a.urls]
    if not entrees:
        ap.error("rien à analyser")
    if any(not e.get("fichier_html") for e in entrees) and not a.i_am_in_vm:
        ap.error("la collecte réseau est réservée à la VM d'analyse : ajouter --i-am-in-vm dans la VM, "
                 "ou fournir des fichiers HTML (--fichier, ou colonne fichier_html)")

    marques = charger_marques(a.reference)
    if not marques:
        print(f"Liste de marques introuvable dans {a.reference} : P5 et P6 seront non_mesurable.", file=sys.stderr)
    lignes = [ligne(e, marques, a) for e in entrees]

    if a.sortie:
        ecrire_sortie(lignes, a.sortie)
        print(f"{len(lignes)} page(s) analysée(s) -> {a.sortie}")
    elif not a.verifier:
        for r in lignes:
            afficher(r)
    if a.verifier:
        sys.exit(1 if verifier(lignes) else 0)


if __name__ == "__main__":
    main()
