#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
observer_certificats.py : observation PASSIVE des certificats TLS d'un jeu d'URL via crt.sh
(journaux Certificate Transparency). Compare les URL de phishing et les URL legitimes.

PASSIF : le script n'envoie AUCUNE requete aux sites du jeu. Il interroge uniquement crt.sh
(un annuaire public des certificats). Il peut donc tourner hors VM, sur n'importe quelle machine
avec Python 3.6+ (bibliotheque standard uniquement) et un acces a https://crt.sh.

Usage :
    python3 observer_certificats.py --phishing urls_phishing_up.csv --legit 50_legitimes_v0.csv
    python3 observer_certificats.py --phishing p.csv --legit l.csv --out resultats_certs --delay 4
    python3 observer_certificats.py --phishing p.csv --legit l.csv --offline   # refait le rapport depuis le cache

Entrees : CSV avec une colonne url_defanged (ou url). Une colonne `label` (phishing/legitime)
est utilisee si presente ; sinon le label vient de l'option (--phishing / --legit).
Sorties (dans --out, defaut "certificats_resultats") :
    certificats_par_url.csv       une ligne par URL (CA, dates, nombre de certificats, partage...)
    certificats_reutilises.csv    certificats couvrant plusieurs domaines ou presents sur plusieurs URL du jeu
    rapport_certificats.md        comparaison legitimes / malveillantes (tableaux + tests de Fisher)
    cache_crtsh/                  reponses brutes de crt.sh (reprise possible, rien n'est redemande)

Limites a connaitre (rappelees dans le rapport) :
  - crt.sh est lent et renvoie souvent 502/503 : le script reessaie, met en cache, et distingue
    « aucun certificat trouve » de « erreur crt.sh » (les erreurs sont exclues des statistiques).
  - on interroge le nom exact et le domaine enregistre ; un certificat joker (*.domaine) qui ne liste
    pas aussi le domaine nu peut etre manque.
  - les sites sur plateformes partagees / DNS dynamique ont des certificats mutualises : ils sont
    comptes a part et exclus des statistiques d'age.
"""
import argparse
import collections
import csv
import hashlib
import json
import os
import re
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

UA = "SIR-INSA-research/1.0 (etude passive Certificate Transparency)"

# Plateformes d'hebergement partage / sous-domaines gratuits / DNS dynamique : leur certificat est
# generalement mutualise (joker de la plateforme), l'age du "domaine" n'a pas de sens.
SHARED_SUFFIXES = (
    "us.cc", "mybluehost.me", "bolt.host", "cpanel.site", "ionoscloud.com", "zapto.org", "duckdns.org",
    "serveirc.com", "serveftp.com", "hopto.org", "ddns.net", "no-ip.org", "myftp.org", "sytes.net",
    "github.io", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "vercel.app", "netlify.app",
    "herokuapp.com", "blogspot.com", "weebly.com", "wixsite.com", "000webhostapp.com", "glitch.me",
    "r2.dev", "cloudfront.net", "amazonaws.com", "azurewebsites.net", "onrender.com", "fly.dev",
    "surge.sh", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "wordpress.com", "square.site",
    "godaddysites.com", "ukit.me", "web.core.windows.net", "repl.co", "replit.app", "framer.app",
)
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "nom", "asso", "gouv"}

FAMILIES = [  # (motif dans "organisation CN", famille)
    ("let's encrypt", "Let's Encrypt"), ("isrg", "Let's Encrypt"), ("zerossl", "ZeroSSL"),
    ("google trust", "Google Trust Services"), ("cloudflare", "Cloudflare"),
    ("digicert", "DigiCert"), ("geotrust", "DigiCert"), ("rapidssl", "DigiCert"), ("thawte", "DigiCert"),
    ("sectigo", "Sectigo"), ("comodo", "Sectigo"), ("usertrust", "Sectigo"), ("cpanel", "cPanel AutoSSL"),
    ("globalsign", "GlobalSign"), ("amazon", "Amazon"), ("microsoft", "Microsoft"),
    ("godaddy", "GoDaddy"), ("starfield", "GoDaddy"), ("entrust", "Entrust"), ("buypass", "Buypass"),
    ("ssl.com", "SSL.com"), ("actalis", "Actalis"), ("certum", "Certum"), ("trustasia", "TrustAsia"),
    ("gandi", "Gandi"), ("ovh", "OVH"), ("ionos", "IONOS"), ("harica", "HARICA"),
]
AUTO_FREE = {"Let's Encrypt", "ZeroSSL", "Google Trust Services", "Buypass", "cPanel AutoSSL", "Cloudflare"}


# --------------------------------------------------------------------------- utilitaires
def refang(s):
    s = s.strip().strip("\"'<>")
    s = re.sub(r"^hxxp", "http", s, flags=re.I)
    return s.replace("[.]", ".").replace("(.)", ".")


def host_and_scheme(url):
    u = urllib.parse.urlsplit(refang(url))
    return (u.hostname or "").lower().rstrip("."), u.scheme.lower()


def registered_domain(host):
    """Retourne (domaine_enregistre, plateforme_partagee)."""
    host = host.lower()
    if re.match(r"^[\d.]+$", host):
        return host, False
    parts = host.split(".")
    for suf in sorted(SHARED_SUFFIXES, key=len, reverse=True):
        if host == suf:
            return host, True
        if host.endswith("." + suf):
            rest = host[: -len(suf) - 1].split(".")
            return rest[-1] + "." + suf, True
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:]), False
    return ".".join(parts[-2:]), False


def parse_ts(s):
    if not s:
        return None
    s = s.strip().replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def issuer_org(issuer_name):
    m = re.search(r'(?:^|,\s*)O=(?:"([^"]+)"|([^,]+))', issuer_name or "")
    if m:
        return (m.group(1) or m.group(2)).strip()
    m = re.search(r"CN=([^,]+)", issuer_name or "")
    return m.group(1).strip() if m else "inconnue"


def issuer_family(issuer_name):
    low = (issuer_name or "").lower()
    for pat, fam in FAMILIES:
        if pat in low:
            return fam
    return issuer_org(issuer_name)


def pct(a, b):
    return "%d %%" % round(100.0 * a / b) if b else "-"


def percentile(vals, p):
    v = sorted(vals)
    if not v:
        return None
    k = (len(v) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def _comb(n, k):
    if k < 0 or k > n:
        return 0
    r = 1
    for i in range(1, k + 1):
        r = r * (n - k + i) // i
    return r


def fisher_exact(a, b, c, d):
    """Test exact de Fisher bilateral sur [[a, b], [c, d]]."""
    n1, n2, k = a + b, c + d, a + c
    N = n1 + n2
    if N == 0 or n1 == 0 or n2 == 0:
        return 1.0
    tot = float(_comb(N, k))

    def p(x):
        return _comb(n1, x) * _comb(n2, k - x) / tot

    p0 = p(a)
    return min(1.0, sum(p(x) for x in range(max(0, k - n2), min(n1, k) + 1) if p(x) <= p0 * (1 + 1e-9)))


# --------------------------------------------------------------------------- crt.sh
def crtsh_query(identity, a):
    """Retourne (liste_de_certificats | None, statut) ; statut = ok | cache | erreur | non_interroge."""
    os.makedirs(a.cache_dir, exist_ok=True)
    safe = re.sub(r"[^a-z0-9.-]", "_", identity.lower())[:80]
    path = os.path.join(a.cache_dir, "%s-%s.json" % (safe, hashlib.sha1(identity.encode()).hexdigest()[:8]))
    if os.path.exists(path) and not a.refresh:
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)["records"], "cache"
        except (OSError, ValueError, KeyError):
            pass
    if a.offline:
        return None, "non_interroge"
    url = "%s/?%s" % (a.base_url.rstrip("/"), urllib.parse.urlencode({"q": identity, "output": "json"}))
    last = ""
    for attempt in range(a.retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=a.timeout) as resp:
                data = resp.read(80 * 1024 * 1024)
            text = data.decode("utf-8", "replace").strip()
            records = json.loads(text) if text else []
            if not isinstance(records, list):
                raise ValueError("reponse inattendue")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"q": identity, "fetched": datetime.utcnow().isoformat(), "records": records}, f)
            time.sleep(a.delay)
            return records, "ok"
        except urllib.error.HTTPError as e:
            last = "HTTP %s" % e.code
        except (urllib.error.URLError, ValueError, OSError) as e:
            last = "%s" % (getattr(e, "reason", None) or e)
        time.sleep(max(a.delay, 1.0) * (2 ** attempt))
    print("    crt.sh : echec pour %s (%s)" % (identity, last), file=sys.stderr)
    return None, "erreur"


def normalise(r):
    names = [n.strip().lower() for n in (r.get("name_value") or "").split("\n") if n.strip()]
    serial = (r.get("serial_number") or "").lower()
    return {
        "key": "%s|%s" % (serial or "id" + str(r.get("id")), r.get("issuer_ca_id")),
        "serial": serial, "issuer_name": r.get("issuer_name") or "",
        "org": issuer_org(r.get("issuer_name")), "family": issuer_family(r.get("issuer_name")),
        "nb": parse_ts(r.get("not_before")), "na": parse_ts(r.get("not_after")),
        "logged": parse_ts(r.get("entry_timestamp")), "names": names, "cn": r.get("common_name") or "",
    }


def san_domains(names):
    doms = set()
    for n in names:
        n = n[2:] if n.startswith("*.") else n
        if n.endswith("cloudflaressl.com"):
            continue
        doms.add(registered_domain(n)[0])
    return doms


# --------------------------------------------------------------------------- analyse
def ref_date(row):
    for col in ("date_test", "date_verification", "date_collecte"):
        d = parse_ts((row.get(col) or "")[:10])
        if d:
            return d
    return datetime.utcnow()


def load_rows(path, default_label):
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
        rows = list(csv.DictReader(f))
    col = "url_defanged" if rows and "url_defanged" in rows[0] else "url"
    out = []
    for r in rows:
        host, scheme = host_and_scheme(r.get(col, ""))
        if not host:
            continue
        lab = (r.get("label") or default_label).strip().lower()
        lab = "phishing" if lab.startswith(("phish", "malw")) else "legitime"
        reg, shared = registered_domain(host)
        out.append({"id": r.get("id", ""), "label": lab, "host": host, "scheme": scheme, "reg": reg,
                    "shared": shared, "ref": ref_date(r), "url": r.get(col, "")})
    return out


def analyse_row(row, a, state):
    queries = [row["host"]] + ([row["reg"]] if row["reg"] != row["host"] else [])
    merged, errors, statuses = {}, 0, []
    for q in queries:
        if q not in state:
            state[q] = crtsh_query(q, a)
        recs, st = state[q]
        statuses.append(st)
        if recs is None:
            errors += 1
            continue
        for r in recs:
            c = normalise(r)
            c["via"] = "hote" if q == row["host"] else "domaine"
            merged.setdefault(c["key"], c)
    res = {"id": row["id"], "label": row["label"], "url_defanged": row["url"], "hote": row["host"],
           "schema": row["scheme"], "domaine_enregistre": row["reg"],
           "plateforme_partagee": "oui" if row["shared"] else "non"}
    if errors == len(queries):
        res["statut_ct"] = "non_interroge" if "non_interroge" in statuses else "erreur_crtsh"
        return res, {}
    certs = list(merged.values())
    res["statut_ct"] = "ok" if certs else "aucun_certificat"
    res["erreur_partielle"] = "oui" if errors else "non"
    res["n_certificats"] = len(certs)
    if not certs:
        return res, {}
    ref = row["ref"]
    nbs = [c["nb"] for c in certs if c["nb"]]
    logged = [c["logged"] for c in certs if c["logged"]]
    first_nb = min(nbs) if nbs else None
    first_log = min(logged) if logged else first_nb
    last = max(certs, key=lambda c: c["nb"] or datetime.min)
    valid_at = [c for c in certs if c["nb"] and c["na"] and c["nb"] <= ref <= c["na"]]
    multi = [c for c in certs if len(san_domains(c["names"])) >= 2]
    cf = [c for c in certs if any(n.endswith("cloudflaressl.com") for n in c["names"])]
    fams = collections.Counter(c["family"] for c in certs)
    res.update({
        "premier_cert_not_before": first_nb.strftime("%Y-%m-%d") if first_nb else "",
        "premiere_apparition_ct": first_log.strftime("%Y-%m-%d") if first_log else "",
        "age_premier_cert_jours": (ref - first_log).days if first_log else "",
        "dernier_cert_not_before": last["nb"].strftime("%Y-%m-%d") if last["nb"] else "",
        "ca_dernier_cert": last["org"], "famille_ca_dernier": last["family"],
        "ca_gratuite_auto": "oui" if last["family"] in AUTO_FREE else "non",
        "familles_ca": "; ".join("%s (%d)" % kv for kv in fams.most_common()),
        "duree_validite_jours": (last["na"] - last["nb"]).days if last["nb"] and last["na"] else "",
        "certs_90_derniers_jours": sum(1 for c in certs if c["nb"] and 0 <= (ref - c["nb"]).days <= 90),
        "cert_valide_a_la_date": "oui" if valid_at else "non",
        "nb_noms_san_dernier": len(last["names"]),
        "cert_multi_domaines": "oui" if multi else "non",
        "cert_cloudflare_partage": "oui" if cf else "non",
        "cert_via_domaine_seul": "oui" if all(c["via"] == "domaine" for c in certs) else "non",
    })
    return res, merged


def run(a):
    rows = []
    if a.phishing:
        rows += load_rows(a.phishing, "phishing")
    if a.legit:
        rows += load_rows(a.legit, "legitime")
    if not rows:
        sys.exit("Aucune URL lue.")
    os.makedirs(a.out, exist_ok=True)
    a.cache_dir = a.cache_dir or os.path.join(a.out, "cache_crtsh")
    state, results, certs_by_row = {}, [], []
    todo = len({q for r in rows for q in [r["host"], r["reg"]]})
    print("%d URL, environ %d requetes crt.sh (reprise automatique, cache : %s)"
          % (len(rows), todo, a.cache_dir), file=sys.stderr)
    for i, row in enumerate(rows, 1):
        res, merged = analyse_row(row, a, state)
        results.append(res)
        certs_by_row.append((row, merged))
        print("[%d/%d] %-9s %-10s %s" % (i, len(rows), row["label"], res["statut_ct"], row["host"][:60]),
              file=sys.stderr)

    # -- reutilisation : (a) certificat dont le SAN couvre >= 2 domaines, (b) meme certificat sur >= 2 domaines du jeu
    by_cert = collections.defaultdict(list)
    for row, merged in certs_by_row:
        for k, c in merged.items():
            by_cert[k].append((row, c))
    reuse = []
    for k, lst in by_cert.items():
        c = lst[0][1]
        n_dom = len(san_domains(c["names"]))
        in_set = len({r["reg"] for r, _ in lst}) >= 2
        if n_dom >= 2 or in_set:
            typ = " + ".join(t for t, ok in (("multi-domaines", n_dom >= 2), ("partage dans le jeu", in_set)) if ok)
            users = sorted({(r["id"], r["label"], r["host"]) for r, _ in lst})
            reuse.append((typ, c, n_dom, users))
    shared_keys = {k for k, lst in by_cert.items() if len({r["reg"] for r, _ in lst}) >= 2}
    for res, (row, merged) in zip(results, certs_by_row):
        res["cert_partage_dans_jeu"] = "oui" if any(k in shared_keys for k in merged) else (
            "non" if merged else "")

    # -- ecriture des CSV
    fields = ["id", "label", "url_defanged", "hote", "schema", "domaine_enregistre", "plateforme_partagee",
              "statut_ct", "erreur_partielle", "n_certificats", "premier_cert_not_before",
              "premiere_apparition_ct", "age_premier_cert_jours", "dernier_cert_not_before",
              "ca_dernier_cert", "famille_ca_dernier", "ca_gratuite_auto", "familles_ca",
              "duree_validite_jours", "certs_90_derniers_jours", "cert_valide_a_la_date",
              "nb_noms_san_dernier", "cert_multi_domaines", "cert_cloudflare_partage",
              "cert_partage_dans_jeu", "cert_via_domaine_seul"]
    with open(os.path.join(a.out, "certificats_par_url.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, restval="", extrasaction="ignore")
        w.writeheader()
        w.writerows(results)
    with open(os.path.join(a.out, "certificats_reutilises.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["type", "serial", "autorite", "not_before", "not_after", "nb_domaines_san",
                    "exemples_san", "urls_du_jeu (id:label:hote)"])
        for typ, c, nd, users in reuse:
            w.writerow([typ, c["serial"], c["org"], c["nb"].strftime("%Y-%m-%d") if c["nb"] else "",
                        c["na"].strftime("%Y-%m-%d") if c["na"] else "", nd, " | ".join(c["names"][:6]),
                        " ; ".join("%s:%s:%s" % u for u in users)])
    report = build_report(results, a)
    with open(os.path.join(a.out, "rapport_certificats.md"), "w", encoding="utf-8") as f:
        f.write(report)
    print("\nFichiers ecrits dans %s/ : certificats_par_url.csv, certificats_reutilises.csv, "
          "rapport_certificats.md" % a.out, file=sys.stderr)


# --------------------------------------------------------------------------- rapport
def md_table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(str(x) for x in r) + " |" for r in rows]
    return "\n".join(out)


def build_report(results, a):
    P = [r for r in results if r["label"] == "phishing"]
    L = [r for r in results if r["label"] == "legitime"]
    L_ = {"phishing": P, "legitime": L}
    out = ["# Observation passive des certificats (crt.sh)", "",
           "Genere le %s. Aucune requete n'a ete envoyee aux sites : seules des requetes vers crt.sh "
           "ont ete faites (ou le cache a ete relu)." % datetime.now().strftime("%Y-%m-%d %H:%M"), ""]

    # couverture
    rows = []
    for lab, lst in (("phishing", P), ("legitime", L)):
        c = collections.Counter(r["statut_ct"] for r in lst)
        rows.append([lab, len(lst), sum(1 for r in lst if r["schema"] == "http"), c["ok"],
                     c["aucun_certificat"], c["erreur_crtsh"] + c["non_interroge"],
                     sum(1 for r in lst if r["plateforme_partagee"] == "oui")])
    out += ["## 1. Couverture", "", md_table(
        ["Jeu", "URL", "dont en HTTP", "Avec certificat", "Aucun certificat trouve",
         "Erreur crt.sh / non interroge", "Plateforme partagee"], rows), "",
        "Les statistiques ci-dessous portent sur les URL **en HTTPS** dont crt.sh a repondu. "
        "Les erreurs crt.sh sont exclues : relancez le script pour les completer (le cache evite de tout "
        "redemander).", ""]

    def valid(lst):  # HTTPS + reponse crt.sh obtenue
        return [r for r in lst if r["schema"] == "https" and r["statut_ct"] in ("ok", "aucun_certificat")]

    def own(lst):  # avec certificat, hors plateforme partagee
        return [r for r in valid(lst) if r["statut_ct"] == "ok" and r["plateforme_partagee"] == "non"]

    def num(lst, col):
        return [float(r[col]) for r in lst if r.get(col) not in ("", None)]

    # indicateurs binaires
    feats = [
        ("Au moins un certificat dans crt.sh", valid, lambda r: r["statut_ct"] == "ok"),
        ("Sur une plateforme partagee / DNS dynamique", valid, lambda r: r["plateforme_partagee"] == "oui"),
        ("Dernier certificat d'une CA gratuite/automatisee", own, lambda r: r["ca_gratuite_auto"] == "oui"),
        ("Dernier certificat Let's Encrypt", own, lambda r: r["famille_ca_dernier"] == "Let's Encrypt"),
        ("Premier certificat il y a moins de 30 jours", own, lambda r: _lt(r, 30)),
        ("Premier certificat il y a moins de 90 jours", own, lambda r: _lt(r, 90)),
        ("Premier certificat il y a moins d'un an", own, lambda r: _lt(r, 365)),
        ("Un seul certificat en tout", own, lambda r: r["n_certificats"] == 1),
        ("Certificat multi-domaines (SAN sur >= 2 domaines)", own, lambda r: r["cert_multi_domaines"] == "oui"),
        ("Certificat Cloudflare partage", own, lambda r: r["cert_cloudflare_partage"] == "oui"),
        ("Meme certificat sur plusieurs domaines du jeu", own, lambda r: r.get("cert_partage_dans_jeu") == "oui"),
        ("Aucun certificat valide a la date du test", own, lambda r: r["cert_valide_a_la_date"] == "non"),
    ]
    rows = []
    for name, sel, f in feats:
        sp, sl = sel(P), sel(L)
        kp, kl = sum(1 for r in sp if f(r)), sum(1 for r in sl if f(r))
        p = fisher_exact(kp, len(sp) - kp, kl, len(sl) - kl) if sp and sl else None
        rows.append([name, "%d/%d (%s)" % (kp, len(sp), pct(kp, len(sp))),
                     "%d/%d (%s)" % (kl, len(sl), pct(kl, len(sl))), "%.3f" % p if p is not None else "-"])
    out += ["## 2. Comparaison legitimes / phishing", "",
            md_table(["Indicateur", "Phishing", "Legitimes", "p (Fisher)"], rows), "",
            "`p` est un test exact de Fisher bilateral, **indicatif** : avec une cinquantaine d'URL par jeu, "
            "seuls les ecarts nets sont fiables, et on teste plusieurs indicateurs a la fois.", ""]

    # numeriques
    rows = []
    for name, col in (("Age du premier certificat (jours)", "age_premier_cert_jours"),
                      ("Nombre de certificats", "n_certificats"),
                      ("Duree de validite du dernier certificat (jours)", "duree_validite_jours"),
                      ("Certificats emis sur les 90 derniers jours", "certs_90_derniers_jours"),
                      ("Noms dans le SAN du dernier certificat", "nb_noms_san_dernier")):
        cells = [name]
        for lst in (own(P), own(L)):
            v = num(lst, col)
            cells.append("mediane %.0f [Q1 %.0f ; Q3 %.0f] (n=%d)" % (
                statistics.median(v), percentile(v, 25), percentile(v, 75), len(v)) if v else "-")
        rows.append(cells)
    out += ["## 3. Valeurs numeriques (domaines propres avec certificat)", "",
            md_table(["Mesure", "Phishing", "Legitimes"], rows), ""]

    # tranches d'age
    buckets = [("< 7 jours", 0, 7), ("7 a 29 jours", 7, 30), ("30 a 89 jours", 30, 90),
               ("90 a 364 jours", 90, 365), ("1 a 3 ans", 365, 1095), ("> 3 ans", 1095, 10 ** 9)]
    rows = []
    for name, lo, hi in buckets:
        cells = [name]
        for lst in (own(P), own(L)):
            v = num(lst, "age_premier_cert_jours")
            cells.append("%d (%s)" % (sum(1 for x in v if lo <= x < hi), pct(sum(1 for x in v if lo <= x < hi), len(v))))
        rows.append(cells)
    out += ["### Age du premier certificat (premiere apparition dans les journaux CT)", "",
            md_table(["Tranche", "Phishing", "Legitimes"], rows), ""]

    # autorites
    for title, key in (("Autorite du dernier certificat (famille)", "famille_ca_dernier"),
                       ("Organisation de la CA du dernier certificat", "ca_dernier_cert")):
        cp, cl = (collections.Counter(r[key] for r in own(x)) for x in (P, L))
        names = [n for n, _ in (cp + cl).most_common(12)]
        out += ["### " + title, "", md_table(["Autorite", "Phishing", "Legitimes"],
                [[n, "%d (%s)" % (cp[n], pct(cp[n], len(own(P)))),
                  "%d (%s)" % (cl[n], pct(cl[n], len(own(L))))] for n in names]), ""]

    # cas notables
    rec = sorted((r for r in own(P) if _lt(r, 30)), key=lambda r: float(r["age_premier_cert_jours"]))
    if rec:
        out += ["## 4. URL de phishing dont le premier certificat a moins de 30 jours", "",
                md_table(["id", "hote", "age (j)", "CA"], [[r["id"], r["hote"], r["age_premier_cert_jours"],
                                                            r["famille_ca_dernier"]] for r in rec]), ""]
    out += ["## 5. Reutilisation", "",
            "Voir `certificats_reutilises.csv` (certificats dont le SAN couvre plusieurs domaines, "
            "ou presents sur plusieurs domaines du jeu).", "",
            "## 6. Limites", "",
            "- Un certificat n'est pas un indice de malveillance en soi : Let's Encrypt et les CA "
            "automatisees sont aussi tres utilisees par des sites legitimes.",
            "- L'age du premier certificat est celui du **nom interroge** (hote ou domaine enregistre) ; "
            "un domaine ancien peut avoir ete detourne, et un site legitime recent aura un certificat recent.",
            "- Les sites sur plateformes partagees ont des certificats mutualises : exclus des statistiques d'age.",
            "- Les URL en HTTP n'ont en general pas de certificat : exclues des comparaisons.",
            "- Jeux de petite taille, tirage non aleatoire pour le phishing (sources et fraicheur) : "
            "les differences observees decrivent ce jeu, pas la population des URL.", ""]
    return "\n".join(out)


def _lt(r, days):
    try:
        return float(r["age_premier_cert_jours"]) < days
    except (ValueError, KeyError, TypeError):
        return False


def main():
    ap = argparse.ArgumentParser(description="Observation passive des certificats (crt.sh)")
    ap.add_argument("--phishing", help="CSV des URL malveillantes")
    ap.add_argument("--legit", help="CSV des URL legitimes")
    ap.add_argument("--out", default="certificats_resultats", help="dossier de sortie")
    ap.add_argument("--cache-dir", help="cache crt.sh (defaut : <out>/cache_crtsh)")
    ap.add_argument("--delay", type=float, default=3.0, help="pause entre requetes crt.sh, en s (defaut 3)")
    ap.add_argument("--timeout", type=float, default=90.0, help="timeout d'une requete, en s (defaut 90)")
    ap.add_argument("--retries", type=int, default=4, help="essais par requete (defaut 4)")
    ap.add_argument("--refresh", action="store_true", help="ignorer le cache")
    ap.add_argument("--offline", action="store_true", help="ne pas utiliser le reseau (cache seul)")
    ap.add_argument("--base-url", default="https://crt.sh", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if not (a.phishing or a.legit):
        ap.error("indiquez --phishing et/ou --legit")
    run(a)


if __name__ == "__main__":
    main()
