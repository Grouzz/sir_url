#!/usr/bin/env bash
# chercher_connexion.sh - Cherche la page de connexion de chaque site LEGITIME d'un CSV
#
# A lancer DANS LA VM, dans le dossier qui contient le CSV :
#   bash chercher_connexion.sh 50_legitimes_v0.csv
#
# Pour chaque URL, le script telecharge la page d'accueil dans un conteneur jetable
# (meme pare-feu que check_urls_up.py) et repere :
#   - un formulaire avec mot de passe sur la page elle-meme (la page est deja une page de connexion)
#   - sinon les liens du meme site dont l'adresse ou le texte evoque une connexion
# Resultat : candidats_connexion.csv (a verifier a la main avant de modifier le jeu de test).
# Les lignes dont le label n'est pas "legitime" sont ignorees : ce script ne doit pas
# servir a ouvrir des pages de phishing.

set -euo pipefail

if [[ $# -lt 1 || ! -f "$1" ]]; then
  echo "Usage : bash chercher_connexion.sh fichier.csv   (le CSV doit etre dans le dossier courant)"
  exit 1
fi
CSV=$(basename "$1")

docker run --rm -i \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" \
  --memory 1g --pids-limit 256 \
  -v "$(pwd)":/data -w /data \
  python:3-slim python3 - "$CSV" <<'PY'
import csv, re, sys, urllib.request, urllib.parse
from html.parser import HTMLParser
from concurrent.futures import ThreadPoolExecutor

FORT = re.compile(r"login|log-in|signin|sign-in|connexion|se-connecter|seconnecter|"
                  r"identification|authentif|/auth|(?<![a-z])sso(?![a-z])|/connect", re.I)
MOYEN = re.compile(r"mon-compte|moncompte|my-account|myaccount|/account|/compte|"
                   r"espace-client|espaceclient|espace-perso|mon-espace|client", re.I)
TEXTE = re.compile(r"connexion|se connecter|s'identifier|identifiez|log ?in|sign ?in|"
                   r"mon compte|my account|espace client|mon espace", re.I)
EXCLU = re.compile(r"logout|log-out|signout|sign-out|deconnexion|d%C3%A9connexion|"
                   r"password|mot-de-passe|oubli|forgot|register|inscription|signup|sign-up", re.I)
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

def refang(u):
    return u.replace("hxxp", "http").replace("[.]", ".").strip()

def base(host):
    p = host.lower().split(".")
    n = 3 if len(p) > 2 and p[-2] in ("co", "com", "gouv", "ac", "org", "net") and len(p[-1]) == 2 else 2
    return ".".join(p[-n:])

class P(HTMLParser):
    def __init__(self):
        super().__init__(); self.liens = []; self.mdp = False; self.a = None; self.txt = ""
    def handle_starttag(self, t, attrs):
        d = dict(attrs)
        if t == "input" and (d.get("type") or "").lower() == "password":
            self.mdp = True
        if t == "a" and d.get("href"):
            self.a = d["href"]; self.txt = (d.get("aria-label") or "") + " " + (d.get("title") or "")
    def handle_data(self, data):
        if self.a is not None: self.txt += " " + data
    def handle_endtag(self, t):
        if t == "a" and self.a is not None:
            self.liens.append((self.a, " ".join(self.txt.split())[:80])); self.a = None

def chercher(row):
    url = refang(row["url_defanged"])
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "fr,en"})
        with urllib.request.urlopen(req, timeout=10) as r:
            final = r.geturl(); html = r.read(1_500_000).decode("utf-8", "replace")
    except Exception as e:
        return row["id"], url, "erreur", "", type(e).__name__
    p = P()
    try: p.feed(html)
    except Exception: pass
    if p.mdp:
        return row["id"], url, "page_actuelle", final, "formulaire mot de passe sur la page"
    b = base(urllib.parse.urlsplit(final).hostname or "")
    best, score_max = None, 0
    for href, txt in p.liens:
        if href.startswith(("mailto:", "tel:", "javascript:", "#")): continue
        abs_ = urllib.parse.urljoin(final, href)
        h = urllib.parse.urlsplit(abs_).hostname or ""
        if not (h == b or h.endswith("." + b)): continue
        if EXCLU.search(abs_): continue
        s = 3 * bool(FORT.search(abs_)) + 2 * bool(TEXTE.search(txt)) + bool(MOYEN.search(abs_))
        if s > score_max: best, score_max = (abs_, txt), s
    if best and score_max >= 2:
        return row["id"], url, "lien", best[0], best[1]
    return row["id"], url, "aucune", "", "rien trouve (site sans compte, ou menu en JavaScript)"

def defang(u):
    return u.replace("http", "hxxp", 1).replace(".", "[.]") if u else ""

rows = [r for r in csv.DictReader(open(sys.argv[1], encoding="utf-8"))
        if r.get("label", "").strip().lower() == "legitime"]
with ThreadPoolExecutor(8) as ex:
    res = list(ex.map(chercher, rows))

with open("candidats_connexion.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["id", "url_defanged", "resultat", "candidat_defanged", "indice"])
    for i, u, k, c, t in res:
        w.writerow([i, defang(u), k, defang(c), t])

trouve = []
for i, u, k, c, t in res:
    if k == "lien":
        s = urllib.parse.urlsplit(c)
        court = (s.hostname if s.hostname != urllib.parse.urlsplit(u).hostname else "") + s.path
        trouve.append("%s  %s" % (i, court[:70]))
    elif k == "page_actuelle":
        trouve.append("%s  (la page d'accueil est deja une page de connexion)" % i)
print("=== Pages de connexion trouvees ===")
print("\n".join(trouve))
for k in ("aucune", "erreur"):
    print("\n=== %s ===" % k)
    print(" ".join(r[0] for r in res if r[2] == k))
from collections import Counter
print("\n", dict(Counter(r[2] for r in res)))
print("Resultats ecrits dans : candidats_connexion.csv")
PY
