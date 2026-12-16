#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
check_urls_up.py : teste si des URL de phishing sont toujours en ligne.

!!! A EXECUTER UNIQUEMENT DANS LA VM ISOLEE (filtrage reseau strict, VPN/proxy dedie). !!!

Trois modes :
  - test      : python3 check_urls_up.py urls.csv --i-am-in-vm
  - navigateur: python3 check_urls_up.py --web --i-am-in-vm
  - collecte  : python3 check_urls_up.py --collect --target 50 --out urls_phishing_up.csv --i-am-in-vm
                telecharge des URL depuis phishunt, OpenPhish, PhishTank, Phishing.Database (et URLhaus
                avec une cle abuse.ch), normalise et dedoublonne, TESTE chaque URL et n'ajoute au CSV que
                celles qui repondent encore. Le fichier existant est complete, jamais ecrase.

Portable : un seul fichier, Python 3.6+ (bibliotheque standard uniquement), Linux/macOS/Windows.
Deux modes :
  1) Terminal :   python3 check_urls_up.py urls.csv --i-am-in-vm
  2) Navigateur : python3 check_urls_up.py --web --i-am-in-vm
                  puis ouvrir l'adresse affichee (avec jeton) dans N'IMPORTE QUEL navigateur.
                  Sur une VM distante, depuis votre poste :  ssh -L 8765:127.0.0.1:8765 vm
                  puis ouvrir l'adresse http://127.0.0.1:8765/?t=<jeton> dans votre navigateur.

Entrees acceptees (format detecte automatiquement) :
  - CSV (separateur , ; tab | detecte) avec une colonne dont le nom contient "url" ;
  - fichier texte : une URL par ligne ('#' = commentaire) ;
  - "-" pour lire sur l'entree standard.
  Les URL defanguees (hxxps://exemple[.]com) sont remises en clair automatiquement.

Securite : aucune redirection suivie, 64 Ko max lus par URL, rien ecrit sur disque ni execute,
connexion directe a l'IP resolue, IP privees/locales refusees (SSRF). En mode web : ecoute sur
127.0.0.1 par defaut, jeton secret obligatoire, controle de l'en-tete Host, CSP stricte, sortie
toujours echappee (le titre des pages de phishing n'est jamais interprete comme du HTML).

Statuts :
  UP            reponse 2xx
  UP_REDIRECT   reponse 3xx (cible dans `redirection`, non suivie)
  UP_BLOCKED    401/403/429 (le serveur repond mais refuse : anti-bot, cloaking...)
  SUSPENDED     reponse OK mais page de suspension / parking / defaut detectee
  DOWN_REMOVED  404 / 410
  DOWN_DNS      le nom de domaine ne se resout pas
  DOWN_CONN     resolution OK mais connexion impossible (refus, timeout, TLS)
  SERVER_ERROR  5xx
  BLOCKED_LOCAL IP privee/locale : non contactee
  INVALID       URL non exploitable
"""
import argparse
import csv
import gzip
import io
import ipaddress
import json
import os
import random
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import urlsplit, urlunsplit, urlparse, parse_qs

USER_AGENTS = [
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
]
MAX_BYTES = 65536
MAX_URLS = 1000
MAX_BODY = 2 * 1024 * 1024
SUSPEND_PATTERNS = re.compile(
    r"account\s+suspended|suspended\s+page|this\s+account\s+has\s+been\s+suspended|"
    r"domain\s+(is\s+)?(for\s+sale|parked)|parked\s+(free|domain)|deceptive\s+site|"
    r"phishing\s+(page|site)\s+(removed|reported)|site\s+(has\s+been\s+)?(removed|disabled)|"
    r"coming\s+soon|default\s+web\s+page|welcome\s+to\s+nginx|apache2\s+(ubuntu\s+)?default|"
    r"index\s+of\s+/|compte\s+suspendu|site\s+suspendu|domaine\s+(a\s+vendre|parqu)",
    re.I,
)
COLONNES_AJOUTEES = [
    "statut", "date_test", "ip", "code_http", "redirection",
    "titre", "taille_extrait", "ua_utilise", "erreur",
]


# --------------------------------------------------------------------------- coeur
def refang(s):
    s = s.strip().strip('"\'<>')
    s = re.sub(r"^hxxp", "http", s, flags=re.I)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(/|$)", s, re.I):  # sans schema : on suppose http
        s = "http://" + s
    return s


def is_public_ip(ip):
    a = ipaddress.ip_address(ip.split("%")[0])
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
                or a.is_reserved or a.is_unspecified)


def resolve(host):
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips = []
    for _fam, _t, _p, _c, sa in infos:
        if sa[0] not in ips:
            ips.append(sa[0])
    ips.sort(key=lambda x: ":" in x)  # IPv4 d'abord
    return ips


def http_probe(host, port, scheme, path, ip, ua, timeout):
    """GET brut vers `ip`. Retourne (code, headers, extrait_bytes)."""
    raw = socket.create_connection((ip, port), timeout=timeout)
    try:
        raw.settimeout(timeout)
        sock = raw
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False   # certificats souvent invalides : on veut juste savoir
            ctx.verify_mode = ssl.CERT_NONE  # si le site repond
            sock = ctx.wrap_socket(raw, server_hostname=host)
        default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        hostheader = host if default else "%s:%d" % (host, port)
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
               "Accept: text/html,*/*;q=0.8\r\nAccept-Language: fr-FR,fr;q=0.9,en;q=0.5\r\n"
               "Accept-Encoding: identity\r\nConnection: close\r\n\r\n") % (path, hostheader, ua)
        sock.sendall(req.encode("ascii", "ignore"))
        buf = b""
        deadline = time.time() + timeout * 2  # borne totale (evite les serveurs "slowloris")
        while len(buf) < MAX_BYTES and time.time() < deadline:
            chunk = sock.recv(8192)
            if not chunk:
                break
            buf += chunk
    finally:
        raw.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    m = re.match(r"HTTP/\d(\.\d)?\s+(\d{3})", lines[0] if lines else "")
    if not m:
        raise ValueError("reponse non HTTP")
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.setdefault(k.strip().lower(), v.strip())
    return int(m.group(2)), headers, body[:MAX_BYTES]


def classify(code, body):
    text = body.decode("utf-8", "replace")
    if 200 <= code < 300:
        return "SUSPENDED" if SUSPEND_PATTERNS.search(text) else "UP"
    if 300 <= code < 400:
        return "UP_REDIRECT"
    if code in (401, 403, 429):
        return "UP_BLOCKED"
    if code in (404, 410):
        return "DOWN_REMOVED"
    if code >= 500:
        return "SERVER_ERROR"
    return "UP_BLOCKED"


def check(url, timeout, uas):
    res = {c: "" for c in COLONNES_AJOUTEES}
    res["date_test"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        sp = urlsplit(url)
        if sp.scheme not in ("http", "https") or not sp.hostname:
            raise ValueError("schema/hote invalide")
        host = sp.hostname
        port = sp.port or (443 if sp.scheme == "https" else 80)
        path = (sp.path or "/") + ("?" + sp.query if sp.query else "")
        path = re.sub(r"[\r\n\s]", lambda m: "%%%02X" % ord(m.group(0)), path)
    except ValueError as e:
        res.update(statut="INVALID", erreur=str(e))
        return res

    try:
        ips = resolve(host)
    except (socket.gaierror, UnicodeError) as e:
        res.update(statut="DOWN_DNS", erreur="DNS: %s" % (getattr(e, "strerror", None) or e))
        return res
    if not ips:
        res.update(statut="DOWN_DNS", erreur="aucune adresse")
        return res
    ip = next((i for i in ips if is_public_ip(i)), None)
    res["ip"] = ips[0]
    if ip is None:
        res.update(statut="BLOCKED_LOCAL", erreur="IP privee/locale : non contactee")
        return res
    res["ip"] = ip

    last_err, best = "", None
    for n, ua in enumerate(uas, 1):
        try:
            code, headers, body = http_probe(host, port, sp.scheme, path, ip, ua, timeout)
        except Exception as e:  # timeout, refus, TLS, reponse invalide
            last_err = "%s: %s" % (type(e).__name__, e)
            continue
        statut = classify(code, body)
        t = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        titre = (re.sub(r"\s+", " ", t.group(1).decode("utf-8", "replace")).strip()[:120]
                 if t else "")
        best = dict(statut=statut, code_http=code, redirection=headers.get("location", "")[:200],
                    titre=titre, taille_extrait=len(body), ua_utilise="UA%d" % n, erreur="")
        if statut in ("UP", "UP_REDIRECT", "SUSPENDED"):
            break
    if best:
        res.update(best)
    else:
        res.update(statut="DOWN_CONN", erreur=last_err)
    return res


def default_workers():
    return max(2, min(10, (os.cpu_count() or 2) * 2))


def run_checks(urls, workers, timeout, uas, progress=None):
    results = [None] * len(urls)

    def work(i):
        results[i] = check(urls[i], timeout, uas)
        if progress:
            progress(i, results[i])

    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        list(ex.map(work, range(len(urls))))
    return results


def adaptive_warnings(results):
    """Diagnostics : signale un probleme probable d'environnement plutot que de cibles mortes."""
    w = []
    n = len(results)
    if n >= 5:
        c = Counter(r["statut"] for r in results)
        if c["DOWN_DNS"] / float(n) > 0.9:
            w.append("Plus de 90 % de DOWN_DNS : le DNS de cette machine est peut-etre filtre ou "
                     "coupe (ou la liste est tres ancienne). Testez avec un domaine connu.")
        if c["DOWN_CONN"] / float(n) > 0.9:
            w.append("Plus de 90 % de DOWN_CONN : les ports 80/443 sortants sont probablement "
                     "bloques par le filtrage reseau. Testez avec un site legitime.")
    return w


# --------------------------------------------------------------------------- entrees/sorties
def parse_input(text):
    """Retourne (rows, col_url). Detecte CSV (colonne contenant 'url') ou liste simple."""
    text = text.lstrip("\ufeff")
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if not lines:
        return [], "url"
    first = lines[0]
    if re.search(r"[,;\t|]", first) and re.search(r"url", first, re.I):
        try:
            dialect = csv.Sniffer().sniff(first, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        rdr = csv.DictReader(io.StringIO("\n".join(lines)), dialect=dialect)
        cols = rdr.fieldnames or []
        col = next((c for c in cols if c.strip().lower() == "url_defanged"), None) \
            or next((c for c in cols if c.strip().lower() == "url"), None) \
            or next((c for c in cols if "url" in c.lower()), None)
        if col:
            return [dict(r) for r in rdr], col
    if re.match(r"^\s*url(s)?\s*$", first, re.I):  # liste avec simple en-tete
        lines = lines[1:]
    rows = [{"id": "U%03d" % i, "url": l.strip()} for i, l in enumerate(lines, 1)]
    return rows, "url"


def write_csv(rows, results, fieldnames_extra=COLONNES_AJOUTEES):
    out = io.StringIO()
    fields = list(rows[0].keys()) if rows else []
    fields += [c for c in fieldnames_extra if c not in fields]
    w = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r, res in zip(rows, results):
        d = dict(r)
        d.update(res or {})
        w.writerow(d)
    return out.getvalue()


def summary_lines(results):
    cnt = Counter(r["statut"] for r in results if r)
    up = sum(cnt[s] for s in ("UP", "UP_REDIRECT", "UP_BLOCKED", "SUSPENDED"))
    lines = ["%-14s %d" % (s, n) for s, n in cnt.most_common()]
    lines.append("Repondent encore (UP*, SUSPENDED) : %d/%d" % (up, len(results)))
    return lines


# --------------------------------------------------------------------------- mode terminal
def cli(a):
    text = sys.stdin.read() if a.input == "-" else open(a.input, encoding="utf-8-sig", errors="replace").read()
    rows, col = parse_input(text)
    if not rows:
        sys.exit("Aucune URL trouvee.")
    if len(rows) > MAX_URLS and not a.no_limit:
        sys.exit("Plus de %d URL : ajoutez --no-limit si c'est voulu." % MAX_URLS)
    urls = [refang(r.get(col, "")) for r in rows]
    uas = USER_AGENTS[:1] if a.single_ua else USER_AGENTS
    workers = a.workers or default_workers()
    print("Test de %d URL (%d en parallele, timeout %ss)..." % (len(urls), workers, a.timeout),
          file=sys.stderr)

    def prog(i, r):
        print("[%d/%d] %-13s %-4s %s" % (i + 1, len(urls), r["statut"], r["code_http"],
                                         rows[i].get("id", "")), file=sys.stderr)

    results = run_checks(urls, workers, a.timeout, uas, prog)
    out = a.output
    if not out:
        base = "stdin" if a.input == "-" else re.sub(r"\.(csv|txt)$", "", a.input)
        out = "%s_verif_%s.csv" % (base, datetime.now().strftime("%Y%m%d"))
    with open(out, "w", newline="", encoding="utf-8") as f:
        f.write(write_csv(rows, results))
    print("\n=== Resume ===", file=sys.stderr)
    for l in summary_lines(results):
        print(l, file=sys.stderr)
    for w in adaptive_warnings(results):
        print("ATTENTION : " + w, file=sys.stderr)
    print("Resultats ecrits dans : %s" % out, file=sys.stderr)


# --------------------------------------------------------------------------- mode navigateur
PAGE = r"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Verification d'URL de phishing</title>
<style>
:root{--bg:#fff;--fg:#1d1d1f;--mut:#6b7280;--bd:#d1d5db;--card:#f7f7f8;--ok:#166534;--okb:#dcfce7;--ko:#991b1b;--kob:#fee2e2;--wa:#854d0e;--wab:#fef9c3;--ne:#374151;--neb:#e5e7eb}
@media (prefers-color-scheme:dark){:root{--bg:#161618;--fg:#e8e8ea;--mut:#9ca3af;--bd:#3a3a40;--card:#212125;--ok:#86efac;--okb:#14351f;--ko:#fca5a5;--kob:#3b1616;--wa:#fde68a;--wab:#3a300f;--ne:#d1d5db;--neb:#33343a}}
*{box-sizing:border-box}body{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:16px;max-width:1100px;margin:auto}
h1{font-size:20px;margin:0 0 8px}.warn{background:var(--wab);color:var(--wa);border:1px solid var(--bd);border-radius:8px;padding:10px 12px;margin:10px 0}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px;margin:12px 0}
textarea{width:100%;min-height:130px;font:13px ui-monospace,Menlo,Consolas,monospace;background:var(--bg);color:var(--fg);border:1px solid var(--bd);border-radius:8px;padding:8px}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-top:8px}label{font-size:13px;color:var(--mut)}
input[type=number]{width:70px;padding:4px;background:var(--bg);color:var(--fg);border:1px solid var(--bd);border-radius:6px}
button{padding:8px 14px;border-radius:8px;border:1px solid var(--bd);background:var(--fg);color:var(--bg);cursor:pointer;font-size:14px}
button.sec{background:var(--bg);color:var(--fg)}button:disabled{opacity:.5;cursor:not-allowed}
.bar{height:8px;background:var(--neb);border-radius:4px;overflow:hidden;margin-top:8px}.bar>div{height:100%;width:0;background:var(--ok);transition:width .2s}
.sum{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}.pill{padding:2px 10px;border-radius:999px;font-size:12px;cursor:pointer;border:1px solid transparent}
.up{background:var(--okb);color:var(--ok)}.down{background:var(--kob);color:var(--ko)}.mid{background:var(--wab);color:var(--wa)}.neu{background:var(--neb);color:var(--ne)}
.tw{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--bd);vertical-align:top}
td.u{font-family:ui-monospace,Menlo,Consolas,monospace;word-break:break-all;max-width:420px}.mut{color:var(--mut)}
</style></head><body>
<h1>Verification d'URL de phishing</h1>
<div class="warn">A utiliser <b>uniquement depuis la VM isolee</b>. Les URL sont contactees pour de vrai (aucune redirection suivie, 64&nbsp;Ko max lus, rien execute). Ne jamais ouvrir ces liens dans ce navigateur.</div>
<div class="card">
<label for="inp">URL (une par ligne, defanguees ou non) ou contenu d'un CSV avec une colonne « url »</label>
<textarea id="inp" placeholder="hxxps://exemple[.]com/login"></textarea>
<div class="row"><input type="file" id="file" accept=".csv,.txt,text/*">
<label>Timeout (s) <input type="number" id="to" value="8" min="2" max="60"></label>
<label>Parallele <input type="number" id="wk" value="__WORKERS__" min="1" max="30"></label>
<label><input type="checkbox" id="ua"> 1 seul User-Agent</label>
<button id="go">Lancer le test</button></div></div>
<div id="msg" class="mut"></div>
<div class="card" id="res" hidden>
<div class="bar"><div id="pb"></div></div><div id="prog" class="mut" style="margin-top:4px"></div>
<div class="sum" id="sum"></div>
<div id="alerts"></div>
<div class="row"><button class="sec" id="dl" disabled>Telecharger le CSV</button><button class="sec" id="clr" hidden>Voir tout</button></div>
<div class="tw"><table><thead><tr><th>#</th><th>URL</th><th>Statut</th><th>HTTP</th><th>IP</th><th>Titre / redirection / erreur</th></tr></thead><tbody id="tb"></tbody></table></div></div>
<script nonce="__NONCE__">
(function(){
var T=new URLSearchParams(location.search).get('t')||'';var job=null,timer=null,filter=null;
function $(i){return document.getElementById(i)}
function cls(s){if(s==='UP'||s==='UP_REDIRECT')return'up';if(s.indexOf('DOWN')===0||s==='INVALID')return'down';if(s==='UP_BLOCKED'||s==='SUSPENDED'||s==='SERVER_ERROR')return'mid';return'neu'}
function api(p,opt){opt=opt||{};opt.headers=Object.assign({'X-Token':T},opt.headers||{});return fetch(p,opt).then(function(r){if(!r.ok)return r.text().then(function(t){throw new Error(t||r.status)});return r})}
$('file').addEventListener('change',function(e){var f=e.target.files[0];if(!f)return;var r=new FileReader();r.onload=function(){$('inp').value=r.result};r.readAsText(f)});
$('go').addEventListener('click',function(){
 var txt=$('inp').value;if(!txt.trim()){$('msg').textContent='Collez des URL ou choisissez un fichier.';return}
 $('msg').textContent='';$('go').disabled=true;
 api('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:txt,timeout:+$('to').value,workers:+$('wk').value,single_ua:$('ua').checked})})
 .then(function(r){return r.json()}).then(function(j){job=j.job;$('res').hidden=false;$('dl').disabled=true;poll()})
 .catch(function(e){$('msg').textContent='Erreur : '+e.message;$('go').disabled=false})});
$('dl').addEventListener('click',function(){api('/api/csv?job='+job).then(function(r){return r.blob()}).then(function(b){var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='verif_urls.csv';document.body.appendChild(a);a.click();a.remove()})});
$('clr').addEventListener('click',function(){filter=null;$('clr').hidden=true;draw(last)});
var last=null;
function poll(){api('/api/status?job='+job).then(function(r){return r.json()}).then(function(s){last=s;draw(s);if(s.done){$('go').disabled=false;$('dl').disabled=false}else{timer=setTimeout(poll,700)}}).catch(function(e){$('msg').textContent='Erreur : '+e.message;$('go').disabled=false})}
function td(tr,t,c){var d=document.createElement('td');if(c)d.className=c;d.textContent=t;tr.appendChild(d);return d}
function draw(s){if(!s)return;var pct=s.total?Math.round(100*s.finished/s.total):0;$('pb').style.width=pct+'%';$('prog').textContent=s.finished+' / '+s.total+(s.done?' - termine':' ...');
 var sm=$('sum');sm.textContent='';Object.keys(s.counts).forEach(function(k){var p=document.createElement('span');p.className='pill '+cls(k);p.textContent=k+' '+s.counts[k];p.addEventListener('click',function(){filter=k;$('clr').hidden=false;draw(last)});sm.appendChild(p)});
 var al=$('alerts');al.textContent='';(s.warnings||[]).forEach(function(w){var d=document.createElement('div');d.className='warn';d.textContent=w;al.appendChild(d)});
 var tb=$('tb');tb.textContent='';s.results.forEach(function(r,i){if(!r)return;if(filter&&r.statut!==filter)return;var tr=document.createElement('tr');td(tr,String(i+1),'mut');td(tr,s.urls[i],'u');
  var c=td(tr,'');var p=document.createElement('span');p.className='pill '+cls(r.statut);p.textContent=r.statut;c.appendChild(p);
  td(tr,String(r.code_http||''));td(tr,r.ip||'','mut');td(tr,[r.titre,r.redirection?('-> '+r.redirection):'',r.erreur].filter(Boolean).join(' | '),'mut');tb.appendChild(tr)})}
})();
</script></body></html>"""


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Job(object):
    def __init__(self, rows, urls):
        self.rows, self.urls = rows, urls
        self.results = [None] * len(urls)
        self.finished = 0
        self.done = False
        self.lock = threading.Lock()


def make_handler(token, allowed_hosts, jobs, jobs_lock, state):
    class H(BaseHTTPRequestHandler):
        server_version = "urlcheck"

        def log_message(self, *args):
            pass

        def _send(self, code, body, ctype="application/json", extra=None):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _auth(self, query):
            host = (self.headers.get("Host") or "").lower()
            if host not in allowed_hosts:
                self._send(403, "Host refuse")
                return False
            t = self.headers.get("X-Token") or (query.get("t") or [""])[0]
            if not secrets.compare_digest(t, token):
                self._send(403, "Jeton invalide")
                return False
            return True

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if not self._auth(q):
                return
            if u.path == "/":
                nonce = secrets.token_urlsafe(12)
                html = PAGE.replace("__NONCE__", nonce).replace("__WORKERS__", str(default_workers()))
                csp = ("default-src 'none'; script-src 'nonce-%s'; style-src 'unsafe-inline'; "
                       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'") % nonce
                return self._send(200, html, "text/html; charset=utf-8",
                                  {"Content-Security-Policy": csp})
            jid = (q.get("job") or [""])[0]
            with jobs_lock:
                job = jobs.get(jid)
            if u.path == "/api/status" and job:
                with job.lock:
                    cnt = Counter(r["statut"] for r in job.results if r)
                    data = {"total": len(job.urls), "finished": job.finished, "done": job.done,
                            "counts": dict(cnt), "urls": job.urls, "results": job.results,
                            "warnings": adaptive_warnings([r for r in job.results if r]) if job.done else []}
                return self._send(200, json.dumps(data))
            if u.path == "/api/csv" and job:
                with job.lock:
                    body = write_csv(job.rows, job.results)
                return self._send(200, "\ufeff" + body, "text/csv; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="verif_urls.csv"'})
            self._send(404, "Introuvable")

        def do_POST(self):
            u = urlparse(self.path)
            if not self._auth({}):
                return
            if u.path != "/api/start":
                return self._send(404, "Introuvable")
            if "application/json" not in (self.headers.get("Content-Type") or ""):
                return self._send(415, "JSON attendu")
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0 or n > MAX_BODY:
                    return self._send(413, "Corps trop grand ou vide")
                req = json.loads(self.rfile.read(n).decode("utf-8", "replace"))
                rows, col = parse_input(str(req.get("text", "")))
            except Exception:
                return self._send(400, "Requete invalide")
            if not rows:
                return self._send(400, "Aucune URL trouvee")
            if len(rows) > MAX_URLS:
                return self._send(400, "Maximum %d URL par test" % MAX_URLS)
            with jobs_lock:
                if any(not j.done for j in jobs.values()):
                    return self._send(409, "Un test est deja en cours")
                try:
                    timeout = min(60.0, max(2.0, float(req.get("timeout", 8))))
                    workers = min(30, max(1, int(req.get("workers", default_workers()))))
                except (TypeError, ValueError):
                    return self._send(400, "Parametres invalides")
                urls = [refang(r.get(col, "") or "") for r in rows]
                job = Job(rows, urls)
                jid = secrets.token_urlsafe(8)
                jobs[jid] = job
            uas = USER_AGENTS[:1] if req.get("single_ua") else USER_AGENTS

            def prog(i, r):
                with job.lock:
                    job.results[i] = r
                    job.finished += 1

            def runner():
                try:
                    run_checks(urls, workers, timeout, uas, prog)
                finally:
                    with job.lock:
                        job.done = True

            threading.Thread(target=runner, daemon=True).start()
            self._send(200, json.dumps({"job": jid}))

    return H


def web(a):
    token = secrets.token_urlsafe(16)
    host, port = a.host, a.port
    allowed = {"%s:%d" % (h, port) for h in ("127.0.0.1", "localhost", "[::1]")}
    allowed.add("%s:%d" % (host, port))
    if a.allow_host:
        allowed.update(h.lower() for h in a.allow_host)
    handler = make_handler(token, allowed, {}, threading.Lock(), {})
    try:
        srv = ThreadingHTTPServer((host, port), handler)
    except OSError as e:
        sys.exit("Impossible d'ecouter sur %s:%d (%s). Essayez --port autre_numero." % (host, port, e))
    print("Interface web prete. Ouvrez dans votre navigateur :\n\n  http://%s:%d/?t=%s\n"
          % ("127.0.0.1" if host in ("0.0.0.0", "::") else host, port, token), file=sys.stderr)
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("ATTENTION : ecoute hors boucle locale (%s). Preferez un tunnel SSH :\n"
              "  ssh -L %d:127.0.0.1:%d <utilisateur>@<vm>\n" % (host, port, port), file=sys.stderr)
    print("Ctrl+C pour arreter.", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nArret.", file=sys.stderr)


# --------------------------------------------------------------------------- mode collecte
SHARED_HOSTING = (
    "github.io", "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "weebly.com", "wixsite.com",
    "wix.com", "blogspot.", "vercel.app", "netlify.app", "herokuapp.com", "000webhostapp.com",
    "glitch.me", "framer.", "webflow.io", "ipfs.", "r2.dev", "cloudfront.net", "amazonaws.com",
    "notion.", "canva.", "carrd.co", "square.site", "myportfolio.com", "mystrikingly.com",
    "godaddysites.com", "sites.google.com", "ngrok", "trycloudflare.com", "azurewebsites.net",
    "blob.core.windows.net", "storage.googleapis.com", "forms.gle", "yolasite.com", "wordpress.com",
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rebrand.ly", "linktr.ee", "typedream.app",
    "weeblysite.com", "webcindario.com", "my.canva.site", "surge.sh", "repl.co", "replit.app",
)
DYN_DNS = ("duckdns", "serveirc", "serveftp", "serveuser", "dns-dynamic", "no-ip", "ddns", "hopto",
           "zapto", "myftp", "servehttp", "sytes", "dynu", "freeddns", "mooo.com")
BRANDS = [  # (mot-cle, marque, categorie) : heuristique, a verifier
    ("paypal", "PayPal", "paiement"), ("microsoft", "Microsoft", "compte"),
    ("office365", "Microsoft", "compte"), ("outlook", "Microsoft", "compte"),
    ("onedrive", "Microsoft", "cloud"), ("sharepoint", "Microsoft", "cloud"),
    ("netflix", "Netflix", "streaming"), ("amazon", "Amazon", "e-commerce"),
    ("apple", "Apple", "compte"), ("icloud", "Apple", "compte"), ("dhl", "DHL", "livraison"),
    ("chronopost", "Chronopost", "livraison"), ("colissimo", "Colissimo", "livraison"),
    ("laposte", "La Poste", "livraison"), ("fedex", "FedEx", "livraison"),
    ("chase", "Chase", "banque"), ("wellsfargo", "Wells Fargo", "banque"),
    ("bankofamerica", "Bank of America", "banque"), ("santander", "Santander", "banque"),
    ("creditagricole", "Credit Agricole", "banque"), ("credit-agricole", "Credit Agricole", "banque"),
    ("bnpparibas", "BNP Paribas", "banque"), ("societegenerale", "Societe Generale", "banque"),
    ("docusign", "DocuSign", "cloud"), ("dropbox", "Dropbox", "cloud"), ("adobe", "Adobe", "cloud"),
    ("ameli", "Ameli", "administration"), ("impots", "impots.gouv.fr", "administration"),
    ("gouv", "Administration", "administration"), ("caf-", "CAF", "administration"),
    ("metamask", "MetaMask", "crypto"), ("binance", "Binance", "crypto"),
    ("coinbase", "Coinbase", "crypto"), ("ledger", "Ledger", "crypto"),
    ("instagram", "Instagram", "reseau social"), ("facebook", "Facebook", "reseau social"),
    ("linkedin", "LinkedIn", "reseau social"), ("whatsapp", "WhatsApp", "reseau social"),
    ("telegram", "Telegram", "reseau social"), ("steam", "Steam", "jeu"),
    ("orange", "Orange", "telecom"), ("sfr", "SFR", "telecom"), ("free-mobile", "Free", "telecom"),
    ("google", "Google", "compte"), ("gmail", "Google", "compte"),
]
CATS_BY_TARGET = {  # categories pour les cibles fournies par PhishTank
    "paypal": "paiement", "microsoft": "compte", "apple": "compte", "google": "compte",
    "amazon": "e-commerce", "netflix": "streaming", "facebook": "reseau social",
    "instagram": "reseau social", "linkedin": "reseau social", "whatsapp": "reseau social",
    "dhl": "livraison", "fedex": "livraison", "ups": "livraison", "dropbox": "cloud",
    "docusign": "cloud", "adobe": "cloud", "steam": "jeu", "binance": "crypto", "coinbase": "crypto",
}
SOURCE_INFO = {  # fiabilite et licence par source
    "phishtank": ("verifie par la communaute (PhishTank)",
                  "restrictive PhishTank : ne pas redistribuer"),
    "openphish": ("detection automatique (OpenPhish)",
                  "OpenPhish community : non commercial, ne pas redistribuer"),
    "phishunt": ("detection automatique, candidat suspect (phishunt)", "CC0"),
    "phishing_database": ("non verifie (liste automatique)", "MIT"),
    "urlhaus": ("distribution de malware (abuse.ch), pas du phishing d'identifiants", "CC0"),
    "custom": ("source personnalisee, a verifier", "a verifier"),
}
ALL_SOURCES = ["phishunt", "openphish", "phishtank", "phishing_database", "urlhaus"]
DEFAULT_SOURCES = ["phishunt", "openphish", "phishtank", "phishing_database"]
ROW_FIELDS = ["id", "url_defanged", "label", "categorie", "marque_ciblee", "source",
              "date_collecte", "fiabilite_label", "licence_source", "technique_ou_remarque"]
TRACKING = re.compile(r"^(utm_[a-z]+|fbclid|gclid|mc_eid|mc_cid)$", re.I)


class SourceError(Exception):
    pass


def defang(u):
    sp = urlsplit(u)
    sch = "hxxps" if sp.scheme == "https" else "hxxp"
    return u.replace(sp.scheme + "://", sch + "://", 1).replace(sp.netloc, sp.netloc.replace(".", "[.]"), 1)


def normalize_url(u):
    """URL normalisee (hote en minuscules, sans fragment ni parametres de suivi) ou None."""
    try:
        u = refang(u)
        sp = urlsplit(u)
        if sp.scheme.lower() not in ("http", "https") or not sp.hostname:
            return None
        host = sp.hostname.lower().rstrip(".")
        if ":" in host:
            host = "[%s]" % host
        port = sp.port
    except ValueError:
        return None
    scheme = sp.scheme.lower()
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc += ":%d" % port
    query = "&".join(p for p in sp.query.split("&") if p and not TRACKING.match(p.split("=")[0]))
    return urlunsplit((scheme, netloc, sp.path or "/", query, ""))


def registered_domain(host):
    host = host.strip("[]").lower()
    if re.match(r"^[\d.]+$", host) or ":" in host:
        return host  # adresse IP : l'hote entier
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in (
            "co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_shared_host(host):
    return any(s in host for s in SHARED_HOSTING)


def clean_candidate(u, keep_shared=False):
    """Normalise et filtre une URL candidate. Retourne l'URL ou None."""
    if not u or len(u) > 300 or "@" in u or any(ord(c) < 33 for c in u.strip()):
        return None
    n = normalize_url(u)
    if not n or len(n) > 300:
        return None
    host = urlsplit(n).hostname or ""
    if not keep_shared and is_shared_host(host):
        return None
    return n


def guess_brand(url, target=""):
    t = (target or "").strip()
    if t and t.lower() not in ("other", "autre", "unknown"):
        return t, CATS_BY_TARGET.get(t.lower().split()[0], "")
    text = url.lower()
    for key, brand, cat in BRANDS:
        if key in text:
            return brand, cat
    return "", ""


def technique(url, brand):
    sp = urlsplit(url)
    host = (sp.hostname or "")
    t = []
    if any(d in host for d in DYN_DNS):
        t.append("DNS dynamique")
    if sp.scheme == "http":
        t.append("HTTP sans TLS")
    if re.match(r"^[\d.]+$", host):
        t.append("hote = adresse IP")
    if "xn--" in host:
        t.append("IDN/punycode")
    if host.count(".") >= 4:
        t.append("sous-domaines profonds")
    reg = registered_domain(host)
    key = re.sub(r"[^a-z0-9]", "", brand.lower()) if brand else ""
    sub = host[:-len(reg)] if host.endswith(reg) else host
    if key and key in re.sub(r"[^a-z0-9]", "", sub):
        t.append("marque dans un sous-domaine")
    elif key and key in re.sub(r"[^a-z0-9]", "", reg):
        t.append("marque dans le domaine enregistre")
    if len(sp.path) > 80:
        t.append("chemin tres long")
    return "; ".join(t) or "a analyser"


# ---- telechargement des sources
def http_get(url, ua, timeout=60, max_bytes=400 * 1024 * 1024, headers=None, stream=False):
    h = {"User-Agent": ua, "Accept": "*/*"}
    h.update(headers or {})
    try:
        resp = urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout)
    except urllib.error.HTTPError as e:
        raise SourceError("HTTP %s" % e.code)
    except Exception as e:
        raise SourceError("%s" % (getattr(e, "reason", None) or e))
    if stream:
        return resp
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise SourceError("fichier trop volumineux")
    return data


def _lines(data):
    for raw in data.decode("utf-8", "replace").splitlines():
        raw = raw.strip()
        if raw and not raw.startswith("#"):
            yield raw


def load_phishunt(a):
    data = http_get("https://phishunt.io/feed.txt", a.feed_ua)
    return [{"url": l, "target": ""} for l in _lines(data)]


def load_openphish(a):
    data = http_get("https://openphish.com/feed.txt", a.feed_ua)
    return [{"url": l, "target": ""} for l in _lines(data)]


def load_phishtank(a):
    key = a.phishtank_key or os.environ.get("PHISHTANK_APP_KEY", "")
    path = ("%s/online-valid.csv.gz" % key) if key else "online-valid.csv.gz"
    last = None
    for scheme in ("https", "http"):
        try:
            data = http_get("%s://data.phishtank.com/data/%s" % (scheme, path), "phishtank/" + a.contact)
            break
        except SourceError as e:
            last = e
    else:
        raise SourceError("%s%s" % (last, " (quota sans cle depasse ?)" if "429" in str(last) else ""))
    try:
        text = gzip.GzipFile(fileobj=io.BytesIO(data)).read().decode("utf-8", "replace")
    except (OSError, EOFError) as e:
        raise SourceError("archive invalide : %s" % e)
    rows = []
    for r in csv.DictReader(io.StringIO(text)):
        if (r.get("online") or "yes").lower() != "yes" or (r.get("verified") or "yes").lower() != "yes":
            continue
        rows.append({"url": r.get("url", ""), "target": r.get("target", ""),
                     "_t": r.get("verification_time", "")})
    rows.sort(key=lambda r: r["_t"], reverse=True)  # les plus recents d'abord
    return rows


def load_phishing_database(a):
    """Flux de ~65 Mo lu ligne a ligne ; echantillon aleatoire (reservoir sampling)."""
    resp = http_get("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
                    "master/phishing-links-ACTIVE.txt", a.feed_ua, stream=True)
    size = max(3000, a.target * 80)
    rng = random.Random(a.seed)
    res, n, total = [], 0, 0
    try:
        for raw in resp:
            total += len(raw)
            if total > 400 * 1024 * 1024:
                break
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith(("http://", "https://")):
                continue
            c = clean_candidate(line, a.keep_shared)
            if not c:
                continue
            n += 1
            if len(res) < size:
                res.append(c)
            else:
                j = rng.randint(0, n - 1)
                if j < size:
                    res[j] = c
    except Exception as e:
        raise SourceError("lecture interrompue : %s" % e)
    finally:
        resp.close()
    return [{"url": u, "target": ""} for u in res]


def load_urlhaus(a):
    key = a.urlhaus_key or os.environ.get("ABUSECH_AUTH_KEY", "")
    if not key:
        raise SourceError("cle abuse.ch requise (--urlhaus-key ou variable ABUSECH_AUTH_KEY)")
    data = http_get("https://urlhaus-api.abuse.ch/v2/files/exports/%s/recent.csv" % key, a.feed_ua,
                    headers={"Auth-Key": key})
    rows = []
    for fields in csv.reader(l for l in data.decode("utf-8", "replace").splitlines()
                             if l.strip() and not l.startswith("#")):
        if len(fields) >= 6 and fields[3].lower() == "online":
            rows.append({"url": fields[2], "target": "", "_threat": fields[5]})
    return rows


def load_custom(path):
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        rows, col = parse_input(f.read())
    return [{"url": r.get(col, ""), "target": r.get("marque_ciblee", "")} for r in rows]


LOADERS = {"phishunt": load_phishunt, "openphish": load_openphish, "phishtank": load_phishtank,
           "phishing_database": load_phishing_database, "urlhaus": load_urlhaus}


def load_source_cached(name, a, loader):
    """Charge une source avec cache disque (respecte les quotas, evite de retelecharger)."""
    os.makedirs(a.cache_dir, exist_ok=True)
    path = os.path.join(a.cache_dir, "%s.json" % re.sub(r"[^a-z0-9_]", "_", name))
    if os.path.exists(path) and time.time() - os.path.getmtime(path) < a.cache_hours * 3600 \
            and not a.refresh:
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f), True
        except (OSError, ValueError):
            pass
    rows = loader()
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rows, f)
    except OSError:
        pass
    return rows, False


# ---- fichier de sortie
def load_existing(path):
    if not os.path.exists(path):
        return [], []
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        text = f.read()
    rows, col = parse_input(text)
    fields = list(rows[0].keys()) if rows else []
    if col != "url_defanged" and rows:
        for r in rows:
            r["url_defanged"] = r.pop(col, "")
        fields = [("url_defanged" if c == col else c) for c in fields]
    return rows, fields


def save_rows(path, rows, fields):
    allf = list(fields)
    for c in ROW_FIELDS + COLONNES_AJOUTEES:
        if c not in allf:
            allf.append(c)
    tmp = path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=allf, extrasaction="ignore", restval="")
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, path)
    return allf


def next_id_start(rows):
    nums = [int(m.group(1)) for r in rows for m in [re.match(r"^P(\d+)$", r.get("id", ""))] if m]
    return max(nums) + 1 if nums else 1


def collect(a):
    rng = random.Random(a.seed)
    names = ALL_SOURCES[:] if a.sources.strip() == "all" else \
        [s.strip() for s in a.sources.split(",") if s.strip()]
    bad = [s for s in names if s not in LOADERS]
    if bad:
        sys.exit("Source inconnue : %s. Sources : %s, all" % (", ".join(bad), ", ".join(ALL_SOURCES)))
    accept = set(s.strip().upper() for s in a.accept.split(",") if s.strip())
    uas = USER_AGENTS[:1] if a.single_ua else USER_AGENTS
    workers = a.workers or default_workers()
    max_checks = a.max_checks or max(400, a.target * 40)

    # 0) pre-test : cette machine doit pouvoir joindre un site connu, sinon tout serait "mort"
    if not a.skip_preflight:
        r = check("https://example.com/", a.timeout, uas)
        if r["statut"] not in ("UP", "UP_REDIRECT"):
            sys.exit("Pre-test echoue (https://example.com -> %s %s). Le DNS ou les ports 80/443 sortants "
                     "de cette machine sont bloques : corrigez le filtrage reseau, ou --skip-preflight."
                     % (r["statut"], r["erreur"]))

    # 1) fichier existant : on n'ecrase rien, on evite les doublons
    rows, fields = load_existing(a.out)
    seen = set()
    dom_count = Counter()
    for r in rows:
        n = normalize_url(r.get("url_defanged", ""))
        if n:
            seen.add(n)
            dom_count[registered_domain(urlsplit(n).hostname or "")] += 1
    if rows:
        print("Fichier existant : %d URL deja presentes (ignorees)." % len(rows), file=sys.stderr)

    # 2) telechargement des sources
    stats = {n: Counter() for n in names + (["custom"] if a.feed_file else [])}
    pools = {}
    jobs = [(n, (lambda n=n: LOADERS[n](a))) for n in names]
    jobs += [("custom", (lambda p=p: load_custom(p))) for p in (a.feed_file or [])]
    for name, loader in jobs:
        try:
            if name == "custom":
                raw, cached = loader(), False
            else:
                raw, cached = load_source_cached(name, a, loader)
        except SourceError as e:
            print("  [%s] indisponible : %s" % (name, e), file=sys.stderr)
            continue
        except Exception as e:
            print("  [%s] erreur : %s: %s" % (name, type(e).__name__, e), file=sys.stderr)
            continue
        good = []
        for c in raw:
            u = clean_candidate(c.get("url", ""), a.keep_shared)
            if u:
                c = dict(c)
                c["url"] = u
                good.append(c)
        print("  [%s] %d URL candidates%s" % (name, len(good), " (cache)" if cached else ""),
              file=sys.stderr)
        pools.setdefault(name, []).extend(good)
    if not pools:
        sys.exit("Aucune source n'a pu etre chargee.")

    # 3) dedoublonnage entre sources (on note les recoupements) et melange
    origin, cross = {}, {}
    for name, lst in pools.items():
        for c in lst:
            u = c["url"]
            if u in seen:
                continue
            if u in origin:
                if origin[u][0] != name:
                    cross.setdefault(u, set()).add(name)
            else:
                origin[u] = (name, c)
    queues = {}
    for name, lst in pools.items():
        items = [dict(c, _src=name) for c in lst if origin.get(c["url"], (None,))[0] == name]
        if name != "phishtank":
            rng.shuffle(items)  # PhishTank reste trie du plus recent au plus ancien
        for c in items:
            stats[name if name in stats else "custom"]["candidats"] += 1
        queues[name] = deque(items)

    # 4) test de disponibilite par lots ; on n'ajoute que les URL en ligne
    start_id = next_id_start(rows)
    added, checked = 0, 0
    all_status = []
    today = datetime.now().strftime("%Y-%m-%d")
    batch_size = max(workers * 3, 10)
    print("\nObjectif : %d URL en ligne (statuts acceptes : %s). Maximum %d tests.\n"
          % (a.target, ",".join(sorted(accept)), max_checks), file=sys.stderr)
    try:
        while added < a.target and checked < max_checks and any(queues.values()):
            batch = []
            while len(batch) < batch_size and any(queues.values()):
                for name in list(queues):
                    if queues[name] and len(batch) < batch_size:
                        batch.append(queues[name].popleft())
            batch = batch[:max_checks - checked]
            results = run_checks([c["url"] for c in batch], workers, a.timeout, uas)
            checked += len(batch)
            all_status.extend({"statut": r["statut"]} for r in results)
            new_rows = []
            for c, res in zip(batch, results):
                src = c["_src"]
                st = stats[src if src in stats else "custom"]
                st["testees"] += 1
                st["statut_" + res["statut"]] += 1
                if res["statut"] not in accept or added + len(new_rows) >= a.target:
                    continue
                reg = registered_domain(urlsplit(c["url"]).hostname or "")
                if dom_count[reg] >= a.max_per_domain:
                    st["ignorees_domaine_sature"] += 1
                    continue
                dom_count[reg] += 1
                st["en_ligne"] += 1
                brand, cat = guess_brand(c["url"], c.get("target", ""))
                kind = "malware" if src == "urlhaus" else "phishing"
                fiab, lic = SOURCE_INFO.get(src, SOURCE_INFO["custom"])
                remark = technique(c["url"], brand)
                others = sorted(cross.get(c["url"], []))
                if others:
                    remark += "; recoupement : " + ", ".join(others)
                row = {"id": "P%03d" % (start_id + added + len(new_rows)),
                       "url_defanged": defang(c["url"]), "label": kind, "categorie": cat,
                       "marque_ciblee": brand, "source": src, "date_collecte": today,
                       "fiabilite_label": fiab, "licence_source": lic, "technique_ou_remarque": remark}
                row.update(res)
                new_rows.append(row)
            if new_rows:
                rows.extend(new_rows)
                fields = save_rows(a.out, rows, fields)
                added += len(new_rows)
            print("  %d testees, %d en ligne retenues / %d" % (checked, added, a.target), file=sys.stderr)
    except KeyboardInterrupt:
        print("\nInterrompu : les URL deja retenues restent dans %s." % a.out, file=sys.stderr)

    # 5) bilan
    if added:
        save_rows(a.out, rows, fields)
    print("\n=== Bilan par source ===", file=sys.stderr)
    print("%-18s %9s %8s %9s" % ("source", "candidats", "testees", "en ligne"), file=sys.stderr)
    for n, st in stats.items():
        t = st["testees"]
        print("%-18s %9d %8d %9s" % (n, st["candidats"], t, ("%d (%d %%)" % (st["en_ligne"],
              100 * st["en_ligne"] // t)) if t else "-"), file=sys.stderr)
    print("\n%d URL ajoutees dans %s (%d tests effectues)." % (added, a.out, checked), file=sys.stderr)
    if added < a.target:
        print("Objectif non atteint : augmentez --max-checks, ajoutez des sources "
              "(phishunt et OpenPhish sont les plus frais) ou relancez plus tard.", file=sys.stderr)
    if any(r.get("licence_source", "").startswith(("restrictive", "OpenPhish")) for r in rows):
        print("RAPPEL licences : les lignes PhishTank/OpenPhish ne doivent pas etre poussees dans un "
              "depot public (ajoutez le fichier au .gitignore).", file=sys.stderr)
    for w in adaptive_warnings(all_status):
        print("ATTENTION : " + w, file=sys.stderr)


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(
        description="Teste si des URL de phishing sont encore en ligne (terminal, navigateur) et "
                    "collecte des URL en ligne depuis des sources publiques.")
    ap.add_argument("input", nargs="?", help="fichier CSV/TXT, ou - pour stdin (mode test)")
    ap.add_argument("-o", "--output", help="CSV de sortie (mode test)")
    ap.add_argument("--i-am-in-vm", action="store_true",
                    help="confirme que le script tourne dans la VM isolee (obligatoire)")
    g = ap.add_argument_group("reglages communs")
    g.add_argument("--workers", type=int, help="requetes en parallele (defaut : selon le CPU)")
    g.add_argument("--timeout", type=float, default=8.0, help="timeout reseau en s (defaut 8)")
    g.add_argument("--single-ua", action="store_true", help="n'essayer qu'un seul User-Agent")
    g.add_argument("--no-limit", action="store_true", help="lever la limite de %d URL (mode test)" % MAX_URLS)
    w = ap.add_argument_group("mode navigateur")
    w.add_argument("--web", action="store_true", help="lancer l'interface web locale")
    w.add_argument("--host", default="127.0.0.1", help="adresse d'ecoute web (defaut 127.0.0.1)")
    w.add_argument("--port", type=int, default=8765, help="port web (defaut 8765)")
    w.add_argument("--allow-host", action="append",
                   help="nom:port supplementaire accepte dans l'en-tete Host")
    c = ap.add_argument_group("mode collecte (--collect)")
    c.add_argument("--collect", action="store_true",
                   help="telecharger des URL malveillantes, ne garder que celles EN LIGNE, les ajouter au CSV")
    c.add_argument("--sources", default=",".join(DEFAULT_SOURCES),
                   help="liste separee par des virgules parmi %s, ou all (defaut : %s)"
                        % (", ".join(ALL_SOURCES), ",".join(DEFAULT_SOURCES)))
    c.add_argument("--feed-file", action="append", metavar="FICHIER",
                   help="source supplementaire locale (CSV avec colonne url, ou une URL par ligne)")
    c.add_argument("--target", type=int, default=50, help="nombre d'URL en ligne a ajouter (defaut 50)")
    c.add_argument("--out", default="urls_phishing_up.csv",
                   help="CSV de sortie, complete s'il existe deja (defaut urls_phishing_up.csv)")
    c.add_argument("--accept", default="UP,UP_REDIRECT",
                   help="statuts consideres comme en ligne (defaut UP,UP_REDIRECT ; "
                        "ajouter UP_BLOCKED pour garder les pages qui repondent 403)")
    c.add_argument("--max-checks", type=int, help="nombre maximal de tests (defaut : 40 x target, min 400)")
    c.add_argument("--max-per-domain", type=int, default=2, help="URL max par domaine (defaut 2)")
    c.add_argument("--keep-shared", action="store_true",
                   help="garder les hebergements partages (github.io, pages.dev...) exclus par defaut")
    c.add_argument("--cache-dir", default="cache_feeds", help="dossier de cache des flux (defaut cache_feeds)")
    c.add_argument("--cache-hours", type=float, default=3.0, help="duree de validite du cache (defaut 3 h)")
    c.add_argument("--refresh", action="store_true", help="ignorer le cache et retelecharger")
    c.add_argument("--seed", type=int, help="graine aleatoire (resultats reproductibles)")
    c.add_argument("--contact", default="projet-sir-insa",
                   help="identifiant envoye aux flux (User-Agent PhishTank : phishtank/<contact>)")
    c.add_argument("--phishtank-key", help="cle d'application PhishTank (ou variable PHISHTANK_APP_KEY)")
    c.add_argument("--urlhaus-key", help="Auth-Key abuse.ch (ou variable ABUSECH_AUTH_KEY)")
    c.add_argument("--skip-preflight", action="store_true",
                   help="ne pas verifier au depart que la machine joint https://example.com")
    a = ap.parse_args()
    a.feed_ua = "Mozilla/5.0 (compatible; SIR-research/1.0; +%s)" % a.contact

    if sys.version_info < (3, 6):
        sys.exit("Python 3.6 ou plus recent requis.")
    if not a.i_am_in_vm:
        sys.exit("Refus : ce script contacte de vrais sites de phishing. Lancez-le dans la VM "
                 "isolee et ajoutez --i-am-in-vm.")
    if a.web:
        return web(a)
    if a.collect:
        return collect(a)
    if not a.input:
        ap.error("indiquez un fichier (ou -), ou utilisez --web ou --collect")
    cli(a)


if __name__ == "__main__":
    main()
