#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
check_urls_up.py : teste si des URL de phishing sont toujours en ligne.

!!! A EXECUTER UNIQUEMENT DANS LA VM ISOLEE (filtrage reseau strict, VPN/proxy dedie). !!!


EXECUTION POUR COLLECTE + TEST = python3 check_urls_up.py --collect --target 50 --out urls_phishing_up.csv --i-am-in-vm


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
import io
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import urlsplit, urlparse, parse_qs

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


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(
        description="Teste si des URL de phishing sont encore en ligne (terminal ou navigateur).")
    ap.add_argument("input", nargs="?", help="fichier CSV/TXT, ou - pour stdin (mode terminal)")
    ap.add_argument("-o", "--output", help="CSV de sortie (mode terminal)")
    ap.add_argument("--web", action="store_true", help="lancer l'interface web locale")
    ap.add_argument("--host", default="127.0.0.1", help="adresse d'ecoute web (defaut 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8765, help="port web (defaut 8765)")
    ap.add_argument("--allow-host", action="append",
                    help="nom:port supplementaire accepte dans l'en-tete Host (mode web)")
    ap.add_argument("--workers", type=int, help="requetes en parallele (defaut : selon le CPU)")
    ap.add_argument("--timeout", type=float, default=8.0, help="timeout reseau en s (defaut 8)")
    ap.add_argument("--single-ua", action="store_true", help="n'essayer qu'un seul User-Agent")
    ap.add_argument("--no-limit", action="store_true", help="lever la limite de %d URL" % MAX_URLS)
    ap.add_argument("--i-am-in-vm", action="store_true",
                    help="confirme que le script tourne dans la VM isolee (obligatoire)")
    a = ap.parse_args()

    if sys.version_info < (3, 6):
        sys.exit("Python 3.6 ou plus recent requis.")
    if not a.i_am_in_vm:
        sys.exit("Refus : ce script contacte de vrais sites de phishing. Lancez-le dans la VM "
                 "isolee et ajoutez --i-am-in-vm.")
    if a.web:
        return web(a)
    if not a.input:
        ap.error("indiquez un fichier (ou -), ou utilisez --web")
    cli(a)


if __name__ == "__main__":
    main()
