"""Serveur de test pour les métriques d'en-têtes HTTP (tâches #26 et #21).

Renvoie des redirections et des en-têtes choisis, pour vérifier chaque métrique H sans contacter
de vrai site. Il n'écoute que sur 127.0.0.1 (port 8766) : il n'est joignable que depuis la machine elle-même.
Les deux noms 127.0.0.1 et localhost désignent ce même serveur : passer de l'un à l'autre simule
une redirection vers un autre domaine.

Utilisation (deux terminaux, ou le serveur en arrière-plan) :
    python serveur_test_entetes.py &
    python collecteur_entetes.py --csv ../../data/artificiel/entetes/entetes.csv --serveur-test --verifier
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOTE, PORT = "127.0.0.1", 8766
AUTRE = f"http://localhost:{PORT}"          # même serveur, autre nom de domaine
SECURITE = {"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}
HTML = {"Content-Type": "text/html; charset=utf-8"}

# chemin -> (code, en-têtes, taille du corps)
ROUTES = {
    "/ok":                   (200, {**HTML, **SECURITE}, 5000),
    "/sans-securite":        (200, HTML, 5000),
    "/vers-autre-domaine":   (302, {"Location": f"{AUTRE}/ok"}, 0),
    "/meme-domaine":         (301, {"Location": "/ok"}, 0),
    "/boucle":               (302, {"Location": "/boucle"}, 0),
    "/fichier-exe":          (200, {"Content-Type": "application/x-msdownload",
                                    "Content-Disposition": 'attachment; filename="facture.exe"'}, 5000),
    "/piece-jointe-pdf":     (200, {"Content-Type": "application/pdf",
                                    "Content-Disposition": 'attachment; filename="facture.pdf"'}, 5000),
    "/archive.zip":          (200, {"Content-Type": "application/zip"}, 5000),
    "/document.pdf":         (200, {**HTML, **SECURITE}, 5000),
    "/vrai.pdf":             (200, {"Content-Type": "application/pdf", **SECURITE}, 5000),
    "/minuscule":            (200, {**HTML, **SECURITE}, 20),
    "/refresh-externe":      (200, {**HTML, **SECURITE, "Refresh": f"0; url={AUTRE}/ok"}, 5000),
    "/refresh-interne":      (200, {**HTML, **SECURITE, "Refresh": "5; url=/ok"}, 5000),
    "/php-ancien":           (200, {**HTML, **SECURITE, "X-Powered-By": "PHP/5.6.40"}, 5000),
    "/php-recent":           (200, {**HTML, **SECURITE, "X-Powered-By": "PHP/8.3.14"}, 5000),
    "/apache-ancien":        (200, {**HTML, **SECURITE, "Server": "Apache/2.2.15 (CentOS)"}, 5000),
    "/introuvable":          (404, HTML, 300),
}


def route(chemin):
    if chemin.startswith("/redir/"):            # /redir/N : N redirections avant /ok
        n = chemin.rsplit("/", 1)[-1]
        if n.isdigit():
            n = int(n)
            return (302, {"Location": f"/redir/{n - 1}" if n > 1 else "/ok"}, 0)
    return ROUTES.get(chemin, (404, HTML, 300))


def route_cookie(cookie):
    """/cookie-requis : redirige vers elle-même tant que le cookie vu=1 n'est pas renvoyé."""
    if "vu=1" in (cookie or ""):
        return (200, {**HTML, **SECURITE}, 5000)
    return (302, {"Location": "/cookie-requis", "Set-Cookie": "vu=1; Path=/"}, 0)


class Gestionnaire(BaseHTTPRequestHandler):
    server_version, sys_version = "serveur-test-sir", ""

    def do_GET(self):
        chemin = self.path.split("?")[0]
        code, en_tetes, taille = route_cookie(self.headers.get("Cookie")) if chemin == "/cookie-requis" else route(chemin)
        self.send_response(code)
        for k, v in en_tetes.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(taille))
        self.end_headers()
        self.wfile.write(b"x" * taille)

    def log_message(self, fmt, *args):            # une ligne courte par requête
        print(f"serveur de test : {self.command} {self.path} -> {args[1] if len(args) > 1 else ''}")


if __name__ == "__main__":
    print(f"Serveur de test sur http://{HOTE}:{PORT} (Ctrl+C pour arrêter)")
    try:
        ThreadingHTTPServer((HOTE, PORT), Gestionnaire).serve_forever()
    except KeyboardInterrupt:
        pass
