# `check_urls_up.py` : fonctionnement et utilisations

Script unique (Python 3.6+, bibliothèque standard uniquement) qui sert à deux choses :

1. **Tester** si des URL de phishing répondent encore (« up » ou « down »).
2. **Collecter** des URL malveillantes depuis des sources publiques et ne garder que celles qui sont encore en ligne.

> ⚠️ **À exécuter uniquement dans la VM isolée** (filtrage réseau strict, voir le document sandbox). Le script contacte de vrais sites de phishing. Il refuse de démarrer sans l'option `--i-am-in-vm`.

---

## 1. Vue d'ensemble

| Mode | Commande | Usage |
|---|---|---|
| **Test** (terminal) | `python3 check_urls_up.py urls.csv --i-am-in-vm` | Vérifier une liste d'URL existante |
| **Navigateur** | `python3 check_urls_up.py --web --i-am-in-vm` | Même test, avec une interface web locale |
| **Collecte** | `python3 check_urls_up.py --collect --target 50 --i-am-in-vm` | Construire un jeu d'URL malveillantes **en ligne** |

Le moteur de test est le même dans les trois modes. Seuls l'entrée et l'affichage changent.

---

## 2. Comment le script teste une URL

Pour chaque URL, dans cet ordre :

1. **Lecture et nettoyage** : les URL défanguées (`hxxps://exemple[.]com`) sont remises en clair. Une URL sans schéma reçoit `http://`. Si l'URL est inexploitable, le statut est `INVALID`.
2. **Résolution DNS** : si le domaine n'existe plus, le statut est `DOWN_DNS`. Ce test ne contacte pas le serveur du site.
3. **Contrôle de l'adresse IP** : si elle est privée, locale, réservée ou multicast, le script **ne contacte rien** (`BLOCKED_LOCAL`). Cela protège contre le SSRF, c'est-à-dire une URL piégée qui viserait votre réseau interne.
4. **Requête HTTP** : le script se connecte **directement à l'IP déjà résolue** (pas de seconde résolution DNS) et envoie un `GET` avec le bon en-tête `Host`. En HTTPS, la vérification du certificat est désactivée, car les sites de phishing ont souvent un certificat invalide et on veut seulement savoir s'ils répondent.
5. **Lecture limitée** : 64 Ko maximum, avec une durée totale plafonnée à deux fois le timeout. **Aucune redirection n'est suivie** (la cible est notée), rien n'est écrit sur le disque et aucun JavaScript n'est exécuté.
6. **Second User-Agent** : si le premier (Firefox bureau) ne donne pas un résultat « vivant », le script réessaie avec un User-Agent mobile (Safari iPhone), car certains kits servent un contenu différent selon l'appareil.

### Statuts

| Statut | Signification |
|---|---|
| `UP` | Réponse 2xx |
| `UP_REDIRECT` | Réponse 3xx (cible dans `redirection`, non suivie) |
| `UP_BLOCKED` | 401, 403 ou 429 : le serveur répond mais refuse (anti-bot, cloaking, blocage de votre IP) |
| `SUSPENDED` | Réponse 2xx dont le texte ressemble à une page de suspension, de parking ou par défaut |
| `DOWN_REMOVED` | 404 ou 410 |
| `DOWN_DNS` | Le nom de domaine ne se résout pas |
| `DOWN_CONN` | Résolution OK mais connexion impossible (refus, timeout, erreur TLS) |
| `SERVER_ERROR` | 5xx |
| `BLOCKED_LOCAL` | IP privée ou locale : non contactée |
| `INVALID` | URL non exploitable |

### Colonnes ajoutées au CSV

`statut`, `date_test`, `ip`, `code_http`, `redirection`, `titre`, `taille_extrait`, `ua_utilise`, `erreur`.

---

## 3. Mode test (terminal)

```bash
python3 check_urls_up.py urls_phishing_v0_50.csv --i-am-in-vm
python3 check_urls_up.py liste.txt -o resultat.csv --workers 5 --timeout 10 --i-am-in-vm
cat liste.txt | python3 check_urls_up.py - --i-am-in-vm
```

**Entrées acceptées** (format détecté automatiquement) :
- un CSV avec une colonne dont le nom contient « url » (`url_defanged` ou `url` en priorité), séparateur `,` `;` tabulation ou `|` ;
- un fichier texte avec une URL par ligne (les lignes commençant par `#` sont ignorées) ;
- `-` pour lire l'entrée standard.

**Sortie** : un CSV qui reprend vos colonnes et ajoute les colonnes de test. Par défaut, il s'appelle `<fichier>_verif_AAAAMMJJ.csv`. Un résumé s'affiche à la fin.

| Option | Rôle | Défaut |
|---|---|---|
| `-o`, `--output` | Fichier de sortie | `<entrée>_verif_<date>.csv` |
| `--workers` | Requêtes en parallèle | selon le CPU (2 à 10) |
| `--timeout` | Timeout réseau en secondes | 8 |
| `--single-ua` | N'essayer qu'un seul User-Agent | non |
| `--no-limit` | Lever la limite de 1000 URL | non |

---

## 4. Mode navigateur (`--web`)

```bash
python3 check_urls_up.py --web --i-am-in-vm
```

Le script affiche une adresse du type `http://127.0.0.1:8765/?t=<jeton>`. Ouvrez-la dans n'importe quel navigateur récent. La page permet de coller des URL ou de charger un fichier, de régler timeout, parallélisme et User-Agent, de suivre la progression en direct, de filtrer en cliquant sur un statut et de télécharger le CSV.

**VM distante** : ne l'exposez pas sur le réseau. Faites un tunnel SSH depuis votre poste, puis ouvrez l'adresse affichée avec son jeton.

```bash
ssh -L 8765:127.0.0.1:8765 utilisateur@vm
```

**Sécurité du mode web :**
- écoute sur `127.0.0.1` par défaut ;
- jeton secret aléatoire obligatoire, valeur de l'en-tête `Host` contrôlée (protection contre le DNS rebinding) ;
- politique de sécurité de page (CSP) stricte ;
- tout ce qui vient des sites testés (titres, redirections) est affiché comme texte, jamais comme HTML ;
- un seul test à la fois, 1000 URL maximum, timeout entre 2 et 60 s, 1 à 30 requêtes en parallèle.

Options : `--host`, `--port` (défaut 8765), `--allow-host`.

---

## 5. Mode collecte (`--collect`)

```bash
python3 check_urls_up.py --collect --target 50 --out urls_phishing_up.csv --i-am-in-vm
```

### Déroulement

1. **Pré-test réseau** : le script vérifie que la machine joint `https://example.com`. Sinon il s'arrête, car tout paraîtrait « mort » (désactivable avec `--skip-preflight`).
2. **Lecture du fichier existant** : les URL déjà présentes sont ignorées et le fichier n'est jamais écrasé. Les nouveaux `id` continuent la numérotation (`P051`, `P052`…).
3. **Téléchargement des sources**, avec cache disque (3 h par défaut) pour respecter les quotas.
4. **Normalisation et filtrage** : hôte en minuscules, sans fragment ni paramètres de suivi, doublons supprimés entre sources, hébergements partagés exclus (github.io, pages.dev, etc.), URL contenant un `@` exclues.
5. **Test par lots** : les sources sont consultées à tour de rôle. Seules les URL dont le statut est accepté sont retenues, avec un plafond par domaine.
6. **Sauvegarde après chaque lot** (écriture atomique). Un `Ctrl+C` conserve ce qui a déjà été retenu.
7. **Bilan par source** (candidats, testées, en ligne) et rappel sur les licences.

### Sources

| Source | Par défaut | Particularités |
|---|---|---|
| `phishunt` | oui | Flux sans clé, mis à jour toutes les heures, CC0. Les entrées sont des candidats suspects, non confirmés |
| `openphish` | oui | Flux communautaire, mis à jour toutes les 12 h, usage non commercial |
| `phishtank` | oui | Dump des URL vérifiées et en ligne, les plus récentes d'abord. Quota faible sans clé (`--phishtank-key` ou `PHISHTANK_APP_KEY`) |
| `phishing_database` | oui | Liste GitHub (MIT), tirage aléatoire. Liste ancienne : peu d'URL encore en ligne |
| `urlhaus` | non | Distribution de malware, pas du phishing d'identifiants. **Clé abuse.ch obligatoire** (`--urlhaus-key` ou `ABUSECH_AUTH_KEY`) |
| `--feed-file` | non | Votre propre fichier (CSV avec colonne `url`, ou une URL par ligne) |

### Options

| Option | Rôle | Défaut |
|---|---|---|
| `--sources` | Liste séparée par des virgules, ou `all` | phishunt, openphish, phishtank, phishing_database |
| `--target` | Nombre d'URL en ligne à ajouter | 50 |
| `--out` | CSV de sortie (complété s'il existe) | `urls_phishing_up.csv` |
| `--accept` | Statuts considérés comme « en ligne » | `UP,UP_REDIRECT` |
| `--max-checks` | Nombre maximal de tests | `max(400, 40 × target)` |
| `--max-per-domain` | URL maximum par domaine | 2 |
| `--keep-shared` | Garder les hébergements partagés | non |
| `--cache-dir`, `--cache-hours`, `--refresh` | Gestion du cache | `cache_feeds`, 3 h |
| `--seed` | Graine aléatoire (reproductibilité) | aléatoire |
| `--contact` | Identifiant envoyé aux flux (User-Agent `phishtank/<contact>`) | `projet-sir-insa` |
| `--skip-preflight` | Ne pas faire le pré-test réseau | non |

### Colonnes du CSV produit

`id`, `url_defanged`, `label` (`phishing` ou `malware` pour URLhaus), `categorie`, `marque_ciblee`, `source`, `date_collecte`, `fiabilite_label`, `licence_source`, `technique_ou_remarque`, puis les colonnes de test.

- `technique_ou_remarque` est une heuristique automatique (DNS dynamique, HTTP sans TLS, marque dans un sous-domaine, etc.). Elle contient aussi `recoupement : …` quand l'URL figure dans plusieurs sources, ce qui est un indice de fiabilité.
- `marque_ciblee` vient de la cible PhishTank quand elle existe, sinon d'une heuristique par mots-clés : **à relire**.
- `licence_source` indique si la ligne peut être versionnée dans un dépôt public.

---

## 6. Cas d'usage

| Je veux… | Commande |
|---|---|
| Savoir quelles URL de mon jeu de test répondent encore | `python3 check_urls_up.py urls_phishing_v0_50.csv --i-am-in-vm` |
| Vérifier rapidement quelques URL depuis le navigateur | `python3 check_urls_up.py --web --i-am-in-vm` |
| Construire un jeu de ~50 URL en ligne | `python3 check_urls_up.py --collect --target 50 --i-am-in-vm` |
| Compléter un jeu existant sans doublons | Même commande avec le même `--out` : le fichier est complété |
| Obtenir des résultats reproductibles | Ajouter `--seed 42` |
| N'utiliser que les sources fraîches | `--sources phishunt,openphish` |
| Garder aussi les pages qui répondent 403 | `--accept UP,UP_REDIRECT,UP_BLOCKED` |
| Exclure les redirections | `--accept UP` |
| Mesurer la durée de vie des URL | Relancer le mode test sur le même fichier à quelques heures d'intervalle et comparer les `statut` |
| Intégrer une liste interne | `--feed-file ma_liste.txt` |
| Tester sans le pré-test réseau | Ajouter `--skip-preflight` |

### Flux de travail conseillé pour le projet

1. Dans la VM, lancer `--collect` pour obtenir des URL **en ligne**.
2. Archiver tout de suite le HTML et la capture dans la VM (hors du script), car ces pages disparaissent en quelques heures.
3. Relancer le **mode test** sur le même fichier plus tard pour savoir lesquelles ont survécu.
4. Pour l'évaluation de l'outil, séparer les sources utilisées comme *features* de réputation de celles utilisées pour l'évaluation (voir les précautions méthodologiques du document des sources de données).

---

## 7. Limites et précautions

- **« En ligne » ne signifie pas « toujours du phishing »** : une page peut répondre 200 alors que son contenu a été nettoyé. Contrôlez la colonne `titre`.
- **Cloaking** : certains kits affichent une page normale ou une erreur selon le pays, l'appareil ou l'IP. Un `DOWN_*` ou `UP_BLOCKED` n'est pas définitif.
- **Détection `SUSPENDED`** : elle repose sur quelques motifs de texte, donc elle peut rater ou confondre certaines pages.
- **Résultat daté** : l'état change en quelques heures, d'où la colonne `date_test`.
- **Pas de proxy SOCKS intégré** : la sortie par VPN ou proxy se gère au niveau de la VM.
- **Ce script sonde la disponibilité** : il n'analyse pas le contenu et ne dit pas si une page est du phishing.
- **Licences** : les lignes PhishTank et OpenPhish ne doivent pas être poussées dans un dépôt public. Ajoutez le fichier produit et le dossier `cache_feeds/` au `.gitignore`.
- **État des tests** : le téléchargement réel de Phishing.Database et le fonctionnement complet sur un serveur local ont été testés. Les téléchargements de phishunt, OpenPhish, PhishTank et URLhaus n'ont pas pu être testés depuis l'environnement de développement. Lancez d'abord un petit essai (`--target 5`). Si une source échoue, le script le signale et continue avec les autres.

---

## 8. Dépannage

| Symptôme | Cause probable | Que faire |
|---|---|---|
| `Refus : ce script contacte de vrais sites…` | Option `--i-am-in-vm` absente | L'ajouter, après avoir vérifié que vous êtes dans la VM |
| `Pre-test echoue` | DNS ou ports 80/443 sortants bloqués | Vérifier le pare-feu de la VM et le résolveur DNS autorisé |
| Plus de 90 % de `DOWN_DNS` | DNS filtré, ou liste très ancienne | Tester avec un domaine connu ; essayer une source plus fraîche |
| Plus de 90 % de `DOWN_CONN` | Ports 80/443 sortants bloqués | Tester avec un site légitime |
| `[source] indisponible : HTTP 429` | Quota dépassé (PhishTank sans clé) | Attendre, utiliser le cache, ou fournir une clé |
| `[urlhaus] cle abuse.ch requise` | Clé absente | Créer une clé gratuite sur abuse.ch et la passer en option ou en variable |
| `Objectif non atteint` | Peu d'URL encore en ligne | Augmenter `--max-checks`, ajouter des sources fraîches, relancer plus tard |
| Beaucoup d'`UP_BLOCKED` | Anti-bot ou IP bloquée | Essayer plus tard, ou avec `--accept` élargi |
| Erreur à l'ouverture du mode web | Port déjà utilisé | Ajouter `--port <autre numéro>` |
