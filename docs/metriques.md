## Le tableau des metriques

| Métrique | Module | Outil | Gratuit / limite | Ce que ça révèle | Explication pour l'utilisateur |
|---|---|---|---|---|---|
| Date de création du domaine | Domaine/DNS |RDAP (rdap.org), whois | Gratuit, 10 requêtes / 10 s via rdap.org, whois non standardisé|L'âge du domaine |Ce site a été créé il y a 19 jours. Un domaine récent qui imite une marque est un signal d'alerte. |
| Enregistrements DNS | Domaine/DNS |dig (A, MX, NS) |Gratuit, pas de quota annoncé |IP, hébergeur, messagerie, gestionnaire du domaine | Si la réponse est vide le domaine est suspendu |
| Domaine réel (domaine enregistré) | URL/Typosquatting | tldextract (liste des suffixes publics) | Gratuit, local, sans quota | Le vrai propriétaire du site, quel que soit le reste de l'URL | Le site réel est account-verify.xyz, pas paypal.com. |
| Adresse IP à la place du nom | URL/Typosquatting | ipaddress (Python) | Gratuit, local, sans quota | Pas de nom de domaine, donc pas de propriétaire identifiable | Un site d'entreprise utilise un nom, pas une suite de chiffres. |
| Symbole @ dans l'URL | URL/Typosquatting | Analyse de l'URL | Gratuit, local, sans quota | Tout ce qui précède @ est ignoré par le navigateur | google.com@… mène en réalité vers le site écrit après le @. |
| Marque hors du domaine réel | URL/Typosquatting | Recherche de la marque dans les sous-domaines, le chemin ou avant un @ | Gratuit, local ; liste de marques à définir | Le nom d'une marque est affiché mais le site appartient à quelqu'un d'autre | Le nom PayPal apparaît, mais ce site n'appartient pas à PayPal. |
| Typosquatting (fautes de frappe) | URL/Typosquatting | Distance de Levenshtein contre une liste de marques | Gratuit, local ; liste de marques à définir | Nom à 1 ou 2 lettres d'une marque (paypl, gooogle) | Ce nom ressemble à PayPal à une lettre près. |
| Homoglyphes et punycode | URL/Typosquatting | Décodage idna + table de caractères proches | Gratuit, local, sans quota | Lettres cyrilliques ou chiffres imitant des lettres (pаypal, micros0ft) | Ce « a » est une lettre cyrillique : le site n'est pas PayPal. |
| Mots sensibles (login, verify, account…) | URL/Typosquatting | Liste de mots-clés | Gratuit, local, sans quota | Page conçue pour faire saisir des identifiants | L'adresse cherche à vous faire saisir vos identifiants. |
| Raccourcisseur d'URL | URL/Typosquatting | Liste (bit.ly, tinyurl…) | Gratuit, local, sans quota | La destination réelle est cachée | Destination inconnue : à suivre dans la sandbox avant de conclure. |
| Tirets, chiffres, « http » dans le nom | URL/Typosquatting | Analyse de l'URL | Gratuit, local, sans quota | Noms fabriqués (paypa1-secure-login, https-paypal) | Indice faible : le nom mélange une marque et des mots rassurants. |
| Extension (TLD) à risque | URL/Typosquatting | Liste de TLD (.xyz, .top, .live…) | Gratuit, local ; liste à justifier | Extensions bon marché très utilisées pour le phishing | Indice faible : beaucoup de sites légitimes les utilisent aussi. |
| Longueur, sous-domaines, profondeur, encodage % | URL/Typosquatting | Analyse de l'URL | Gratuit, local, sans quota | URL allongée ou obfusquée pour masquer le vrai domaine | Indice faible : de nombreux sites légitimes ont des URL longues. |
| Certificat HTTPS | Certificat/Contenu | | | | |
| Autorité de certification | Certificat/Contenu | | | | |
| Page de login clonée | Certificat/Contenu | | | | |
| Présence en liste noire | Réputation | | | | |
| Verdict VirusTotal | Réputation | | | | |

## Métriques du module Certificat/Contenu

Légende : **Prio** = MVP (à faire en premier) / V2 / V3. **Signal** : S = suspect, C = confiance.

### Certificat TLS

| ID | Métrique | Collecte | Signal suspect | Signal de confiance | Limites / faux positifs | Poids proposé | Prio |
|---|---|---|---|---|---|---|---|
| C1 | Certificat valide (chaîne, non expiré, non révoqué) | `openssl s_client` (code retour), dates `notBefore/notAfter` | Expiré, auto-signé, chaîne incomplète ou CA inconnue | Chaîne valide | Un site de phishing avec certificat valide est **la norme** : l'absence d'erreur ne prouve rien | Fort si invalide (+25), nul si valide | MVP |
| C2 | Âge du certificat (`now - notBefore`) | `openssl x509 -dates` | Émis depuis moins de 7 jours | Émis depuis plus de 90 jours, renouvelé plusieurs fois | Certificats courts (Let's Encrypt) = renouvellements fréquents donc âge du **premier** certificat plus parlant (voir C3) | +10 à +15 | MVP |
| C3 | Date du premier certificat jamais émis pour le domaine | crt.sh (min des `not_before`) | Premier certificat très récent (< 30 j) | Historique CT de plusieurs années | Borne basse de l'âge du domaine, à croiser avec RDAP (métrique domaine) | +15 | MVP |
| C4 | Nombre de certificats historiques pour le domaine | crt.sh | 0 ou 1 certificat | Nombreux certificats sur la durée | Domaine légitime récent = faux positif | +5 | V2 |
| C5 | Correspondance du nom (CN/SAN) avec l'hôte | `subjectAltName` | Hôte absent des SAN | Hôte présent | CN seul est déprécié, utiliser les SAN | +30 (mismatch) | MVP |
| C6 | Autorité de certification émettrice | champ `issuer` | CA gratuite **combinée** à d'autres signaux (domaine récent, brand dans l'URL) | CA commerciale connue + organisation validée | Let's Encrypt, ZeroSSL, Google Trust Services, Cloudflare servent aussi énormément de sites légitimes. **Ne jamais pénaliser la CA seule.** Utile comme feature de modèle, pas comme règle | +3 (combiné) | MVP |
| C7 | Niveau de validation : DV / OV / EV | OID dans `certificatePolicies` (2.23.140.1.2.1 = DV, .2.2 = OV, .1.1 = EV), présence de `O=` dans le subject | DV seul sur un site se présentant comme banque/marque | OV/EV avec organisation cohérente avec la marque | Les navigateurs n'affichent plus EV de façon distinctive, mais le champ reste exploitable. Beaucoup de sites légitimes sont en DV | +5 (combiné) | V2 |
| C8 | Certificat wildcard (`*.domaine`) | SAN | Wildcard sur domaine très récent | | Très courant côté légitime | +2 | V2 |
| C9 | Nombre et diversité des SAN | SAN | Beaucoup de domaines sans rapport (certificat mutualisé CDN ou kit de phishing multi-cibles) | | Cloudflare et autres CDN génèrent des SAN multiples légitimes | +5 | V2 |
| C10 | Domaine ressemblant à une marque dans les SAN (typosquat, homoglyphes, IDN/punycode `xn--`) | SAN + liste de marques + distance d'édition (`dnstwist`, `confusable_homoglyphs`) | `paypa1-secure.com`, `xn--...` | | Dépend de la qualité de la liste de marques | +25 | MVP |
| C11 | Présence de SCT (Certificate Transparency) | extension SCT du certificat | Absente (rare aujourd'hui pour les CA publiques) | Présente | Les CA publiques l'incluent presque toutes : peu discriminant | +5 | V3 |
| C12 | Paramètres cryptographiques (type et taille de clé, algorithme de signature) | `openssl x509 -text` | Algorithme faible (SHA-1, RSA < 2048) | | Très rare en phishing moderne, peu discriminant | +3 | V3 |
| C13 | Protocole et suites TLS négociés | `openssl s_client` / `testssl.sh` | TLS 1.0/1.1 uniquement | TLS 1.2/1.3 | Faible valeur pour le phishing, plutôt pour la qualité de configuration | +2 | V3 |
| C14 | Même certificat (empreinte SHA-256) ou même clé publique que des sites déjà classés phishing | empreinte + recherche crt.sh / Censys (si accès) | Empreinte déjà vue sur des URL malveillantes connues | | Nécessite une base locale d'empreintes | +20 | V3 |

### En-têtes HTTP

| ID | Métrique | Collecte | Signal suspect | Signal de confiance | Limites / faux positifs | Poids proposé | Prio |
|---|---|---|---|---|---|---|---|
| H1 | Nombre de redirections | `num_redirects` | > 3, ou chaîne traversant des domaines sans rapport | 0 à 1 redirection (http→https, www) | Les liens de tracking marketing (newsletters) enchaînent légitimement les redirections | +10 | MVP |
| H2 | Redirection vers un domaine différent (`Location`) | chaîne de redirections | Domaine final ≠ domaine initial, surtout vers un domaine récent | | Raccourcisseurs, SSO, tracking | +10 | MVP |
| H3 | Utilisation d'un raccourcisseur ou d'un service de redirection | liste de raccourcisseurs connus | URL initiale = bit.ly, tinyurl, etc. | | Légitime dans de nombreux cas. Surtout utile pour **déclencher le déroulage** | +3 | MVP |
| H4 | Code de statut final | `http_code` | 200 sur une page de login d'un domaine inconnu | | 403/404 = kit mort ou **cloaking** (le serveur filtre par IP ou User-Agent), ne pas conclure « sain » | info | MVP |
| H5 | `Content-Type` | en-tête | `application/octet-stream`, `application/x-msdownload`, `application/zip`, `application/vnd.android.package-archive` | `text/html; charset=utf-8` | Téléchargements légitimes de logiciels | +20 si exécutable | MVP |
| H6 | `Content-Disposition: attachment` / extension du fichier | en-tête + chemin de l'URL | Téléchargement automatique `.exe .msi .js .vbs .iso .lnk .scr .apk .hta` | | Même remarque que H5 | +25 si exécutable | MVP |
| H7 | Incohérence extension / type MIME | URL vs `Content-Type` | `.pdf` servi en `text/html` | | | +10 | V2 |
| H8 | `Content-Length` anormal | en-tête | Page minuscule (< 1 Ko) ou énorme | | Peu discriminant seul | +2 | V3 |
| H9 | En-tête `Refresh` ou redirection `meta refresh` | en-tête / HTML | Présent vers un autre domaine | | | +8 | V2 |
| H10 | Header `Server` / `X-Powered-By` | en-têtes | Versions obsolètes (ex. `PHP/5.x`), hébergement mutualisé low-cost | CDN réputé | Faible valeur isolée, utile comme feature | +2 | V3 |
| H11 | En-têtes de sécurité : `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` | en-têtes | Tous absents sur une page de login qui prétend être une grande marque | Présents et cohérents | Beaucoup de petits sites légitimes les omettent. **Faible poids**, intéressant pour détecter un faux « portail bancaire » | +4 | V2 |
| H12 | `Set-Cookie` | en-têtes | Cookies de tracking inattendus, ou aucun cookie de session sur un « portail connecté » | | Peu fiable | +1 | V3 |
| H13 | `Date` / `Last-Modified` | en-têtes | `Last-Modified` très récent sur une page censée être ancienne | | Souvent absent ou dynamique | +2 | V3 |
| H14 | Détection d'hébergement partagé / plateforme gratuite (`*.github.io`, `*.web.app`, `*.pages.dev`, `*.weebly.com`, `sites.google.com`…) | hôte vs liste de plateformes | Page de login sur plateforme gratuite, nom de marque dans le sous-domaine | | **Ne pas** juger la réputation du domaine parent : l'hébergeur est légitime, le contenu ne l'est pas. À traiter en réputation **de l'URL complète** | +10 | MVP |

### Contenu de la page

| ID | Métrique | Collecte | Signal suspect | Signal de confiance | Limites / faux positifs | Poids proposé | Prio |
|---|---|---|---|---|---|---|---|
| P1 | Présence d'un champ mot de passe | `input[type=password]` | Présent | Absent | Toute page de login légitime en a un : **déclencheur**, pas un score en soi. Active les contrôles P2 à P6 | 0 (déclencheur) | MVP |
| P2 | Destination du formulaire (`action`) | `form[action]` | `action` vers un autre domaine, vers un fichier `.php` d'un kit, vers un service tiers (formulaire Google/Telegram/Discord webhook, `formspree`, `mail.php`) | `action` relative ou même domaine | SSO légitime (OAuth, IdP externe) | +30 | MVP |
| P3 | Formulaire sans `action` ou en HTTP (non chiffré) | HTML | Mot de passe envoyé en HTTP, ou `action` vide + JS d'exfiltration | | | +20 | MVP |
| P4 | Types de données demandées | noms/`autocomplete`/labels des `input` | Mot de passe + carte bancaire, numéro de sécu, code OTP, phrase de récupération (seed wallet) sur le même formulaire | | Boutiques en ligne légitimes demandent une carte | +15 | V2 |
| P5 | Cohérence marque ↔ domaine | `<title>`, `og:site_name`, logo, texte vs domaine/eTLD+1 | Titre ou texte « PayPal / Microsoft / La Poste… » sur un domaine qui n'en est pas | Titre cohérent avec le domaine | Nécessite une liste de marques et domaines officiels | +35 | MVP |
| P6 | Ressources chargées depuis le site de la marque imitée (hotlinking : logo, CSS, JS) | URLs des `img/link/script` | La page charge `https://www.paypalobjects.com/...` mais est hébergée ailleurs | | Très discriminant et peu coûteux. Les kits récents copient les ressources en local | +25 | MVP |
| P7 | Hash du favicon | télécharger `/favicon.ico` ou `link[rel=icon]`, calculer **mmh3** (méthode Shodan) ou SHA-256 | Favicon identique à celui d'une marque connue, sur un domaine différent | | Nécessite une base de référence des favicons de marques | +25 | V2 |
| P8 | Similarité visuelle avec une page de marque (capture d'écran) | capture + hash perceptuel (pHash/dHash) ou modèle visuel | Forte similarité avec une page de login connue, domaine différent | | Plus coûteux, nécessite le mode navigateur (V2) | +35 | V3 |
| P9 | Similarité de structure HTML/DOM avec une page de référence | hash flou (**ssdeep**, **TLSH**) ou comparaison d'arbre DOM | Structure quasi identique à une page de login de marque | | Les frameworks standards donnent des faux positifs | +20 | V3 |
| P10 | Liens sortants | `a[href]` | Liens qui renvoient vers `#`, vers la vraie page de la marque (pour paraître crédible), ou tous cassés | Liens internes cohérents | | +8 | V2 |
| P11 | Faible quantité de texte / page minimaliste | ratio texte/HTML, nombre de mots | Quasi uniquement un formulaire + logo | | Pages de login légitimes aussi minimalistes | +3 | V3 |
| P12 | `iframe` cachée ou plein écran | `iframe` avec `width/height=0`, `display:none`, ou 100% | Présente, surtout vers un autre domaine | | Widgets légitimes (vidéo, paiement) | +15 | MVP |
| P13 | JavaScript obfusqué ou suspect | recherche de `eval(`, `atob(`, `unescape(`, `document.write(`, `String.fromCharCode`, longues chaînes base64/hex | Combinaison de plusieurs motifs, grandes chaînes encodées | | Minification légitime produit parfois des motifs proches : exiger plusieurs motifs | +15 | V2 |
| P14 | Redirections côté client | `window.location`, `meta http-equiv=refresh`, `location.replace` | Redirection immédiate ou conditionnée (User-Agent, referrer, géolocalisation) | | | +10 | MVP |
| P15 | Anti-analyse : clic droit désactivé, détection d'outils de dev, blocage de la sélection | patterns JS (`contextmenu`, `F12`, `debugger`) | Présent | | Quelques sites protègent leur contenu sans intention malveillante | +8 | V2 |
| P16 | Fausse vérification « CAPTCHA » invitant à coller une commande (technique ClickFix) | texte de la page : « Verify you are human », « Win+R », « Ctrl+V », `navigator.clipboard.writeText` | Présence de la combinaison texte + écriture dans le presse-papiers | | Technique en forte croissance, mérite une règle dédiée | +40 | V2 |
| P17 | Téléchargement forcé de fichier | `<a download>`, `Content-Disposition`, JS `Blob`/`createObjectURL` | Fichier exécutable, `.html` ou `.zip` protégé par mot de passe affiché dans la page | | Logiciels légitimes | +25 | MVP |
| P18 | Présence de formulaires dans une pièce jointe HTML ou `data:` URI | HTML | Page entièrement encodée en base64 dans un `data:` | | | +20 | V3 |
| P19 | Indicateurs de compromission (IoC) connus | motifs de kits (noms de fichiers type `/wp-includes/js/...login.php`, répertoires ouverts, `*.zip` de kits), regex Telegram `api.telegram.org/bot…`, Discord webhooks | Correspondance avec la base d'IoC maison | | À construire à partir de l'observation du jeu de test | +30 | V2 |
| P20 | Contenu en langue incohérente avec la marque ou fautes évidentes | détection de langue (`langdetect`) | Marque française avec texte en anglais approximatif | | Peu fiable | +3 | V3 |
| P21 | Mentions légales / copyright / coordonnées | texte | Copyright d'une marque sur un autre domaine, absence totale de mentions sur un site marchand | | | +5 | V3 |
