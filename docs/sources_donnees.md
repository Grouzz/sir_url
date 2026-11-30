# Sources de données pour les tests

> **Ne jamais ouvrir les URL de phishing depuis une machine hors VM.**

## 1. URL de phishing

| Source | Contenu | Accès | Format | Licence / restrictions | Remarques |
|---|---|---|---|---|---|
| **PhishTank** (Cisco Talos) | URL de phishing signalées et **vérifiées par la communauté**, avec cible imitée (`target`) | Dump téléchargeable (`data.phishtank.com/data/online-valid.*`), mis à jour toutes les heures. Sans clé d'application : quelques téléchargements par jour seulement. **L'inscription de nouveaux comptes est fermée depuis 2020** ⚠️ | CSV, JSON, XML, PHP sérialisé (+ `.gz`, `.bz2`) | Licence restrictive, usage non commercial à respecter | Excellente qualité de labels. User-Agent descriptif obligatoire. Utile aussi pour l'historique (`submission_time`, `verification_time`) |
| **OpenPhish** | URL de phishing actives, détectées automatiquement | **Community feed** gratuit pour usage non commercial, mis à jour moins souvent que les offres payantes. Offres Premium et base de données payantes, essai de 14 jours | TXT (une URL par ligne) | Non commercial pour le feed gratuit | Convient à un projet universitaire. Pas de cible imitée dans le feed gratuit. Recoupement fort avec les autres sources |
| **Phishing.Database** (GitHub) | Listes communautaires de domaines (`domains.list`), de **liens complets** (`links.list`) et d'IP | Libre, dépôt GitHub, pas d'inscription | Listes texte | Licence MIT | Plusieurs centaines de milliers d'entrées. Pas de vérification humaine : **plus de faux positifs** que PhishTank, à utiliser en complément. Contient aussi des hôtes de plateformes partagées |
| **URLhaus** (abuse.ch) | URL **de distribution de malwares** (pas du phishing de credentials) | Flux CSV en ligne gratuit ; l'API demande désormais une clé d'authentification abuse.ch ⚠️ | CSV, JSON, API | CC0 | Utile pour la partie « fichier malveillant » du sujet, et pour les tests antivirus (hash des fichiers fournis) |
| **phishunt.io** | Flux de phishing actif (mis à jour toutes les heures) et domaines suspects nouvellement enregistrés, API d'analyse | Flux téléchargeables et API (accès sans clé indiqué sur leur doc, à reconfirmer) ⚠️ | JSON, TXT, STIX 2.1 | À lire sur le site | Source plus récente et moins connue, à évaluer en qualité avant de s'y fier |
| **Jeux de données académiques** (extraits de pages, URL et features déjà calculées) | Voir ci-dessous | Téléchargement libre | CSV | Variable selon le jeu | Voir l'encadré « Jeux de données statiques » |
| **Toutes les bases de données issues de VirusTotal** | Contient un ensemble de sites qui recensent des domaines plus ou moins fiables (flagués par utilisateurs) | Varie en fonction des sites | Tous plus ou moins téléchargeable sous format TXT ou CSV | | **Grande banque de données**|

### Jeux de données statiques (utiles pour entraîner/valider sans dépendre de flux vivants)

À vérifier un par un (date de collecte, licence, doublons) avant usage :

- **PhiUSIIL Phishing URL Dataset** (UCI Machine Learning Repository) : environ 235 000 URL labellisées avec features extraites du contenu.
- **Web page phishing detection dataset** (Hannousse & Yahiouhandi, Mendeley Data) : 11 430 URL, 87 features, **équilibré 50/50** donc **non représentatif** de la réalité.
- **ISCX-URL-2016** (Université du Nouveau-Brunswick) : URL de phishing, malware, spam, défacement.
- Jeux **Phishpedia / PhishIntention** (travaux académiques de reconnaissance de marque) : intéressants pour la partie « page de login clonée » car ils incluent captures et marques cibles.

⚠️ Ces jeux sont **datés** : les kits de phishing évoluent vite. À utiliser pour prototyper, pas pour mesurer la performance finale.

---

## 2. URL légitimes (mesure des faux positifs)

| Source | Contenu | Accès | Format | Licence / restrictions | Remarques |
|---|---|---|---|---|---|
| **Tranco** (tranco-list.eu) | Classement de **domaines** les plus populaires, combinant plusieurs classements pour résister à la manipulation et conçu pour la recherche (listes versionnées et **reproductibles** par identifiant de liste) | Libre, téléchargement ou API | CSV (rang, domaine) | Libre pour la recherche, citer l'article | Référence retenue. **Ne contient que des domaines** : il faut fabriquer les URL (voir §3) |
| **Majestic Million** | 1 million de domaines classés par nombre de domaines référents | Libre | CSV | CC BY 3.0 | Classement basé sur les liens, donc biais différent de Tranco. Utile en recoupement |
| **Cisco Umbrella Top 1M** | Domaines les plus interrogés en DNS | ⚠️ Disponibilité à vérifier (le service de liste publique a pu changer) | CSV | | Contient beaucoup de domaines techniques (CDN, télémétrie) peu pertinents pour des URL cliquées |
| **Cloudflare Radar** (top domaines) | Classement de domaines | API gratuite avec compte | JSON | Conditions Cloudflare | Alternative moderne à Tranco |
| **Chrome UX Report (CrUX)** | Top origines visitées réellement | BigQuery (gratuit dans la limite du quota) | Table | Conditions Google | Origines, pas des URL complètes |
| **Common Crawl** | Crawl de masse du web : permet de récupérer de **vraies URL avec chemins** | Libre | WARC, index CDX | Libre, usage raisonnable | Très volumineux, à n'utiliser que pour échantillonner |

---

## 3. Construire un jeu de test légitime réaliste

Tranco donne des domaines, mais un détecteur de phishing voit des **URL complètes** (chemins, paramètres, pages de login). Un jeu légitime limité à `https://domaine/` sous-estime les faux positifs. Recommandation :

1. Prendre un échantillon stratifié de Tranco : top 1k, tranches 1k à 10k, 10k à 100k, 100k à 1M.
2. Pour chaque domaine, générer plusieurs URL : accueil, `/login`, `/signin`, `/account`, page d'aide, une page de contenu (récupérée depuis la page d'accueil).
3. Ajouter explicitement les **cas difficiles** à plusieurs titres, car ce sont eux qui produisent des faux positifs :
   - pages de **login légitimes** de grandes marques (Microsoft, Google, banques) ;
   - **raccourcisseurs** et liens de tracking d'emailing (redirections multiples) ;
   - **plateformes d'hébergement partagé** (`*.github.io`, `*.web.app`, `sites.google.com`, etc.) avec des pages légitimes ;
   - **SSO / OAuth** (formulaire vers un domaine différent légitimement) ;
   - sites légitimes **récents** (jeunes domaines, certificats récents) ;
   - domaines **internationaux** (IDN, TLD de pays).

## 4. Précautions méthodologiques

- **Fraîcheur et mort des URL** : une URL de phishing est souvent hors ligne après quelques heures. Pour avoir du contenu à analyser, il faut **collecter et archiver le HTML et la capture au moment de l'ingestion** (dans la VM), puis évaluer sur cet archive. Prévoir de rejouer les analyses hors-ligne.
- **Circularité** : si l'outil interroge PhishTank/OpenPhish comme **composante du score**, ne pas évaluer l'outil sur ces mêmes flux (il aurait 100 % par construction). Séparer : sources utilisées comme **features** (réputation) vs sources utilisées pour **l'évaluation**. Idéalement évaluer aussi avec les features de réputation désactivées pour juger les autres signaux (domaine, certificat, contenu).
- **Déséquilibre des classes** : dans la réalité, les URL malveillantes sont très minoritaires parmi les URL rencontrées. Un jeu 50/50 flatte la précision. Reporter précision, rappel, **taux de faux positifs** sur un jeu légitime large, et idéalement la précision à un ratio réaliste (par ex. 1 pour 100).
- **Déduplication** : normaliser les URL (casse de l'hôte, fragments, paramètres de tracking), dédupliquer, et éviter que les mêmes kits (même domaine, chemins différents) se retrouvent à la fois en entraînement et en test.
- **Séparation temporelle** : tester sur des URL **plus récentes** que celles utilisées pour calibrer les poids.
- **Qualité des labels** : PhishTank (vérifié humainement) est plus fiable que les listes automatiques. Échantillonner à la main un sous-ensemble pour estimer le bruit.
- **Licences** : PhishTank (licence restrictive) et OpenPhish (feed gratuit non commercial) : ne pas redistribuer les données dans le dépôt public. Mettre un script de téléchargement dans le repo, pas les données.
- **Sécurité** : stocker les URL en les « défanguant » (`hxxps://exemple[.]com`) dans les fichiers du dépôt, afin d'éviter les clics accidentels et les alertes de scanners.

## 5. Proposition de structure

```
data/
  phishing/
    phishtank_YYYYMMDD.csv      (non versionné, voir .gitignore)
    openphish_YYYYMMDD.txt
    phishing_database_links.txt
  legit/
    tranco_<LIST_ID>.csv         (conserver l'identifiant de la liste pour la reproductibilité)
    legit_urls_generated.csv
  archives/                       (HTML + captures, uniquement dans la VM)
scripts/
  fetch_datasets.sh
  build_legit_urls.py
```

## 6. Priorités

1. **PhishTank** (labels fiables) ou, si la clé n'est pas disponible, un dump téléchargé sans clé + **Phishing.Database** `links.list` + **OpenPhish** community feed.
2. **Tranco** (échantillon stratifié) + cas difficiles listés au §3.
3. **URLhaus** si l'outil doit couvrir les fichiers malveillants.
4. Jeux académiques en complément pour le prototypage.
