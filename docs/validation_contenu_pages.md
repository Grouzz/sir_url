# Validation des métriques de contenu de page (#22)

Tests du 16/12/2026, dans la VM d'analyse.

## Outils

- `outils/outils_pages/page_features.py` : télécharge la page et lit son HTML sans l'exécuter (BeautifulSoup). Une ligne par URL, au format commun (#13).
- `outils/outils_pages/lancer_vm.sh` : lance l'outil dans un conteneur Docker jetable de la VM.
- `outils/format_commun.py evaluer` : taux de déclenchement par métrique et par label.
- Jeu artificiel (#26) : `data/artificiel/pages/liam.csv`, 70 pages écrites à la main, 70 sur 70 conformes à `cible_test`. Il vérifie l'outil et ne donne aucun taux.

## Jeux utilisés

| Jeu | Fichier | Pages lues | Pages non lues |
|---|---|---|---|
| Légitime v0 | `data/50_legitimes_v0.csv` | 47 sur 50 | 3 injoignables |
| Phishing v0 | `data/urls_phishing_up.csv` | 34 sur 50 | 13 injoignables, 3 qui ne sont pas du HTML |

## Résultats

Une métrique non mesurable (NA) n'entre pas dans le calcul : les taux sont sur les pages lues.

| ID | Métrique | Légitimes v0 (47) | Phishing v0 (34) | Explication |
|---|---|---|---|---|
| P1 | Champ mot de passe | 13 (28 %) | 8 (24 %) | Présent sur toute page de connexion, légitime ou non. Il mesure le type de page, pas le phishing : il ne sépare pas les deux jeux. |
| P2 | Formulaire envoyé vers un autre domaine | 0 (0 %) | 0 (0 %) | Aucun des formulaires de mot de passe n'envoie vers un autre domaine : les kits de phishing postent sur leur propre site. Pas de signal sur ce jeu. |
| P3 | Mot de passe envoyé en HTTP | 0 (0 %) | 0 (0 %) | Presque tout est en HTTPS. Les 4 URL en HTTP du jeu de phishing n'ont pas déclenché P3. Pas de signal sur ce jeu. |
| P5 | Marque citée sur un domaine qui n'est pas le sien | 0 (0 %) après correction, 2 (4 %) avant | 9 (26 %) après correction (estimé), 11 (32 %) avant | Seul signal net : titre de page, nom du site, h1 ou texte d'image. Les 2 faux positifs d'avant venaient du texte d'une image contenant « Orange » ou « Apple », deux noms aussi courants : ce texte n'est plus lu pour ces marques (le titre, le nom du site et les h1 le sont toujours). |
| P6 | Ressource chargée depuis le site de la marque | 1 (2 %) | 2 (6 %) | Touche peu de pages, mais les 2 phishing sont de vrais vols de ressources (un fichier de Steam, un fichier d'Apple). Le faux positif légitime charge un fichier Facebook. |
| P12 | Iframe cachée ou plein écran vers un autre domaine | 0 (0 %) après correction, 10 (21 %) avant | 0 (0 %) | Les 10 faux positifs d'avant étaient tous le bloc `noscript` de Google Tag Manager (iframe vers `googletagmanager[.]com`, affichée seulement sans JavaScript). Aucun déclenchement sur le phishing : pas de signal sur ce jeu. |
| P14 | Redirection immédiate vers un autre domaine | 2 (4 %) | 3 (9 %) | Les 2 légitimes renvoient vers un autre nom de domaine qui ressemble à un alias ou à un changement de nom. Ne sépare pas : trop peu de pages. |
| P17 | Téléchargement forcé | 2 (4 %) | 3 (9 %) | Légitimes : un lien `download` et un fichier fabriqué par JavaScript (`Blob`). Phishing : un lien `download` et 2 fichiers `Blob`. Ne sépare pas : trop peu de pages. |

## Réserves

- Marge d'erreur à 95 % : jusqu'à ±17 points sur 34 pages et ±14 points sur 47. Un écart de quelques pages n'est pas significatif.
- Les corrections de P12 et de P5 ont été faites après avoir vu ces résultats : les taux « après correction » sont ajustés sur le jeu v0. Les taux « avant correction » sont l'estimation indépendante.
- Le taux de phishing de P5 « après correction » est estimé (les 2 pages concernées retirées du compte), pas mesuré : les pages de phishing n'ont pas été rejouées, car elles disparaissent vite.
- 16 pages de phishing sur 50 n'ont pas pu être lues : elles sont NA pour les 8 métriques.
- 9 URL du jeu de phishing viennent de la même campagne (`myverif01` à `myverif09`).
- Pas d'analyse de la combinaison de plusieurs métriques : l'échantillon est trop petit.
