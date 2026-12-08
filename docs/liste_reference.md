# Liste de référence pour le typosquatting (#17)

La liste de référence sert à deux choses : reconnaître le domaine officiel d'une marque (signal de confiance) et détecter les noms qui l'imitent (U4, U5, U6). Elle est faite pour les étudiants de l'INSA Lyon : établissement, vie étudiante, administrations, banques et services qu'ils utilisent, plus les marques internationales les plus usurpées.

## Fichiers

| Fichier | Contenu | Rôle |
|---|---|---|
| `data/reference/cibles_prioritaires.csv` | 56 marques : mots-clés, domaines officiels, catégorie, raison, sources | Calcul de distance (U4, U5, U6) et domaines officiels (U1) |
| `data/reference/populaires_fr_crux_202611.csv` | 1 418 domaines `.fr` et `gouv.fr` parmi les 5 000 sites les plus visités en France | Signal de confiance « domaine très visité en France » (U1) |
| `outils/construire_reference.py` | Régénère la liste des domaines populaires à partir du fichier CrUX du mois | Mise à jour mensuelle |

## Cibles prioritaires : répartition

| Catégorie | Marques |
|---|---|
| Établissement et vie étudiante | INSA Lyon, CROUS / etudiant.gouv.fr, Izly, CVEC, Parcoursup, Mon Master, TCL, Doctolib |
| Administrations | Impôts, Ameli, CAF, ANTAI, ANTS, FranceConnect, France Travail, Service-Public, URSSAF, Mon compte formation |
| Banques | Crédit Agricole, La Banque Postale, Société Générale, BNP Paribas, LCL, CIC, Crédit Mutuel, Caisse d'Épargne, BoursoBank, Revolut |
| Télécoms, énergie, hébergement | Orange, SFR, Free, Bouygues Telecom, OVHcloud, EDF |
| Livraison, commerce, transport | La Poste / Colissimo, Chronopost, Mondial Relay, DHL, Amazon, Vinted, Leboncoin, SNCF Connect |
| International | Microsoft, Google, Apple, Facebook, Instagram, WhatsApp, Netflix, Steam, Roblox, Discord, PayPal, Coinbase, Binance, MetaMask |

Règles de mots-clés : un mot de moins de 5 lettres (sfr, caf, lcl, ovh) n'est reconnu que comme mot entier ; un mot de 5 lettres ou plus est aussi reconnu en début ou en fin de mot (`steamcommunnity`, `isupportsapple`), mais pas au milieu (`antai` dans `nantais`). Les domaines officiels acceptent des motifs : `insa-*.fr` (autres INSA), `crous-*.fr` (CROUS régionaux).

## Sources

| Code | Source | Ce qu'elle justifie |
|---|---|---|
| S1 | [Vade, marques les plus usurpées en 2023 (via KultureGeek)](https://kulturegeek.fr/news-305226/facebook-microsoft-credit-agricole-marques-plus-usurpees-phishing) | Facebook, Microsoft, Crédit Agricole ; marques françaises du top 20 : Orange, La Banque Postale, SFR, OVH, Société Générale |
| S2 | [Service-Public, fiche hameçonnage](https://www.service-public.gouv.fr/particuliers/actualites/A15580) | Organismes officiels cités : banque, impôts, CAF, Ameli |
| S3 | [Cybermalveillance.gouv.fr, état de la menace 2023](https://www.Cybermalveillance.gouv.fr/medias/2024/03/040324CPRA23.pdf) | Faux avis d'amende (ANTAI) : forme d'hameçonnage la plus consultée |
| S4 | [economie.gouv.fr, faux courriels de l'administration](https://www.economie.gouv.fr/particuliers/numerique-et-cybersecurite/faux-courriels-et-appels-de-ladministration-les-bonnes) | France Travail, Mon compte formation ; sites de l'administration en `.gouv.fr` ou `.fr` |
| S5 | [Check Point T4 2025 (via Siècle Digital)](https://siecledigital.fr/2026/01/20/microsoft-reste-la-marque-la-plus-copiee-par-les-cybercriminels/) | Microsoft marque la plus imitée ; campagnes Roblox visant les jeunes |
| S6 | [Classement Chrome (CrUX) France, novembre 2026](https://github.com/zakird/crux-top-lists) | Popularité réelle des sites en France ; `insa-lyon.fr`, `izly.fr`, `antai.gouv.fr` dans le top 5 000 |
| S7 | [INSA Lyon : page d'authentification unique](https://theses.insa-lyon.fr/publication/2013ISAL0084/these.pdf), [FAQ 2025 (inscriptions)](https://www.insa-lyon.fr/sites/www.insa-lyon.fr/files/faq-2025.pdf) | `login.insa-lyon.fr` ; `ins.insa-lyon.pc-scol.fr` |
| S8 | [Fuite de données du CROUS, 774 000 étudiants (IT-Connect)](https://www.it-connect.fr/piratage-du-crous-les-donnees-de-774-000-etudiants-dans-la-nature-mars-2026/), [services etudiant.gouv.fr](https://www.etudiant.gouv.fr/fr/les-crous?page=5) | CROUS, Izly, CVEC : cibles probables de campagnes ciblées |
| S9 | Jeu de test v0 (`data/50_phishing_urls.csv`) | Marques effectivement ciblées dans nos données |
| S10 | [McAfee, marques les plus usurpées en fin d'année 2025](https://www.mcafee.com/blogs/fr-fr/security-news/classement-des-marques-les-plus-usurpees-lors-des-fetes-de-fin-d-annee/) | Apple, Steam, Amazon |
| S11 | [Phishing.Database, liste `phishing-links-ACTIVE` du 08/12/2026](https://github.com/mitchellkrogza/Phishing.Database) | Fréquence des marques dans 789 054 URL de phishing actives |

## Choix et limites

- **Chase, Santander, Wells Fargo et USPS ne sont pas dans la liste**, alors qu'ils sont fréquents dans le phishing mondial : ils ne concernent pas les étudiants de l'INSA. Conséquence mesurée dans la #18 : les 7 URL Chase et Santander du jeu v0 ne sont pas détectées par U4.
- **La liste des domaines populaires ne sert pas au calcul de distance** : comparée aux 5 000 sites les plus visités en France, elle produisait 11 faux positifs sur 3 000 domaines légitimes (`pampers.fr` proche de `pappers.fr`) pour 1 seule URL de phishing détectée sur 5 000.
- **Un domaine officiel n'est pas toujours sûr** : `sites.google.com`, `*.sharepoint.com` ou `*.hosting.ovh.net` permettent à n'importe qui de publier. Ces hôtes sont exclus du signal de confiance (voir H14).
- **Les sites pour adultes sont retirés** de la liste des domaines populaires : ce ne sont pas des cibles d'hameçonnage pertinentes, et le dépôt est public.
- **Mise à jour** : relancer `construire_reference.py` chaque mois avec le nouveau fichier CrUX, et relire les cibles prioritaires à chaque rentrée (nouveaux services étudiants).

## Requêtes DNS du campus

Pas obtenues pour l'instant : seule la DSI de l'INSA a accès aux journaux de ses résolveurs DNS. Ces journaux associent une adresse IP à chaque site visité : ce sont des données personnelles (RGPD), qu'on ne peut pas recevoir telles quelles.

Ce qu'on peut demander sans donnée personnelle : **la liste agrégée des domaines les plus demandés** sur le réseau étudiant (par exemple les 2 000 premiers sur un mois), avec le nombre de requêtes, **sans adresse IP ni horodatage**, et en ne gardant que les domaines demandés par au moins 20 machines différentes, pour qu'aucun domaine ne désigne une personne.

Intérêt : connaître les services réellement utilisés à l'INSA (plateformes de cours, logiciels, banques en ligne des étudiants) et compléter les cibles prioritaires avec des domaines locaux que CrUX ne voit pas. Demande à faire passer par les encadrants auprès de la DSI ou du RSSI.
