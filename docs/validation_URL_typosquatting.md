# Validation des métriques URL et typosquatting (#18)

Les signaux d'usurpation de marque (U4, U5, U6) sont les seuls à séparer nettement phishing et URL légitimes : ils se déclenchent sur 86 % du jeu v0 et sur 0,3 % des domaines `.fr` légitimes testés. Mais sur un échantillon de phishing tiré au hasard, ils ne détectent que 10 % des URL : la plupart des URL de phishing n'affichent aucune marque de notre liste. Les autres métriques d'URL sont des indices faibles.

Tests du 08/12/2026, analyse passive : aucune URL n'a été chargée. Script : `outils/valider_url_features.py`.

## Jeux utilisés

| Jeu | Contenu | Limite |
|---|---|---|
| Jeu v0 phishing | 50 URL (`data/50_phishing_urls.csv`, #11) | Choisies parce qu'une marque y est visible : U4 est favorisé par construction |
| Jeu v0 légitime (provisoire) | 50 URL (`data/50_legitimes_provisoire.csv`) construites à partir des domaines officiels de la liste #17, avec des cas difficiles (pages de connexion, raccourcisseur, URL de suivi, hébergement partagé, IP locale) | Construit à partir de la liste de référence : U1 est favorisé par construction. À remplacer par le jeu légitime de la #11 |
| Échantillon élargi | 5 000 URL tirées au hasard parmi 789 054 URL de phishing actives ([Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database)) | Labels non vérifiés à la main |
| Domaines légitimes hors liste | 3 000 domaines `.fr` tirés parmi les sites visités en France, rangs 5 000 à 100 000 ([CrUX](https://github.com/zakird/crux-top-lists)) | Pages d'accueil seulement : ne teste que les métriques sur le nom de domaine |

## Résultats

| ID | Métrique | Jeu v0 phishing | Jeu v0 légitime | Phishing élargi (5 000) | Domaines .fr légitimes (3 000) |
|---|---|---|---|---|---|
| U1 | Domaine officiel d'une marque de la liste (confiance) | 0 % | 92 % | 0 % | — |
| U1 | Domaine .fr très visité en France (confiance) | 0 % | 68 % | 0 % | — |
| U1 | Hébergement partagé d'une marque (sites.google.com, *.github.io…) | 0 % | 2 % | 4,4 % | — |
| U2 | IP publique à la place du nom | 0 % | 0 % | 1,2 % | — |
| U3 | @ dans l'hôte | 0 % | 0 % | 0,02 % (1 URL) | — |
| U4 | Marque hors du domaine officiel | **86 %** | **0 %** | 9,8 % | 0,2 % |
| U5 | Typosquatting (1 ou 2 fautes) | 6 % | 0 % | 1,1 % | 0,2 % |
| U6 | Marque imitée par homoglyphes | 0 % | 0 % | 0,04 % (2 URL) | 0 % |
| U6 | Nom internationalisé (IDN), seul | 0 % | 0 % | 0,2 % | — |
| U7 | Mots sensibles | 32 % | 32 % | 24,4 % | — |
| U8 | Raccourcisseur | 0 % | 2 % | 0 % | — |
| U9 | 2 tirets ou plus, 3 chiffres ou plus, « http » dans le nom | 14 % | 0 % | 9,0 % | 6,5 % |
| U10 | Extension à risque | 18 % | 0 % | 9,8 % | — |
| U11 | URL de plus de 75 caractères, 3 sous-domaines ou plus, ou 4 niveaux de chemin ou plus | 18 % | 18 % | 37,3 % | — |
| | **U4 ou U5 ou U6 (usurpation)** | **86 %** | **0 %** | **10,3 %** | 0,3 % |

## Ce que montrent les erreurs

- **Phishing manqué dans le jeu v0** : les 7 URL Chase et Santander. Ces banques ne sont pas dans la liste #17 (choix volontaire : elles ne visent pas les étudiants de l'INSA). U4 dépend entièrement de la liste.
- **Faux positifs U4 sur les domaines .fr** (5 sur 3 000) : filiales officielles (`labanquepostale-assurancescartes.fr`, `sfr-discover.fr`, `edf-oa.fr`), un comité d'entreprise (`cse-francetravail-paca.fr`) et un homonyme (`free-bouddha.fr`). Les CROUS régionaux et les autres INSA étaient signalés avant l'ajout des motifs `crous-*.fr` et `insa-*.fr`.
- **Faux positifs U5** (5 sur 3 000) : `chronowest.fr` (Chronopost), `finance-heros.fr` (Binance), `office64.fr`, `franceconcert.fr`. La comparaison des morceaux du nom est limitée aux marques de 7 lettres et plus ; avec 5 lettres, on comptait 11 faux positifs (`appli` / `apple`, `imports` / `impots`).
- **Domaine officiel qui héberge du phishing** : `sites.google.com` et `*.hosting.ovh.net` apparaissent dans l'échantillon. Ils sont désormais exclus du signal de confiance U1.
- **U6** : les noms internationalisés sont surtout des mots étrangers légitimes (turc, coréen). Seule l'imitation d'une marque (`metảmask`, `pаypal`) est un signal fort.

## Justification de la liste d'extensions à risque (U10)

Règle : une extension est « à risque » si elle représente au moins 0,3 % des domaines de phishing et si elle y est au moins 5 fois plus fréquente que parmi les sites visités en France. Seules les extensions génériques et les extensions gratuites Freenom (`.tk`, `.ml`, `.ga`, `.cf`, `.gq`) sont retenues : les extensions de pays (`.cn`, `.br`, `.in`, `.id`) dépassent aussi le seuil, mais les signaler pénaliserait les étudiants internationaux.

Données : 217 376 domaines de phishing distincts (Phishing.Database) et 698 736 domaines visités en France (CrUX, novembre 2026).

| Extension | Part des domaines de phishing | Part des sites visités en France | Rapport |
|---|---|---|---|
| .top | 5,49 % | 0,148 % | 37 |
| .xyz | 3,30 % | 0,158 % | 21 |
| .tk | 1,98 % | 0,000 % | > 1 000 |
| .info | 1,60 % | 0,323 % | 5 |
| .ml | 1,24 % | 0,001 % | 869 |
| .ga | 0,96 % | 0,004 % | 267 |
| .icu | 0,89 % | 0,017 % | 51 |
| .cf | 0,72 % | 0,001 % | > 1 000 |
| .gq | 0,70 % | 0,001 % | > 1 000 |
| .click | 0,63 % | 0,078 % | 8 |
| .buzz | 0,54 % | 0,016 % | 34 |
| .club | 0,54 % | 0,095 % | 6 |
| .vip | 0,47 % | 0,060 % | 8 |
| .cyou | 0,37 % | 0,015 % | 26 |
| .cfd | 0,30 % | 0,022 % | 14 |

Ensemble : ces 15 extensions couvrent **19,7 % des domaines de phishing** et **0,94 % des sites visités en France**. Retirées de l'ancienne liste parce qu'elles ne passent pas la règle : `.shop` (rapport 3,6), `.online` (3,8), `.site` (3,2), `.live` (4,7).

## Conclusions par métrique

| ID | Conclusion | Poids proposé | Priorité proposée |
|---|---|---|---|
| U1 | Fort signal de confiance, sauf sur un hébergement partagé (qui devient un signal suspect, voir H14) | -1 (officiel ou populaire), +1 (hébergement partagé) | MVP |
| U2 | Rare mais sans ambiguïté une fois les IP privées exclues | +1 | MVP |
| U3 | Très rare (1 URL sur 5 000), coût nul | +1 | V2 |
| U4 | Meilleur signal, mais limité aux marques de la liste | +1 | MVP |
| U5 | Peu fréquent, peu de faux positifs | +1 | MVP |
| U6 | Rare ; ne compter que l'imitation d'une marque, pas l'IDN seul | +1 | V2 |
| U7 | Non discriminant seul (32 % des deux côtés dans le jeu v0) ; utile pour l'explication | +1 seulement avec U4, U5 ou U6 | V3 |
| U8 | Ne se juge pas : sert à déclencher le suivi de redirection (H3) | 0 | MVP (déclencheur) |
| U9 | Faible : 6,5 % des domaines .fr légitimes | +1 | V2 |
| U10 | Utile, liste justifiée par les données | +1 | MVP |
| U11 | Non discriminant sur le jeu v0 ; seuils à revoir avec un vrai jeu d'URL légitimes complètes | +1 | V3 |

## Reste à faire

- Refaire la mesure avec le jeu légitime de la #11 à la place du jeu provisoire.
- Ajouter à la liste #17 les domaines locaux si la DSI fournit les requêtes DNS du campus.
