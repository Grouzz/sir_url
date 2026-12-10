## Validation des métriques domaine et DNS (T6)

Tests du 09/12/2026 dans la VM.

Scripts : `outils/outils_RDAP_et_DNS/`. 

Jeux : 50 URL de phishing (`data/50_phishing_urls.csv`) et 48 noms d'hôte valides du jeu légitime provisoire (`data/50_legitimes_provisoire.csv`).

| Signal | Phishing | Légitimes |
|---|---|---|
| Absence de MX | 46 sur 50 (92 %) | 3 sur 48 (6 %) |
| RDAP : domaine introuvable | 40 sur 50 (80 %) | 0 sur 48 |
| Domaine suspendu (`clientHold`) | 2 sur 10 trouvés | 0 sur 48 |
| Âge de moins d'un an | 0 sur 10 trouvés | 0 sur 48 |
| Âge médian | environ 6 ans | environ 21 ans |
| SPF connu | 7 sur 50 | 48 sur 48 |
| Adresse A ou CNAME | 49 sur 50 | 48 sur 48 |

## Signaux classés par pertinence

| Rang | Signal | Pourquoi |
|---|---|---|
| 1 | Absence de MX | Plus fort contraste fiable : 8 % de MX côté phishing contre 94 % côté légitimes. En partie favorisé par le jeu légitime (domaines officiels, donc messagerie) |
| 2 | Domaine introuvable (RDAP) | Contraste très fort (80 % contre 0 %), mais la cause n'est pas établie : presque tous ces noms répondent pourtant au DNS. Probablement lié à des domaines déjà supprimés. À ne pas retenir pour l'instant |
| 3 | Domaine suspendu | 2 cas sur 10 contre 0 sur 48 : signal rare |
| 4 | Âge du domaine | Ne sépare pas les deux jeux (aucun domaine de moins d'un an côté phishing). Pourtant en théorie les domaines les plus jeunes sont plus tangible à être des domaines malveillants. |
| 5 | SPF | Non exploitable : 43 résultats inconnus sur 50 |
| 6 | Adresse A ou CNAME | Aucun contraste (98 % contre 100 %) |

Quand RDAP trouve un domaine, la date, le registrar et les statuts sont toujours renseignés (58 sur 58).

## Limites

Jeux petits, jeu de phishing probablement en partie démantelé avant la mesure.
