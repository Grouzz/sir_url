# Format commun d'entrée et de sortie des collecteurs (#13)

Tous les collecteurs lisent le même fichier d'entrée et écrivent le même type de fichier de sortie : **un CSV, une ligne par URL, une colonne par métrique**, chaque métrique pouvant être déclenchée (`1`), non déclenchée (`0`) ou non mesurable (`NA`). Les jeux de test passent ainsi dans tous les outils sans adaptation, et les résultats de plusieurs outils s'assemblent en un seul tableau.

Le module `outils/format_commun.py` fournit la lecture de l'entrée, l'écriture de la sortie, et quatre commandes : `verifier`, `fusionner`, `evaluer` et les convertisseurs des outils existants.

## 1. Entrée

Un fichier CSV en UTF-8, séparateur virgule, une ligne par URL.

| Colonne | Obligatoire | Lue par les outils | Rôle |
|---|---|---|---|
| `id` | oui | recopiée | Identifiant unique de la ligne (`P001`, `L012`, `A03`…). Sert à relier les sorties entre elles et au label |
| `url_defanged` | oui | **oui, seule colonne analysée** | URL défanguée : `hxxps://exemple[.]com/login` |
| `cible_test` | jeux artificiels | recopiée | Métrique que la ligne doit tester (`U5`, `D1`…) |
| `attendu` | jeux artificiels | recopiée | Résultat attendu pour cette métrique : `1` ou `0` |
| `label`, `marque_ciblee`, `source`, … | non | **jamais** | Réservées à l'évaluation : un outil ne doit pas les lire, sinon il « triche » |

`lire_entree()` ne transmet à l'outil que `id`, `url_defanged`, `cible_test` et `attendu`. Un fichier `.txt` (une URL par ligne) est aussi accepté pour un essai rapide : les identifiants `T001`, `T002`… sont alors créés.

Jeux disponibles : `data/50_phishing_urls.csv`, `data/50_legitimes_provisoire.csv`. Un jeu artificiel (#26) ajoute simplement `cible_test` et `attendu` :

```csv
id,url_defanged,label,cible_test,attendu,remarque
A01,hxxps://paypa1[.]com/,phishing,U5,1,une faute de frappe
A02,hxxps://www[.]paypal[.]com/,legitime,U5,0,vrai site
A04,hxxp://185[.]12[.]44[.]3/login,phishing,U5,0,IP : pas de nom à comparer
```

## 2. Sortie

Un fichier CSV en UTF-8 (ou JSON avec les mêmes champs), une ligne par `id` de l'entrée, dans cet ordre de colonnes :

| Colonnes | Contenu |
|---|---|
| `id`, `url_defanged` | Recopiés de l'entrée |
| `outil` | Nom du collecteur (`url_features`, `rdap_dns`, …) |
| `date_analyse` | Date et heure UTC (`2026-12-14T10:00:00Z`) : les mesures réseau changent dans le temps |
| `hote`, `domaine` | Nom d'hôte et domaine réel analysés |
| `erreur` | Problème global de la ligne (vide si tout s'est bien passé) |
| `cible_test`, `attendu` | Seulement pour un jeu artificiel |
| `disponibilite` | Facultatif : statut de `check_urls_up.py` (`UP`, `DOWN_DNS`…), ce n'est pas une métrique |
| Pour chaque métrique `X` : `X`, `X_valeur`, `X_detail` | L'état, la valeur mesurée, l'explication |

Exemple : `U4 = 1`, `U4_valeur = ` (vide), `U4_detail = Amazon (nom de domaine)`.

- **`X`** : l'état, toujours `1`, `0` ou `NA`.
- **`X_valeur`** : la mesure brute qui a servi à décider (âge en jours, extension, liste de MX…). Plusieurs valeurs sont séparées par `;`.
- **`X_detail`** : une phrase courte, réutilisable dans l'explication donnée à l'utilisateur. **Obligatoire quand l'état est `NA`** : elle dit pourquoi la mesure est impossible.

Les identifiants de métriques sont ceux de `docs/metriques.md` (#12). Quand une métrique contient plusieurs signaux distincts, on ajoute une lettre minuscule : `U1a`, `U1b`, `U1c`.

## 3. Les trois états

| État | Valeur | Sens | Exemple |
|---|---|---|---|
| Déclenchée | `1` | Le signal est présent | `D1 = 1` : domaine créé il y a 24 jours |
| Non déclenchée | `0` | On a pu mesurer, et le signal est absent | `D1 = 0` : domaine créé il y a 29 ans |
| Non mesurable | `NA` | Impossible de savoir : donnée absente, panne, limite de requêtes, métrique sans objet | `D1 = NA` : RDAP a répondu 429 (trop de requêtes) |

**Pourquoi trois états et pas deux** : si une panne réseau donnait `0`, on compterait « domaine ancien » pour un domaine dont on ne sait rien, et les taux de détection seraient faux. Avec `NA`, ces lignes sont exclues du calcul, et `evaluer` affiche leur nombre à part.

Règles pour choisir :
- **Panne, délai dépassé, quota atteint** → `NA` (ne jamais conclure à l'absence).
- **Métrique sans objet** pour cette URL → `NA`. Exemple : U5 (typosquatting) sur une adresse IP, puisqu'il n'y a pas de nom à comparer.
- **Absence constatée** → `0` ou `1` selon la métrique. Exemple : le DNS répond qu'il n'y a pas de MX → `D2 = 1` (signal « pas de messagerie »).
- Un **signal de confiance** suit la même règle : `1` veut dire que le signal est présent (`U1a = 1` : site officiel). C'est le score qui lui donnera un poids négatif.

## 4. Exemple par outil

### `outils/url_features.py` (U1 à U11)

```bash
python outils/url_features.py --csv data/50_phishing_urls.csv --sortie resultats_url.csv
```

U1 et U6 sont découpés en signaux distincts :

| ID | Signal |
|---|---|
| `U1a` | Domaine officiel d'une marque de la liste (confiance) |
| `U1b` | Site `.fr` très visité en France (confiance) — `NA` pour un domaine qui n'est pas en `.fr` / `gouv.fr`, car la liste ne couvre que ceux-là |
| `U1c` | Hébergement partagé (`sites.google.com`, `*.github.io`…) |
| `U6a` | Marque imitée par homoglyphes |
| `U6b` | Nom internationalisé (IDN), seul |

Cas `NA` : adresse illisible (toutes les métriques) ; adresse IP (U5, U6a, U6b, U9, U10) ; domaine hors `.fr` (U1b).

Extrait réel pour `hxxps://amazon-toop[.]top/pc` :

| id | outil | domaine | U1a | U1b | U1b_detail | U4 | U4_detail | U5 | U10 | U10_valeur |
|---|---|---|---|---|---|---|---|---|---|---|
| X3 | url_features | amazon-toop.top | 0 | NA | liste des sites populaires limitée aux .fr et gouv.fr | 1 | Amazon (nom de domaine) | 0 | 1 | top |

### `outils/outils_RDAP_et_DNS/` (D1, D2, et proposition D3 à D5)

Le collecteur garde sa propre sortie (une ligne par hôte, voir `comment_utiliser.md`) ; un convertisseur la passe au format commun **sans modifier le collecteur** :

```bash
cd outils/outils_RDAP_et_DNS
python main.py ../../data/50_phishing_urls.csv --sortie resultats.json
cd ..
python format_commun.py convertir-rdap-dns outils_RDAP_et_DNS/resultats.json ../data/50_phishing_urls.csv --sortie resultats_rdap_dns.csv
```

| ID | Signal | `NA` quand |
|---|---|---|
| `D1` | Domaine de moins d'un an (valeur : âge en jours) | pas de fiche, date absente, erreur RDAP |
| `D2` | Aucun serveur de messagerie (MX) | erreur DNS |
| `D3` | Aucune fiche RDAP ni whois (domaine probablement supprimé) — *proposition* | erreur RDAP, quota atteint |
| `D4` | Domaine suspendu par le registre — *proposition* | statut inconnu |
| `D5` | Registrar spécialisé dans la protection des marques (confiance) — *proposition* | registrar absent |

D3 à D5 reprennent les critères retenus dans `docs/RDAP_DNS/CONCLUSION.md`, mais ne sont pas encore dans `docs/metriques.md` : à valider avec jbayle-courtois et à ajouter au tableau (#12).

Exemple **fabriqué** (le réseau de test bloquait RDAP), qui reprend exactement les champs produits par le collecteur :

| id | D1 | D1_valeur | D2 | D3 | D4 | D5 | D5_valeur | D1_detail |
|---|---|---|---|---|---|---|---|---|
| X1 | 0 | 10694 | 0 | 0 | 0 | 1 | Nameshield | domaine créé il y a 10694 jours |
| X2 | NA | | 1 | 1 | NA | NA | | pas de fiche RDAP |
| X3 | 1 | 24 | 1 | 0 | 1 | 0 | NameSilo, LLC | domaine créé il y a 24 jours |
| X4 | NA | | NA | NA | NA | NA | | RDAP limite_atteinte : RDAP 429 après 3 essais |

### `outils/check_urls_up.py` (disponibilité)

Ce n'est pas une métrique : savoir si la page est encore en ligne sert à expliquer les `NA` des collecteurs qui chargent la page (C, H, P). Le convertisseur la range dans la colonne `disponibilite` :

```bash
python format_commun.py convertir-check-urls sortie_check.csv --sortie disponibilite.csv
```

| id | outil | disponibilite | erreur |
|---|---|---|---|
| X2 | check_urls_up | DOWN_DNS | DNS: aucune adresse |

### Collecteurs à venir : certificats (C), en-têtes HTTP (H), contenu de page (P), réputation (R)

Pas encore de script dans le dépôt. Ils écrivent directement au format commun avec `format_commun.py` :

```python
from format_commun import lire_entree, ligne_sortie, metrique, ecrire_sortie

lignes = []
for e in lire_entree("data/50_phishing_urls.csv"):
    cert = recuperer_certificat(e["url_defanged"])          # fonction de l'outil
    if cert is None:
        m = {"C2": metrique(None, detail="pas de connexion TLS (site hors ligne)")}
    else:
        m = {"C2": metrique(cert.age_jours < 30, cert.age_jours, f"certificat émis il y a {cert.age_jours} jours")}
    lignes.append(ligne_sortie(e, "certificats", m))
ecrire_sortie(lignes, "resultats_certificats.csv")
```

Résultat attendu :

| id | outil | C2 | C2_valeur | C2_detail |
|---|---|---|---|---|
| P003 | certificats | 1 | 6 | certificat émis il y a 6 jours |
| P017 | certificats | NA | | pas de connexion TLS (site hors ligne) |

## 5. Assembler, vérifier, évaluer

```bash
cd outils
# 1. vérifier qu'une sortie respecte le format (colonnes, états 1/0/NA, raison des NA)
python format_commun.py verifier resultats_url.csv resultats_rdap_dns.csv

# 2. assembler plusieurs outils : une ligne par id, toutes les métriques côte à côte
python format_commun.py fusionner resultats_url.csv resultats_rdap_dns.csv --sortie tout.csv

# 3. taux de déclenchement par label (lu dans les jeux, jamais dans la sortie), NA comptés à part,
#    et contrôle ligne par ligne des jeux artificiels (cible_test / attendu)
python format_commun.py evaluer tout.csv ../data/50_phishing_urls.csv ../data/50_legitimes_provisoire.csv
```

Extrait de `evaluer` sur un petit jeu artificiel :

```
Jeu artificiel : lignes en échec
- A04 U5 : NA (le site n'a pas de nom de domaine (adresse IP))
- A05 U5 : attendu 0, obtenu 1 — hxxps://chronowest[.]fr/
Bilan : 3 conformes, 1 en échec, 1 non mesurables
```

Le tableau de `fusionner` est l'entrée naturelle du futur score : une ligne par URL, toutes les métriques en colonnes, avec leurs explications.

## 6. Pour écrire un nouveau collecteur

- [ ] Lire l'entrée avec `lire_entree()` : seulement `id` et `url_defanged`.
- [ ] Une ligne de sortie par `id`, même si l'URL est invalide (tout en `NA`, avec la raison).
- [ ] Utiliser les identifiants de `docs/metriques.md` ; une lettre minuscule pour un sous-signal.
- [ ] `NA` dès que la mesure est impossible, jamais `0` par défaut.
- [ ] Une phrase dans `X_detail` pour chaque `1` et chaque `NA`.
- [ ] Passer `python format_commun.py verifier` sur la sortie avant de la partager.
