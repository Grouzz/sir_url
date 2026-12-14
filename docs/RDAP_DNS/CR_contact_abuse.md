# Compte rendu : test du contact abuse, test du 14/12/2026.

objectif : Vérifier si le contact abuse du réseau qui héberge un site aide à reconnaître le phishing.

## Méthode

Script : `outils/outils_RDAP_et_DNS/test_abuse.py`.

1. Résolution DNS de chaque nom avec un résolveur chiffré (DNS sur HTTPS, 1.1.1.1), car un filtre DNS renvoyait la même adresse privée pour tous les sites de phishing.
2. Interrogation RDAP (rdap.org) de la première adresse IPv4.
3. Lecture de l’e-mail de l’entité ayant le rôle `abuse`.

## Résultats

| Jeu | Sites testés | Avec contact | Sans contact | Erreurs |
| --- | --- | --- | --- | --- |
| Phishing (50 au départ) | 3 | 3 | 0 | 0 |
| Légitimes | 48 | 44 | 4 | 0 |

Côté phishing : HostingRaja, 255.hk et AWS, un site chacun. Côté légitimes, les plus fréquents sont Cloudflare (9), Akamai (7) et AWS (3).

## Conclusion

**Le contact abuse n’est retenu ni comme indice de phishing ni comme indice de légitimité.** Il est présent chez 44 sites légitimes sur 48, mais aussi chez les 3 sites de phishing testés.

Seuls 3 sites de phishing ont pu être testés, car les autres n’avaient plus d’adresse IPv4 : sur 50 noms, 41 n’existaient plus, 2 étaient en erreur et 4 répondaient au DNS sans adresse IPv4.

Cloudflare (9), Akamai (7) et AWS (3) sont fréquents chez les légitimes, soit 19 sites sur 48. Cela ne suffit pas pour conclure qu’un site est légitime : AWS apparaît aussi côté phishing, et l’échantillon de phishing est trop petit. Akamai reste une piste à vérifier sur un lot de phishing plus grand.

Le contact abuse reste utile pour indiquer à qui signaler un site, mais nous ne l’ajoutons pas au score.

## Conclusion

**Le contact abuse n’indique ni le phishing ni la légitimité** : on le trouve chez 44 légitimes sur 48 et chez les 3 sites de phishing testés. Seuls 3 l’ont été faute d’adresse IPv4 pour les autres (sur 50 noms : 41 inexistants, 2 en erreur, 4 sans IPv4).

Cloudflare (9), Akamai (7) et AWS (3) couvrent 19 légitimes, mais AWS apparaît aussi côté phishing. Akamai reste à vérifier sur un lot de phishing plus grand.
