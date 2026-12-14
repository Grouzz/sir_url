# Compte rendu : test du registrar et des serveurs de noms (13/12)

Objectif : Vérifier si le registrar ou les serveurs de noms aident à distinguer un site de phishing d’un site légitime, par exemple si les attaquants se concentrent chez certains fournisseurs.

## Résultats

| Critère | Phishing | Légitimes | Décision |
| --- | --- | --- | --- |
| Registrar | 10 registrars pour 10 domaines | 26 sur 44 chez un spécialiste des marques | Retenu comme indice de légitimité |
| Serveurs de noms | Aucun fournisseur répété | Plusieurs fournisseurs répétés | Écarté, à revérifier |

## Conclusion

**Le registrar ne permet pas de repérer le phishing**, mais un registrar spécialisé dans la protection des marques (Nameshield, MarkMonitor, CSC, SafeBrands, Com Laude) est un indice rassurant : 26 légitimes sur 44, aucun phishing sur 10. Son absence ne prouve rien.

**Les serveurs de noms ne montrent aucune concentration côté phishing.** Nous ne les retenons pas.

## Limites

Seuls 10 domaines de phishing avaient un registrar connu. Un filtre DNS, découvert le 14/12, a pu fausser la collecte des serveurs de noms. Les sites légitimes sont surtout de grandes organisations.
