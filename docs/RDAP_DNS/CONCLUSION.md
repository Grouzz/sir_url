# Conclusion : critères RDAP et DNS

Phishing : 50 URL. Légitimes : 48 noms valides.

| Critère | Source | Date | Phishing | Légitimes | Décision et raison |
| --- | --- | --- | --- | --- | --- |
| Absence de MX | DNS | 09/12, 14/12 | 46 sur 50 | 3 sur 48 (09/12) | Gardé  : bien plus fréquent côté phishing, surtout à cause des domaines disparus |
| Domaine introuvable | RDAP | 09/12 | 40 sur 50 | 0 sur 48 | Gardé : aucune fiche trouvée, probablement des domaines supprimés |
| Domaine suspendu | RDAP | 09/12 | 2 sur 10 trouvés | 0 sur 48 | Gardé : fiche existante mais domaine bloqué, pas forcément pour phishing |
| Âge de moins d’un an | RDAP | 09/12 | 0 sur 10 | 0 sur 48 | Gardé par précaution : un domaine récent peut être suspect, non confirmé par notre test |
| Registrar de protection de marque | RDAP | 13/12 | 0 sur 10 | 26 sur 44 | Gardé comme indice de légitimité : observé sur notre jeu seulement |
| ------------------- | -------| ------ | --------- | ---------- | ------------------------------------------------- |
| SPF | DNS | 09/12 | 43 inconnus sur 50 | 0 inconnu | Écarté avec un doute : trop peu de données côté phishing |
| Adresse (A ou CNAME) | DNS | 09/12 | 49 sur 50 | 48 sur 48 | Mesure faussée par le filtre |
| Serveurs de noms | DNS | 13/12 | Aucun répété | Plusieurs répétés | Aucune concentration côté phishing |
| Contact abuse | RDAP | 14/12 | 3 sur 3 | 44 sur 48 | Présent des deux côtés |

**SPF non concluant chez nous :** inconnu pour 43 sites de phishing sur 50, probablement car ces domaines n’existaient plus. Des recherches annexes observent un écart, mais il resterait secondaire : seul, il ne prouve rien et recoupe probablement le MX.

## Limites

- Un filtre DNS a détourné des requêtes ; nous l’avons contourné avec un DNS chiffré (14/12).
- Les échantillons sont petits, et les sites légitimes sont surtout de grandes organisations.
- Un site légitime piraté garde son âge et son registrar : ces indices ne doivent jamais annuler une alerte.
