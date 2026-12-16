# Recouvrement entre services de réputation

Les services de réputation se recoupent-ils, et certains en contiennent-ils d’autres ? Le but est de savoir lesquels utiliser.

## Recouvrements documentés (non mesurés)

| Service | Recouvert par | Nature du lien |
| --- | --- | --- |
| OpenPhish | VirusTotal | OpenPhish est l’un de ses moteurs |
| PhishTank | VirusTotal | Phishtank est l’un de ses moteurs |
| Google Safe Browsing | VirusTotal | Google Safebrowsing est l'un des moteurs |
| Phishing.Database | VirusTotal | Phishing Database est l’un de ses moteurs |

## Mesure du recouvrement entre listes

Mesure du 15/12 et 16/12 avec outils/mesurer_recouvrement.py, sur les téléchargements du jour : OpenPhish (300 URL), PhishTank (41 563 URL), Phishing.Database (788 906 URL).

| Niveau | Liste | OpenPhish | PhishTank | Phishing.Database |
| --- | --- | --- | --- | --- |
| URL exacte | OpenPhish (300) | - | 2 % (6) | 0 % (0) |
| URL exacte | PhishTank (41 563) | moins de 1 % | - | 2 % (1 000) |
| URL exacte | Phishing.Database (788 906) | 0 % | moins de 1 % | - |
| Domaine | OpenPhish (83) | - | 29 % (24) | 23 % (19) |
| Domaine | PhishTank (5 174) | moins de 1 % | - | 10 % (513) |
| Domaine | Phishing.Database (220 042) | moins de 1 % | moins de 1 % | - |

Les chiffres du tableau sont ceux du 15/12/2026. La mesure a été refaite le 16/12/2026 avec des résultats quasiment identiques.

=> Les trois listes se recoupent peu : au plus 2 % par URL exacte. Aucune ne contient une autre, elles sont complémentaires.
=> Le recouvrement par domaine est plus élevé (29 % des domaines d’OpenPhish sont dans PhishTank). 

## Conclusion

Aucun des trois services mesurés n’en rend un autre inutile : pour couvrir un maximum de phishing, il faut les croiser. 

À titre provisoire, d’après le recensement et cette mesure :

- **Retenus :** OpenPhish et PhishTank en liste locale, Safe Browsing en API.
- **Secours :** VirusTotal pour les cas ambigus
- **Complément :** Phishing.Database, avec plus de faux positifs.

## À venir

- Mesure du recouvrement avec VirusTotal, qui demande une clé. Sa limite d’environ 4 requêtes par minute la ralentit.
