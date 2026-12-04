enregistrer tout les code d'en un même fichier
faite un dossier domaine.txt avec toute les URL 

dans un terminal aller dans le fichier et exécuter :
- pip install dnspython tldextract requests

pour tout exécuter : 
- python main.py domaines.txt
- python main.py domaines.txt --sortie resultats.json --csv resultats.csv

juste le DNS : 
- python dns_collecteur.py domaines.txt
- python dns_collecteur.py domaines.txt --csv resultats.csv

juste le RDAP :
- python rdap_collecteur.py domaines.txt
- python rdap_collecteur.py domaines.txt --csv resultats.csv
