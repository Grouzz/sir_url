import dns_collecteur
import rdap_collecteur
from entrees_sorties import cli

if __name__ == "__main__":
    cli("Collecteur RDAP + DNS (analyse passive).", [rdap_collecteur, dns_collecteur])
