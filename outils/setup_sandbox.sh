#!/usr/bin/env bash
# setup_sandbox.sh - Configure la VM d'analyse du projet SIR (issue T4)
#
# A lancer UNE fois dans la VM Ubuntu, apres l'installation :
#   sudo bash setup_sandbox.sh
#
# Ce que fait le script :
#   1. installe Docker s'il n'est pas deja la ;
#   2. installe un pare-feu pour les conteneurs :
#        - autorise : web (TCP 80 et 443) et DNS vers le resolveur de la VM ;
#        - bloque   : reseaux locaux (INSA, box, machine hote), adresses speciales,
#                     tout autre port, et tout acces des conteneurs a la VM elle-meme ;
#   3. reapplique ce pare-feu automatiquement a chaque demarrage (service systemd) ;
#   4. telecharge l'image utilisee par les tests de filtrage.

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Erreur : lance ce script avec sudo : sudo bash setup_sandbox.sh"
  exit 1
fi

if ! grep -q '^nameserver 10\.0\.2\.3' /run/systemd/resolve/resolv.conf 2>/dev/null; then
  echo "Attention : la VM n'utilise pas le DNS 10.0.2.3 du NAT VirtualBox."
  echo "Eteins la VM, puis sur l'ordinateur hote lance :"
  echo "  VBoxManage modifyvm sandbox-sir --nat-dns-proxy1 on"
  echo "Redemarre la VM et relance ce script."
  exit 1
fi

echo "== 1/4 Docker =="
if ! command -v docker >/dev/null 2>&1; then
  apt-get update
  apt-get install -y docker.io
fi
systemctl enable --now docker

echo "== 2/4 Script de pare-feu =="
cat > /usr/local/sbin/sandbox-firewall.sh <<'FIREWALL'
#!/usr/bin/env bash
# Pare-feu des conteneurs de la sandbox SIR.
# Ne filtre que le trafic qui SORT des conteneurs (interface docker0).
set -euo pipefail

BR=docker0

# Resolveur DNS autorise : le proxy DNS du NAT VirtualBox (10.0.2.3).
# Il faut l'activer une fois, VM eteinte, depuis l'ordinateur hote :
#   VBoxManage modifyvm sandbox-sir --nat-dns-proxy1 on
DNS=10.0.2.3

# Chaine reservee par Docker aux regles de l'utilisateur.
iptables -N DOCKER-USER 2>/dev/null || true
iptables -F DOCKER-USER

# 1) DNS : uniquement vers le resolveur de la VM.
iptables -A DOCKER-USER -i "$BR" -p udp -d "$DNS" --dport 53 -j RETURN
iptables -A DOCKER-USER -i "$BR" -p tcp -d "$DNS" --dport 53 -j RETURN

# 2) Reseaux locaux et adresses speciales : interdits.
#    10.0.0.0/8 couvre aussi 10.0.2.2, qui mene a la machine hote en NAT VirtualBox.
for NET in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8; do
  iptables -A DOCKER-USER -i "$BR" -d "$NET" -j DROP
done

# 3) Web vers Internet : autorise.
iptables -A DOCKER-USER -i "$BR" -p tcp -m multiport --dports 80,443 -j RETURN

# 4) Tout le reste venant des conteneurs : interdit.
iptables -A DOCKER-USER -i "$BR" -j DROP

# Le reste du trafic (hors conteneurs) continue normalement.
iptables -A DOCKER-USER -j RETURN

# 5) Conteneurs -> VM elle-meme : interdit.
iptables -C INPUT -i "$BR" -j DROP 2>/dev/null || iptables -I INPUT 1 -i "$BR" -j DROP

echo "Pare-feu sandbox applique (DNS autorise : $DNS)."
FIREWALL
chmod 755 /usr/local/sbin/sandbox-firewall.sh

echo "== 3/4 Service de demarrage =="
cat > /etc/systemd/system/sandbox-firewall.service <<'UNIT'
[Unit]
Description=Pare-feu des conteneurs de la sandbox SIR
After=docker.service
Requires=docker.service
PartOf=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/sandbox-firewall.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target docker.service
UNIT
systemctl daemon-reload
systemctl enable --now sandbox-firewall.service

echo "== 4/4 Image de test =="
docker pull curlimages/curl:latest

echo
echo "Termine. Regles actives :"
iptables -S DOCKER-USER
echo
echo "Etape suivante : bash test_sandbox.sh"
