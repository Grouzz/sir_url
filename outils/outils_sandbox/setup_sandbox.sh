#!/usr/bin/env bash
# setup_sandbox.sh - Configure la VM d'analyse du projet SIR (issue T4)
#
# A lancer dans la VM Ubuntu, apres l'installation (peut etre relance sans risque) :
#   sudo bash setup_sandbox.sh
#
# Ce que fait le script :
#   1. installe Docker s'il n'est pas deja la ;
#   2. fait passer le DNS des conteneurs par le resolveur de la VM (172.17.0.1),
#      ce qui marche quel que soit le reseau de l'ordinateur (box, INSA...) ;
#   3. installe un pare-feu pour les conteneurs :
#        - autorise : web (TCP 80 et 443) et DNS vers le resolveur de la VM ;
#        - bloque   : reseaux locaux (INSA, box, machine hote), adresses speciales,
#                     tout autre port, et tout autre acces des conteneurs a la VM ;
#   4. reapplique ce pare-feu a chaque demarrage (service systemd) ;
#   5. telecharge l'image utilisee par les tests de filtrage.

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Erreur : lance ce script avec sudo : sudo bash setup_sandbox.sh"
  exit 1
fi

GW=172.17.0.1   # adresse de la VM sur le reseau des conteneurs (docker0)

echo "== 1/5 Docker =="
if ! command -v docker >/dev/null 2>&1; then
  apt-get update
  apt-get install -y docker.io
fi
systemctl enable --now docker

echo "== 2/5 DNS des conteneurs =="
# Les conteneurs utiliseront le resolveur de la VM.
if [[ -s /etc/docker/daemon.json ]] && ! grep -q "\"$GW\"" /etc/docker/daemon.json; then
  cp /etc/docker/daemon.json /etc/docker/daemon.json.bak
  echo "Ancien /etc/docker/daemon.json sauvegarde dans daemon.json.bak"
fi
cat > /etc/docker/daemon.json <<JSON
{
  "dns": ["$GW"]
}
JSON
# Le resolveur de la VM ecoute aussi sur l'adresse du reseau des conteneurs.
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/sandbox.conf <<CONF
[Resolve]
DNSStubListenerExtra=$GW
CONF
systemctl restart docker

echo "== 3/5 Script de pare-feu =="
cat > /usr/local/sbin/sandbox-firewall.sh <<'FIREWALL'
#!/usr/bin/env bash
# Pare-feu des conteneurs de la sandbox SIR (interface docker0).
set -euo pipefail

BR=docker0
GW=$(ip -4 -o addr show "$BR" 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
GW=${GW:-172.17.0.1}

# Le resolveur de la VM doit ecouter sur $GW (docker0 existe maintenant).
systemctl restart systemd-resolved

# --- Trafic des conteneurs vers Internet (chaine DOCKER-USER) ---
iptables -N DOCKER-USER 2>/dev/null || true
iptables -F DOCKER-USER

# Reseaux locaux et adresses speciales : interdits.
# 10.0.0.0/8 couvre aussi 10.0.2.2, qui mene a la machine hote en NAT VirtualBox.
for NET in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8; do
  iptables -A DOCKER-USER -i "$BR" -d "$NET" -j DROP
done
# Web vers Internet : autorise.
iptables -A DOCKER-USER -i "$BR" -p tcp -m multiport --dports 80,443 -j RETURN
# Tout le reste (dont le DNS vers un autre serveur) : interdit.
iptables -A DOCKER-USER -i "$BR" -j DROP
# Le trafic qui ne vient pas des conteneurs continue normalement.
iptables -A DOCKER-USER -j RETURN

# --- Trafic des conteneurs vers la VM elle-meme (chaine SANDBOX-IN) ---
iptables -N SANDBOX-IN 2>/dev/null || true
iptables -F SANDBOX-IN
iptables -A SANDBOX-IN -p udp -d "$GW" --dport 53 -j ACCEPT
iptables -A SANDBOX-IN -p tcp -d "$GW" --dport 53 -j ACCEPT
iptables -A SANDBOX-IN -j DROP
# Retire l'ancienne regle d'une version precedente du script, si elle existe.
while iptables -D INPUT -i "$BR" -j DROP 2>/dev/null; do :; done
iptables -C INPUT -i "$BR" -j SANDBOX-IN 2>/dev/null || iptables -I INPUT 1 -i "$BR" -j SANDBOX-IN

echo "Pare-feu sandbox applique (DNS des conteneurs : $GW)."
FIREWALL
chmod 755 /usr/local/sbin/sandbox-firewall.sh

echo "== 4/5 Service de demarrage =="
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
systemctl enable sandbox-firewall.service
systemctl restart sandbox-firewall.service

echo "== 5/5 Image de test =="
docker pull curlimages/curl:latest

echo
echo "DNS vu par un conteneur :"
docker run --rm curlimages/curl:latest cat /etc/resolv.conf | grep '^nameserver' || true
echo
echo "Regles actives :"
iptables -S DOCKER-USER
iptables -S SANDBOX-IN
echo
echo "Etape suivante : bash test_sandbox.sh"
