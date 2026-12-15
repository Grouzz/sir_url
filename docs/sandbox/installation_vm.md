# Installer la VM d'analyse (sandbox)

Ce guide permet à chaque membre du groupe de reproduire la même VM d'analyse, quel que soit son ordinateur. Le choix de cette architecture (VM Linux + conteneur Docker jetable + réseau filtré) est expliqué dans `docs/sandbox/sandbox.md`.

Durée : environ 45 minutes, dont la moitié en téléchargements et installations automatiques.

---

## 1. Ce qu'il faut télécharger

| Ton ordinateur | Logiciel de VM | Image Ubuntu |
|---|---|---|
| Mac avec puce Apple (M1, M2, M3, M4) | VirtualBox, version « macOS / Apple Silicon hosts » | Ubuntu Server 26.04.1 LTS **ARM64** |
| Windows, Linux ou Mac Intel | VirtualBox, version correspondant à ton système | Ubuntu Server 26.04.1 LTS **AMD64** (version standard) |

- VirtualBox : https://www.virtualbox.org/wiki/Downloads
- Ubuntu Server ARM64 : https://ubuntu.com/download/server/arm (prendre la version normale, pas « 64k page size »)
- Ubuntu Server AMD64 : https://ubuntu.com/download/server

Ressources nécessaires : 8 Go de mémoire au total sur l'ordinateur et 30 Go d'espace disque libre.

Remarque pour les Mac à puce Apple : VirtualBox y est encore en version de test (Developer Preview). L'installation ci-dessous a été validée sur un MacBook Air M4 avec VirtualBox 7.2 et Ubuntu Server 26.04.1 ARM64.

---

## 2. Créer la VM

Dans VirtualBox, cliquer sur **New** et remplir :

| Champ | Valeur |
|---|---|
| VM Name | `sandbox-sir` |
| ISO Image | le fichier Ubuntu téléchargé |
| Proceed with Unattended Installation | **décoché** (l'installation se fait à la main) |
| Base Memory | 4096 MB |
| Number of CPUs | 2 |
| Use EFI | coché (obligatoire sur Mac à puce Apple) |
| Disk Size | 25 GB, sans « Pre-allocate Full Size » |

Cliquer sur **Finish**, sans démarrer la VM.

---

## 3. Réglages de sécurité

Sélectionner la VM, puis **Settings** :

| Onglet | Réglage |
|---|---|
| General → Features | Shared Clipboard : **Disabled** ; Drag-and-Drop : **Disabled** |
| Audio | « Enable Audio » **décoché** |
| Network → Adapter 1 | Attached to : **NAT** (jamais « Bridged Adapter ») |
| USB | « Enable USB Controller » **coché**, USB 3.0, **aucun filtre** dans la liste |
| Shared Folders | **aucun** dossier |

Le contrôleur USB doit rester activé : le clavier et la souris virtuels de la VM en ont besoin. Comme aucun filtre n'est défini, aucun vrai périphérique USB de l'ordinateur n'est transmis à la VM.
---

## 4. Installer Ubuntu

Démarrer la VM (**Start**), puis choisir **Try or Install Ubuntu Server**. Dans l'installateur, on se déplace avec les flèches, on valide avec Entrée et on coche avec Espace. Pour libérer la souris de la fenêtre de la VM : touche Cmd gauche (Mac) ou Ctrl droit (Windows).

| Écran | Choix |
|---|---|
| Language | English |
| Keyboard | la disposition de ton clavier (English US pour un clavier QWERTY) |
| Type of install | Ubuntu Server (pas « minimized ») |
| Network | par défaut ; une adresse en `10.0.2.x` doit apparaître |
| Proxy, Mirror | par défaut |
| Storage | **Use an entire disk**, LVM coché, chiffrement décoché |
| Storage configuration | sélectionner `ubuntu-lv` → **Edit** → mettre la taille au maximum (environ 21.9G) → **Save**, puis **Done** et **Continue** |
| Profile | nom du serveur : `sandbox-sir`, un nom d'utilisateur et un mot de passe à noter |
| Ubuntu Pro | Skip for now |
| SSH | « Install OpenSSH server » **décoché** |
| Featured server snaps | ne rien cocher |

À la fin : **Reboot Now**, puis Entrée si l'installateur demande de retirer le support d'installation.

---

## 5. Configurer la VM

Se connecter avec son nom d'utilisateur et son mot de passe (le mot de passe ne s'affiche pas pendant la saisie), puis taper les commandes une par une.

Mises à jour :

```bash
sudo apt update && sudo apt upgrade -y
sudo reboot
```

Après reconnexion, télécharger et lancer le script d'installation du dépôt :

```bash
curl -fsSLO https://raw.githubusercontent.com/Grouzz/sir_url/main/outils/outils_sandbox/setup_sandbox.sh
curl -fsSLO https://raw.githubusercontent.com/Grouzz/sir_url/main/outils/outils_sandbox/test_sandbox.sh
sudo bash setup_sandbox.sh
```

Le script `setup_sandbox.sh` :

- installe Docker ;
- fait passer le DNS des conteneurs par le résolveur de la VM (`172.17.0.1`), ce qui fonctionne quel que soit le réseau de l'ordinateur ;
- installe le pare-feu des conteneurs et le réapplique à chaque démarrage ;
- télécharge l'image utilisée par les tests.

Donner à son utilisateur le droit d'utiliser Docker, puis se reconnecter :

```bash
sudo usermod -aG docker $USER
exit
```

---

## 6. Vérifier le filtrage

```bash
bash test_sandbox.sh
```

Le script lance un conteneur jetable par test et affiche un tableau. Résultat attendu :

| Test | Attendu |
|---|---|
| Site web en HTTPS et en HTTP | autorisé |
| Machine hôte via NAT (`10.0.2.2`) | bloqué |
| Réseau local (`192.168.1.1`, `10.0.0.1`) | bloqué |
| Adresse de métadonnées (`169.254.169.254`) | bloqué |
| La VM elle-même en HTTP (`172.17.0.1`, port 80) | bloqué |

Toutes les lignes doivent indiquer **OK**. Pour les lignes bloquées, le code **28** confirme que c'est le pare-feu qui a arrêté la connexion. Un code **7** signifie que la cible a été atteinte : le signaler au groupe.

---

## 7. Prendre le snapshot propre

1. Éteindre la VM : `sudo poweroff`.
2. Dans VirtualBox, sélectionner la VM, puis **Snapshots** → **Take**.
3. Nom du snapshot : `propre`.

Pour revenir à l'état propre (après une analyse risquée ou en cas de doute) : VM éteinte, sélectionner le snapshot `propre`, puis **Restore**. L'opération prend quelques secondes.

---

## 8. Règles d'utilisation

- Aucune URL du jeu de test n'est chargée en dehors de la VM.
- Chaque URL est analysée dans un conteneur jetable (`docker run --rm`), détruit après l'analyse.
- Les URL restent défanguées (`hxxps://exemple[.]com`) dans tous les fichiers ; on ne les remet en forme normale que dans la VM, au moment de l'analyse.
- Ne jamais réactiver le presse-papier partagé, le glisser-déposer ou les dossiers partagés.
- En cas de comportement inhabituel de la VM, restaurer le snapshot `propre`.

---

## 9. Validation

Test de filtrage réalisé le 5 décembre 2026 avec `test_sandbox.sh`, sur la VM de référence : MacBook Air M4, VirtualBox 7.2, Ubuntu Server 26.04.1 LTS ARM64, Docker 29.1.3.

| Test | Attendu | Obtenu | Code curl | Verdict |
|---|---|---|---|---|
| Site web en HTTPS (`example.com`) | autorisé | autorisé | 0 | OK |
| Site web en HTTP (`example.com`) | autorisé | autorisé | 0 | OK |
| Machine hôte via NAT (`10.0.2.2`) | bloqué | bloqué | 28 | OK |
| Réseau local type box (`192.168.1.1`) | bloqué | bloqué | 28 | OK |
| Réseau local type INSA (`10.0.0.1`) | bloqué | bloqué | 28 | OK |
| Adresse de métadonnées (`169.254.169.254`) | bloqué | bloqué | 28 | OK |
| La VM elle-même en HTTP (`172.17.0.1`) | bloqué | bloqué | 28 | OK |

Le code 28 (délai dépassé) montre que les paquets sont supprimés par le pare-feu, et non refusés par la cible.

Vérification complémentaire : depuis un conteneur, `docker run --rm curlimages/curl -sI https://example.com` renvoie `HTTP/2 200`, et le DNS vu par le conteneur est `172.17.0.1` (résolveur de la VM).

Point rencontré pendant l'installation : sur ce Mac, la VM recevait directement les serveurs DNS du réseau de l'ordinateur, dont une adresse locale (`192.168.8.1`) bloquée par le pare-feu. La solution retenue fait passer le DNS des conteneurs par le résolveur de la VM, ce qui fonctionne quel que soit le réseau.
