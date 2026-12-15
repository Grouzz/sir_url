# Comparatif des solutions de sandbox et de VM

---

## 1. Pourquoi a-t-on besoin d'une sandbox ?

Pour analyser une URL, notre outil devra parfois **charger la page** afin d'examiner son contenu (formulaire de connexion copié, scripts suspects, fichiers téléchargés…).

Or une page de phishing peut être **piégée**. Une page web contient du code (JavaScript) que le navigateur exécute. Si ce code exploite une faille du navigateur, l'attaquant peut prendre le contrôle de la machine :

```
1. Le navigateur charge la page piégée
2. Le code JavaScript exploite une faille du navigateur
3. L'attaquant exécute son propre programme sur la machine
4. Il peut alors : lire nos fichiers, installer un malware,
   ou attaquer les autres machines du réseau (INSA)
```

Une **sandbox** est un environnement isolé et jetable : si l'étape 3 se produit, l'attaquant reste **enfermé dans un endroit sans valeur**, qu'on supprime ensuite.

**Important :** seul le **chargement de la page** est dangereux. Les autres analyses (WHOIS, DNS, certificat, bases de réputation comme VirusTotal) ne font qu'interroger des services et peuvent se faire sans sandbox.

Le sujet impose trois exigences :

| Exigence du sujet | Ce que ça veut dire concrètement |
|---|---|
| Filtrage réseau strict | La sandbox peut aller sur Internet, mais pas sur le réseau local ni sur notre PC. |
| Environnement virtualisé réinitialisable rapidement | On peut revenir à un état propre en quelques secondes. |
| Désactivation des fonctionnalités vulnérables | Aucun passage entre la sandbox et notre PC (dossiers partagés, presse-papiers, USB…). |

---

## 2. Notions clés

### Le noyau
Le **noyau** est la partie centrale du système d'exploitation. Les programmes n'accèdent jamais directement au matériel (disque, mémoire, réseau) : ils **demandent au noyau**, qui vérifie qu'ils en ont le droit.

**Le danger :** si un programme malveillant trouve une faille dans le noyau, il peut le tromper et obtenir **tous les droits** sur la machine.

### Machine virtuelle (VM) et conteneur

```
 MACHINE VIRTUELLE (VM)                 CONTENEUR
 ┌─────────────────────────┐            ┌─────────────────────────┐
 │ Applications            │            │ Applications            │
 │ SON PROPRE noyau        │            ├─────────────────────────┤
 ├─────────────────────────┤            │ Noyau de l'HÔTE         │
 │ Hyperviseur             │            │ (partagé avec notre PC) │
 ├─────────────────────────┤            └─────────────────────────┘
 │ Notre PC                │
 └─────────────────────────┘
```

| | VM | Conteneur |
|---|---|---|
| Principe | Un ordinateur simulé complet, avec son propre système | Un programme isolé qui utilise le noyau de notre PC |
| Pour s'en échapper | Il faut une faille dans l'hyperviseur (très rare) | Une faille du noyau suffit |
| Isolation | Forte | Moyenne |
| Démarrage | 30 s à 1 min | Moins d'une seconde |
| Taille | Plusieurs Go | Quelques Mo |

### Le snapshot
Un **snapshot** est un enregistrement de l'état de la VM à un instant donné. Après le snapshot, toutes les modifications sont écrites dans un fichier à part. **Restaurer** le snapshot consiste simplement à jeter ce fichier : la VM redevient propre en quelques secondes.

---

## 3. Solutions étudiées

### 3.1 VirtualBox (VM)
Logiciel de virtualisation gratuit d'Oracle, avec interface graphique.

**Avantages :**
- Très simple à installer et à utiliser, fonctionne sur Windows, Linux et Mac.
- Snapshots en un clic.

**Points d'attention :**
- Sur Mac Apple Silicon (M1 et plus récent) : seulement des VM Linux ARM (depuis la version 7.1).
- En mode réseau NAT, la VM peut quand même joindre le réseau local et les services de notre PC (via l'adresse `10.0.2.2`). Il faut donc ajouter un pare-feu.

### 3.2 KVM (VM)
Hyperviseur intégré directement au noyau Linux, utilisé par de nombreux clouds.

**Avantages :**
- Très performant, gestion du réseau très précise.
- Snapshots en ligne de commande (`virsh snapshot-revert`).

**Inconvénients :**
- Fonctionne uniquement sous Linux, configuration surtout en ligne de commande.

### 3.3 Docker (conteneur)
Outil le plus utilisé pour créer des conteneurs.

**Avantages :**
- Très léger : un conteneur neuf démarre en moins d'une seconde.
- Jetable : on peut créer un conteneur par URL et le détruire juste après.
- Peut être « durci » : pas d'administrateur, disque en lecture seule, limites de ressources.

**Inconvénients :**
- Partage le noyau de la machine : **pas assez sûr utilisé seul** face à du code malveillant.

### 3.4 gVisor (conteneur renforcé)
Outil de Google qui s'ajoute à Docker. Il se place entre le conteneur et le noyau et répond lui-même à la plupart des demandes du conteneur.

**Avantages :**
- Isolation bien meilleure que Docker seul, tout en gardant sa simplicité.
- S'utilise avec une simple option : `docker run --runtime=runsc ...`

**Inconvénients :**
- Linux uniquement, léger ralentissement, quelques incompatibilités possibles.

### 3.5 Solutions écartées
- **Firecracker** (AWS) : mini-VM très rapides, mais configuration trop complexe pour un projet de deux mois.
- **CAPE Sandbox** : conçu pour analyser des **fichiers** malveillants (programmes, documents), pas des pages web. Trop lourd pour notre besoin.

---

## 4. Tableau comparatif

| Critère | VirtualBox | KVM | Docker | gVisor |
|---|---|---|---|---|
| **Type** | VM | VM | Conteneur | Conteneur renforcé |
| **Isolation** | Forte | Forte | Moyenne | Bonne |
| **Filtrage réseau** | Pare-feu à ajouter | Très précis | Réseau dédié | Idem Docker |
| **Réinitialisation** | Snapshot (secondes) | Snapshot (secondes) | Conteneur jetable | Conteneur jetable |
| **Facilité** | Très facile | Moyenne | Facile | Moyenne |
| **Ressources** | Lourd | Moyen | Léger | Léger |
| **Systèmes** | Windows, Linux, Mac | Linux | Tous | Linux |

---

## 5. Recommandation : VM + conteneur jetable

On combine les deux approches pour avoir **deux barrières** :

```
Notre PC
 └─▶ Barrière 1 : VM Linux (VirtualBox ou KVM) + snapshot propre
      └─▶ Barrière 2 : conteneur Docker jetable (1 URL = 1 conteneur)
           └─▶ chargement de la page ──▶ Internet uniquement
                 pas d'accès au réseau local INSA ni à notre PC
```

**Ce qui se passe si une page piégée réussit son attaque :**

```
1. L'attaquant prend le contrôle du conteneur
2. Il est limité par les verrous Docker (pas administrateur, disque en lecture seule)
3. S'il arrive à sortir du conteneur, il se retrouve dans la VM, qui ne contient rien d'intéressant
4. Pour atteindre notre PC, il lui faudrait une faille de l'hyperviseur (très rare)
5. Dans tous les cas : le conteneur est détruit après l'analyse,
   et la VM peut être restaurée par snapshot
```

**Pourquoi ce choix :**
- **Sécurité** : deux barrières indépendantes au lieu d'une.
- **Propreté** : chaque URL est analysée dans un conteneur neuf, les analyses ne se contaminent pas entre elles.
- **Simplicité** : outils gratuits, très répandus et bien documentés.
- **Évolutif** : on pourra remplacer Docker par gVisor pour renforcer encore l'isolation.

**Choix de l'hyperviseur :**
- **KVM** si l'INSA peut nous fournir une machine Linux.
- **VirtualBox** sinon, pour que chaque membre du groupe puisse reproduire l'environnement sur son PC.

---

## 6. Règles de sécurité à appliquer

### Dans la VM
| Réglage | Pourquoi |
|---|---|
| Dossiers partagés désactivés | Le malware ne doit pas pouvoir lire ou écrire sur notre PC. |
| Presse-papiers et glisser-déposer désactivés | Aucun échange de données entre la VM et notre PC. |
| USB et audio désactivés | Moins d'accès au matériel réel. |
| Réseau en NAT, jamais en mode « pont » | En mode pont, la VM serait une vraie machine sur le réseau de l'INSA. |
| Snapshot pris après l'installation | Pour revenir à un état propre en cas de problème. |

### Dans le conteneur
| Réglage | Ce qu'il empêche |
|---|---|
| Conteneur détruit après chaque analyse | Qu'un malware reste actif pour l'analyse suivante. |
| Pas d'utilisateur administrateur (root) | Que l'attaquant obtienne tous les droits. |
| Disque en lecture seule | Que l'attaquant dépose ses outils. |
| Limites de mémoire, CPU et processus | Que l'attaquant sature la machine. |

### Réseau
| Trafic | Décision | Pourquoi |
|---|---|---|
| Web (ports 80 et 443) | Autorisé | Nécessaire pour charger la page. |
| DNS vers notre propre résolveur | Autorisé | Nécessaire pour trouver les sites, tout en gardant le contrôle. |
| Adresses locales (`10.x`, `172.16–31.x`, `192.168.x`) | Bloqué | Ce sont les réseaux locaux, dont celui de l'INSA. |
| Adresse de notre PC (`127.x`, `10.0.2.2` avec VirtualBox) | Bloqué | Empêche d'atteindre les services de notre machine. |
| Tout le reste | Bloqué | Aucun autre trafic n'est nécessaire. |

---

## 7. Limites

- **Évasion de VM** : possible en théorie, mais très rare. Il faut garder l'hyperviseur à jour.
- **Pages qui se cachent** : certains sites de phishing détectent les robots et affichent une page normale. L'analyse peut alors être incomplète.
- **Adresse IP de l'INSA** : même isolée, la sandbox sort sur Internet avec l'adresse de l'école si elle tourne sur son réseau. À valider avec les encadrants.

---

## Sources

- VirtualBox, modes réseau : https://docs.oracle.com/en/virtualization/virtualbox/6.1/user/networkingdetails.html
- VirtualBox 7.1, support Apple Silicon : https://docs.oracle.com/en/virtualization/virtualbox/7.1/relnotes/relnotes-rn-features.html
- VirtualBox, commande snapshot : https://docs.oracle.com/en/virtualization/virtualbox/6.0/user/vboxmanage-snapshot.html
- KVM, snapshots avec virsh (Red Hat) : https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_and_managing_virtualization/creating-virtual-machine-snapshots_configuring-and-managing-virtualization
- Sécurité de Docker : https://docs.docker.com/engine/security/
- OWASP, sécurité Docker : https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html
- gVisor : https://gvisor.dev/docs/user_guide/install
- Firecracker (AWS) : https://aws.amazon.com/blogs/opensource/firecracker-open-source-secure-fast-microvm-serverless
- CAPE Sandbox : https://capev2.readthedocs.io/en/latest/introduction/what.html
