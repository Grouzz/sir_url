"""Génère le jeu de test artificiel des métriques de page (issue #26) : les pages HTML et le CSV.

Tout vient de la table CAS en bas du fichier. Pour ajouter ou modifier un cas, éditer cette table,
puis relancer :
    python generer_jeu_artificiel.py [--prenom liam] [--dossier ../../data/artificiel/pages]
Écrit <dossier>/<prénom>.csv et <dossier>/pages_<prénom>/<id>.html.

Colonnes du CSV :
    id, url_defanged  : nom du cas et adresse fictive de la page
    label             : nature donnée à la page en la concevant (phishing ou legitime), pas un verdict de l'outil
    cible_test        : métriques que la page doit déclencher (vide = aucune)
    fichier_html      : chemin de la page, relatif au CSV
    description       : ce que contient la page
    pourquoi          : pourquoi les métriques de cible_test doivent (ou ne doivent pas) se déclencher
Les pages sont de fausses pages lues par page_features.py : ne pas les ouvrir dans un navigateur.
"""
import argparse
import csv
from pathlib import Path

PAGE = "hxxps://acces-securise-banque[.]test/connexion"
OFFICIELLE = "hxxps://insa-test-fictif[.]fr/connexion"    # correspond au motif insa-*.fr de la liste de marques
TIERS = "https://destination-tierce.test"
MDP = '<input type="password" name="mdp">'

GABARIT = """<!DOCTYPE html>
<!-- PAGE DE TEST (jeu artificiel #26) : fausse page, ne pas ouvrir dans un navigateur -->
<html><head><meta charset="utf-8">{tete}</head>
<body>{corps}</body></html>
"""


def formulaire(action):
    return f'<form method="post" action="{action}">{MDP}</form>'


CAS = []


def cas(id_, nature, cible, description, pourquoi, corps="", tete="", url=PAGE):
    CAS.append((id_, nature, cible, description, pourquoi, corps, tete, url))


# ---- P1 : la page contient un champ mot de passe
cas("p1_pos_simple", "legitime", "P1",
    "Page de connexion ordinaire : un formulaire avec un champ mot de passe.",
    "P1 se déclenche dès qu'il y a un champ de type mot de passe. Ce n'est pas suspect en soi : toute page de connexion en a un.",
    formulaire("/valider"))
cas("p1_pos_majuscules", "legitime", "P1",
    "Même formulaire, écrit en majuscules (FORM, INPUT TYPE=\"PASSWORD\").",
    "Le HTML ne tient pas compte des majuscules : le champ doit être reconnu quand même.",
    '<FORM ACTION="/valider"><INPUT TYPE="PASSWORD" NAME="mdp"></FORM>')
cas("p1_pos_hors_formulaire", "legitime", "P1",
    "Champ mot de passe posé dans la page, hors de toute balise formulaire.",
    "P1 regarde les champs, pas les formulaires : il se déclenche. P2 et P3 ne se déclenchent pas, car ils ont besoin d'un formulaire pour connaître l'adresse d'envoi.",
    f"<div>{MDP}<button>Valider</button></div>")
cas("p1_neg_texte", "legitime", "",
    "Formulaire avec un seul champ texte (un nom), sans mot de passe.",
    "Pas de champ mot de passe : rien ne doit se déclencher.",
    '<form action="/valider"><input type="text" name="nom"></form>')
cas("p1_neg_email", "legitime", "",
    "Formulaire avec un champ de type email.",
    "Un champ email n'est pas un mot de passe : rien ne se déclenche.",
    '<form action="/valider"><input type="email" name="mel"></form>')
cas("p1_neg_nom_password", "legitime", "",
    "Champ texte dont le nom est « password ».",
    "Cas limite. P1 regarde le type du champ (mot de passe), pas son nom : un champ texte appelé password ne compte pas.",
    '<form action="/valider"><input type="text" name="password"></form>')

# ---- P2 : le formulaire envoie ses données vers un autre domaine
cas("p2_pos_domaine_tiers", "phishing", "P1;P2",
    "Formulaire de connexion dont l'adresse d'envoi est un autre site (collecte-donnees.test).",
    "Les identifiants tapés partent ailleurs que chez le site visité, comportement typique d'un phishing : P2 se déclenche (P1 aussi, il y a un mot de passe).",
    formulaire("https://collecte-donnees.test/enregistrer"))
cas("p2_pos_webhook", "phishing", "P1;P2",
    "Formulaire envoyé vers une adresse de type webhook de messagerie (hooks-messagerie.test/api/webhooks/...).",
    "Les kits de phishing envoient souvent les données vers un salon de messagerie. Pour le script, c'est simplement un autre domaine : P2 se déclenche.",
    formulaire("https://hooks-messagerie.test/api/webhooks/123/jeton"))
cas("p2_pos_domaine_proche", "phishing", "P1;P2",
    "Page sur acces-securise-banque.test, formulaire envoyé vers acces-securise-banque-2.test.",
    "Les noms se ressemblent mais ce sont deux domaines différents : P2 se déclenche.",
    formulaire("https://acces-securise-banque-2.test/enregistrer"))
cas("p2_neg_relative", "legitime", "P1",
    "Formulaire envoyé vers /valider.php, une adresse relative (sur le même site).",
    "Les données restent sur le site visité : P2 ne se déclenche pas.",
    formulaire("/valider.php"))
cas("p2_neg_sous_domaine", "legitime", "P1",
    "Formulaire envoyé vers auth.acces-securise-banque.test, un sous-domaine du site.",
    "Un sous-domaine appartient au même propriétaire que le domaine : P2 ne se déclenche pas.",
    formulaire("https://auth.acces-securise-banque.test/valider"))
cas("p2_neg_action_vide", "legitime", "P1",
    "Formulaire sans adresse d'envoi (action vide).",
    "Un formulaire sans adresse s'envoie à la page elle-même, donc au même domaine : P2 ne se déclenche pas.",
    formulaire(""))
cas("p2_lim_sso", "legitime", "P1;P2",
    "Formulaire envoyé vers identite-partenaire.test, comme une connexion déléguée à un fournisseur d'identité (SSO).",
    "Cas limite : une page légitime peut déléguer la connexion à un autre domaine. P2 se déclenche quand même, c'est un faux positif connu à mesurer sur le v0.",
    formulaire("https://identite-partenaire.test/oauth/connexion"))

# ---- P3 : mot de passe saisi ou envoyé sans chiffrement (HTTP)
cas("p3_pos_page_http", "phishing", "P1;P3",
    "Page de connexion servie en HTTP (adresse http://...).",
    "En HTTP, ce qui est tapé circule sans chiffrement : P3 se déclenche.",
    formulaire("/valider"), url="hxxp://acces-securise-banque[.]test/connexion")
cas("p3_pos_action_http_tierce", "phishing", "P1;P2;P3",
    "Page en HTTPS, formulaire envoyé en HTTP vers un autre domaine.",
    "Le mot de passe part sans chiffrement : P3 se déclenche. P2 aussi, car le domaine est différent.",
    formulaire("http://collecte-donnees.test/enregistrer"))
cas("p3_pos_action_http_meme_domaine", "phishing", "P1;P3",
    "Page en HTTPS, formulaire envoyé en HTTP vers le même domaine.",
    "Même domaine donc pas de P2, mais l'envoi n'est pas chiffré : P3 se déclenche seul (avec P1).",
    formulaire("http://acces-securise-banque.test/valider"))
cas("p3_neg_tout_https", "legitime", "P1",
    "Page et envoi du formulaire en HTTPS, même domaine.",
    "Tout est chiffré et reste sur le site : seul P1 se déclenche.",
    formulaire("https://acces-securise-banque.test/valider"))
cas("p3_neg_http_sans_mdp", "legitime", "",
    "Page en HTTP avec un simple champ de recherche, sans mot de passe.",
    "P3 ne concerne que les pages avec mot de passe : rien ne se déclenche.",
    '<form action="/rechercher"><input type="text" name="q"></form>', url="hxxp://acces-securise-banque[.]test/recherche")
cas("p3_neg_protocole_relatif", "legitime", "P1",
    "Page en HTTPS, formulaire envoyé vers //acces-securise-banque.test/valider (adresse sans http ni https).",
    "Cas limite. Une adresse qui commence par // reprend le protocole de la page, donc HTTPS : P3 ne se déclenche pas.",
    formulaire("//acces-securise-banque.test/valider"))

# ---- P5 : une marque est citée sur un domaine qui n'est pas le sien
cas("p5_pos_titre", "phishing", "P5",
    "Titre d'onglet « PayPal - Connexion » sur un domaine qui n'est pas celui de PayPal.",
    "La page se présente comme PayPal sans être sur un site de PayPal : P5 se déclenche.",
    tete="<title>PayPal - Connexion</title>")
cas("p5_pos_h1_accents", "phishing", "P5",
    "Titre de page « Connexion Crédit Agricole » (avec accents et espace).",
    "Le script ignore les accents et accepte l'espace à la place du tiret : il reconnaît la marque sur un domaine qui n'est pas le sien.",
    "<h1>Connexion Crédit Agricole</h1>")
cas("p5_pos_og_site_name", "phishing", "P5",
    "Nom du site annoncé dans une balise invisible (og:site_name) : « Microsoft 365 ».",
    "Cette balise sert aux aperçus de liens ; la marque y est lue aussi. P5 se déclenche.",
    tete='<meta property="og:site_name" content="Microsoft 365">')
cas("p5_pos_alt_image", "phishing", "P5",
    "Image dont le texte alternatif est « Logo Doctolib ».",
    "Le texte alternatif d'une image fait partie des endroits lus : P5 se déclenche.",
    '<img src="/images/logo.png" alt="Logo Doctolib">')
cas("p5_neg_icone_reseau_social", "legitime", "",
    "Pied de page avec une icône « Facebook » (texte alternatif Facebook) qui renvoie vers la page Facebook de l'organisation.",
    "Une image dont le lien mène au site officiel de la marque est un bouton de réseau social : P5 l'ignore. Faux positif corrigé après le premier essai sur des pages réelles (Instagram, Facebook, Apple en pied de page).",
    '<a href="https://www.facebook.com/page-fictive"><img src="/img/fb.png" alt="Facebook"></a>')
cas("p5_pos_alt_lien_tiers", "phishing", "P5",
    "Logo dont le texte alternatif est « Facebook », entouré d'un lien vers un site tiers.",
    "Le lien ne mène pas au site de la marque : l'exception des boutons de réseaux sociaux ne s'applique pas, P5 se déclenche.",
    f'<a href="{TIERS}/connexion"><img src="/img/logo.png" alt="Facebook"></a>')
cas("p5_neg_entite_liee", "legitime", "",
    "Titre « Service-Public : votre démarche » sur ministere-fictif.gouv.fr.",
    "Un site en gouv.fr cite Service-Public sans l'imiter : les domaines gouv.fr sont traités comme liés à cette marque, P5 ne se déclenche pas. Limite : une page de phishing hébergée sur un site gouv.fr piraté ne serait pas vue.",
    tete="<title>Service-Public : votre démarche</title>", url="hxxps://ministere-fictif[.]gouv[.]fr/demarche")
cas("p5_neg_domaine_officiel", "legitime", "",
    "Titre « INSA Lyon - Connexion » sur insa-test-fictif.fr, un domaine du motif insa-*.fr.",
    "Le domaine correspond aux domaines officiels de l'INSA dans la liste de marques : citer la marque est normal, P5 ne se déclenche pas.",
    tete="<title>INSA Lyon - Connexion</title>", url=OFFICIELLE)
cas("p5_neg_marque_inconnue", "legitime", "",
    "Titre « Banque Fictive - Connexion ».",
    "Cette marque n'est pas dans la liste : P5 ne la voit pas (limite : une marque absente de la liste n'est jamais détectée).",
    tete="<title>Banque Fictive - Connexion</title>")
cas("p5_neg_milieu_de_mot", "legitime", "",
    "Titre « Association des Nantais ».",
    "Le mot-clé de la marque ANTAI (amendes) est « antai ». Il se trouve à l'intérieur de « Nantais » : le script ne cherche que des mots entiers, donc P5 ne se déclenche pas.",
    tete="<title>Association des Nantais</title>")
cas("p5_neg_alt_mot_courant", "legitime", "",
    "Photo de produit dont le texte alternatif est « Orange » (la couleur), sur un domaine qui n'est pas celui d'Orange.",
    "Orange est aussi une couleur : le nom de cette marque dans le texte d'une image décrit souvent le produit. P5 ne lit pas le texte des images pour les marques dont le nom est un mot courant (Orange, Apple, Free). Faux positifs observés sur le jeu v0.",
    '<img src="/img/harnais.png" alt="Orange">')
cas("p5_pos_titre_mot_courant", "phishing", "P5",
    "Titre d'onglet « Orange - Espace client » sur un domaine qui n'est pas celui d'Orange.",
    "Le titre reste lu pour toutes les marques, y compris celles dont le nom est un mot courant : P5 se déclenche.",
    tete="<title>Orange - Espace client</title>")
cas("p5_lim_paragraphe", "legitime", "",
    "PayPal est cité dans un paragraphe de texte, rien dans le titre ni les images.",
    "Cas limite. P5 ne lit que le titre, le nom du site, les h1 et le texte des images, pas les paragraphes : il ne se déclenche pas.",
    "<p>Paiement par PayPal accepté.</p>")
cas("p5_lim_mot_courant", "legitime", "P5",
    "Titre « Free shipping on all orders » (livraison gratuite).",
    "Cas limite. « Free » est aussi une marque de la liste (l'opérateur) : P5 se déclenche à tort. Faux positif connu, à mesurer sur le v0.",
    tete="<title>Free shipping on all orders</title>")

# ---- P6 : la page utilise des fichiers hébergés chez une marque
cas("p6_pos_logo_marque", "phishing", "P6",
    "Logo chargé depuis www.paypal.com, sur un site qui n'est pas PayPal.",
    "Un copieur laisse souvent les logos pointer vers le vrai site : P6 se déclenche.",
    '<img src="https://www.paypal.com/images/logo.png">')
cas("p6_pos_ressources_marque", "phishing", "P6",
    "Feuille de style (CSS) chargée depuis www.paypalobjects.com.",
    "paypalobjects.com est le domaine où PayPal héberge ses fichiers (ajouté à la main dans le script) : P6 se déclenche.",
    tete='<link rel="stylesheet" href="https://www.paypalobjects.com/web/res/style.css">')
cas("p6_pos_icone", "phishing", "P6",
    "Icône de l'onglet (favicon) chargée depuis www.amazon.fr.",
    "L'icône vient d'Amazon alors que la page n'est pas chez Amazon : P6 se déclenche.",
    tete='<link rel="shortcut icon" href="https://www.amazon.fr/favicon.ico">')
cas("p6_neg_fichier_local", "legitime", "",
    "Logo chargé depuis le site lui-même (/images/logo.png).",
    "Aucun fichier d'une marque : rien ne se déclenche.",
    '<img src="/images/logo.png">')
cas("p6_neg_pixel_suivi", "legitime", "",
    "Pixel de suivi Facebook : image de 1×1 pixel.",
    "Les sites légitimes en contiennent beaucoup. Le script ignore les images de 0 ou 1 pixel : P6 ne se déclenche pas.",
    '<img height="1" width="1" src="https://www.facebook.com/tr?id=1">')
cas("p6_neg_script_recaptcha", "legitime", "",
    "Script de Google (reCAPTCHA) chargé depuis google.com.",
    "Beaucoup de sites légitimes l'utilisent. P6 ne regarde que les images, styles et icônes, pas les scripts : il ne se déclenche pas.",
    '<script src="https://www.google.com/recaptcha/api.js"></script>')
cas("p6_neg_domaine_officiel", "legitime", "",
    "Logo chargé depuis insa-lyon.fr, sur la page du domaine officiel insa-test-fictif.fr.",
    "Le propriétaire utilise ses propres fichiers : P6 ne se déclenche pas.",
    '<img src="https://www.insa-lyon.fr/logo.png">', url=OFFICIELLE)

# ---- P12 : iframe (fenêtre incorporée) cachée ou plein écran
cas("p12_pos_cachee_0x0", "phishing", "P12",
    "Iframe de taille 0×0 qui charge contenu-tiers.test.",
    "Un contenu invisible venu d'un autre domaine : P12 se déclenche.",
    '<iframe src="https://contenu-tiers.test/x" width="0" height="0"></iframe>')
cas("p12_pos_plein_ecran_style", "phishing", "P12",
    "Iframe qui couvre tout l'écran (largeur 100 %, hauteur 100vh), venant d'un autre domaine.",
    "La page visible est en réalité celle d'un autre site : P12 se déclenche.",
    '<iframe src="https://contenu-tiers.test/x" style="width:100%; height:100vh"></iframe>')
cas("p12_pos_plein_ecran_attributs", "phishing", "P12",
    "Même chose, avec la taille donnée par des attributs (width=100%, height=100%).",
    "Deux façons d'écrire la même chose : les deux doivent être reconnues.",
    '<iframe src="https://contenu-tiers.test/x" width="100%" height="100%"></iframe>')
cas("p12_pos_hors_ecran", "phishing", "P12",
    "Iframe placée très loin à gauche, hors de l'écran (left:-9999px).",
    "Technique pour la cacher sans la supprimer : P12 se déclenche.",
    '<iframe src="https://contenu-tiers.test/x" style="position:absolute;left:-9999px"></iframe>')
cas("p12_pos_srcdoc", "phishing", "P12",
    "Iframe cachée dont le contenu est écrit directement dans la page (srcdoc), sans adresse.",
    "Il n'y a pas d'adresse à comparer, mais un contenu caché intégré à la page est suspect : P12 se déclenche.",
    '<iframe hidden srcdoc="<p>x</p>"></iframe>')
cas("p12_neg_video_visible", "legitime", "",
    "Lecteur vidéo visible (560×315) d'un autre domaine.",
    "Intégrer une vidéo est courant : l'iframe est visible, donc P12 ne se déclenche pas.",
    '<iframe src="https://lecteur-video.test/embed/x" width="560" height="315"></iframe>')
cas("p12_neg_cachee_meme_domaine", "legitime", "",
    "Iframe de taille 0×0 qui charge /widget, sur le même site.",
    "Cachée mais du même domaine : P12 ne se déclenche pas.",
    '<iframe src="/widget" width="0" height="0"></iframe>')
cas("p12_neg_noscript_gestionnaire", "legitime", "",
    "Iframe cachée vers gestionnaire-balises.test, placée dans une balise noscript (modèle du bloc Google Tag Manager).",
    "Le contenu d'une balise noscript ne s'affiche que si JavaScript est désactivé : ce n'est pas un contenu caché pour piéger le visiteur. P12 l'ignore. Faux positif observé sur 10 pages réelles du jeu v0 (bloc Google Tag Manager).",
    '<noscript><iframe src="https://gestionnaire-balises.test/ns.html" height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>')
cas("p12_neg_cachee_sans_adresse", "legitime", "",
    "Iframe masquée (display:none) sans adresse ni contenu.",
    "Cas limite. Rien n'est chargé : il n'y a rien de suspect à signaler.",
    '<iframe style="display:none"></iframe>')

# ---- P14 : redirection automatique vers un autre domaine
cas("p14_pos_meta_0s", "phishing", "P14",
    "Balise « meta refresh » de 0 seconde vers destination-tierce.test.",
    "La page renvoie le visiteur ailleurs immédiatement : P14 se déclenche.",
    tete=f'<meta http-equiv="refresh" content="0; url={TIERS}/connexion">')
cas("p14_pos_meta_majuscules", "phishing", "P14",
    "Même balise écrite en majuscules, délai de 2 s, adresse entre guillemets.",
    "Le script doit lire les variantes d'écriture. Délai de 3 s ou moins : P14 se déclenche.",
    tete=f"<META HTTP-EQUIV='Refresh' CONTENT=\"2;URL='{TIERS}/'\">")
cas("p14_pos_js_replace", "phishing", "P14",
    "Script qui exécute window.location.replace(...) vers un autre domaine.",
    "Redirection par script, sans qu'on clique : P14 se déclenche.",
    f'<script>window.location.replace("{TIERS}/");</script>')
cas("p14_pos_js_href", "phishing", "P14",
    "Script qui écrit location.href = '...' vers un autre domaine.",
    "Autre façon de rediriger par script : P14 se déclenche.",
    f"<script>location.href = '{TIERS}/a';</script>")
cas("p14_neg_meta_30s", "legitime", "",
    "Meta refresh de 30 secondes.",
    "Trop lent pour une redirection immédiate (limite : 3 s) : P14 ne se déclenche pas.",
    tete=f'<meta http-equiv="refresh" content="30; url={TIERS}/">')
cas("p14_neg_meta_sans_adresse", "legitime", "",
    "Meta refresh de 5 s sans adresse.",
    "Sans adresse, la page se recharge seulement elle-même : rien à signaler.",
    tete='<meta http-equiv="refresh" content="5">')
cas("p14_neg_js_meme_domaine", "legitime", "",
    "Script qui redirige vers /accueil, sur le même site.",
    "Redirection interne, banale : P14 ne se déclenche pas.",
    "<script>location.href = '/accueil';</script>")
cas("p14_neg_js_comparaison", "legitime", "",
    "Script qui teste si location.href vaut une adresse (comparaison avec ==), sans la modifier.",
    "Cas limite. Le script ne doit pas confondre comparer et rediriger : P14 ne se déclenche pas.",
    f"<script>if (location.href == '{TIERS}/') {{ }}</script>")

# ---- P17 : téléchargement forcé
cas("p17_pos_attribut_download", "phishing", "P17",
    "Lien avec l'attribut download (le fichier se télécharge au clic).",
    "La page pousse un téléchargement : P17 se déclenche.",
    '<a href="/fichier" download>Télécharger</a>')
cas("p17_pos_zip", "phishing", "P17",
    "Lien vers facture_2026.zip.",
    "Une archive présentée comme une facture est un leurre classique : P17 se déclenche.",
    '<a href="/facture_2026.zip">Votre facture</a>')
cas("p17_pos_exe_majuscules", "phishing", "P17",
    "Lien vers Installer.EXE (extension en majuscules).",
    "Le script ignore la casse et reconnaît l'exécutable : P17 se déclenche.",
    '<a href="/Installer.EXE">Mettre à jour</a>')
cas("p17_pos_blob", "phishing", "P17",
    "Script qui fabrique un fichier en mémoire (Blob + createObjectURL).",
    "Le fichier n'existe pas sur un serveur : il est créé par la page elle-même, ce qui permet de livrer un fichier piégé. P17 se déclenche.",
    "<script>var b = new Blob(['x']); var u = URL.createObjectURL(b);</script>")
cas("p17_neg_pdf", "legitime", "",
    "Lien vers notice.pdf, sans attribut download.",
    "Un PDF simple n'est pas dans la liste des extensions dangereuses : P17 ne se déclenche pas.",
    '<a href="/documents/notice.pdf">Notice</a>')
cas("p17_neg_lien_normal", "legitime", "",
    "Lien vers /contact.",
    "Aucun fichier : rien ne se déclenche.",
    '<a href="/contact">Contact</a>')
cas("p17_lim_pdf_download", "legitime", "P17",
    "Lien vers notice.pdf avec l'attribut download.",
    "Cas limite. Le PDF est inoffensif mais l'attribut download suffit à déclencher P17 : faux positif connu, à mesurer sur le v0.",
    '<a href="/documents/notice.pdf" download>Notice</a>')

# ---- pages combinées
cas("combo_phishing_banque", "phishing", "P1;P2;P5;P6;P12",
    "Imitation complète : titre PayPal, logo pris chez PayPal, formulaire envoyé vers un autre site, iframe cachée.",
    "Plusieurs signaux ensemble : P1 (mot de passe), P2 (envoi ailleurs), P5 (marque), P6 (logo pris chez la marque), P12 (iframe cachée). C'est leur combinaison qui rend la page suspecte.",
    f'<img src="https://www.paypal.com/images/logo.png">{formulaire("https://collecte-donnees.test/enregistrer")}'
    '<iframe src="https://contenu-tiers.test/x" width="0" height="0"></iframe>', "<title>PayPal - Connexion</title>")
cas("combo_phishing_telechargement", "phishing", "P5;P14;P17",
    "Fausse mise à jour : titre Microsoft, lien vers une archive, redirection par script vers un autre site.",
    "P5 (marque), P17 (archive), P14 (redirection). Pas de mot de passe sur cette page, donc ni P1, ni P2, ni P3.",
    f'<a href="/mise_a_jour.zip">Télécharger</a><script>location.replace("{TIERS}/");</script>',
    "<title>Microsoft - Mise à jour</title>")
cas("combo_connexion_officielle", "legitime", "P1",
    "Page de connexion de l'INSA sur le domaine officiel : titre INSA Lyon, logo local, formulaire interne.",
    "Une vraie page de connexion contient un champ mot de passe, donc seul P1 se déclenche. Elle sert de contrôle : rien d'autre ne doit bouger.",
    f'<img src="/images/logo.png">{formulaire("/valider")}', "<title>INSA Lyon - Connexion</title>", url=OFFICIELLE)

# ---- robustesse : le script ne doit pas planter
cas("robuste_html_casse", "legitime", "P1",
    "Page dont les balises ne sont pas fermées (div, form, p).",
    "Les pages réelles sont souvent mal écrites : le script doit quand même trouver le champ mot de passe (P1).",
    '<div><form action="/x"><input type="password" name="m"><p>texte')
cas("robuste_adresses_invalides", "legitime", "P1",
    "Lien, image et formulaire dont l'adresse est impossible à lire (http://[adresse).",
    "Le script ne doit pas planter sur une adresse invalide : il l'ignore. Seul P1 se déclenche.",
    f'<a href="http://[adresse">x</a><img src="http://[adresse"><form action="http://[adresse">{MDP}</form>')
cas("robuste_page_vide", "legitime", "",
    "Page contenant seulement un espace.",
    "Rien à analyser : rien ne se déclenche, et le script ne plante pas.",
    " ")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--prenom", default="liam")
    ap.add_argument("--dossier", default=str(Path(__file__).resolve().parents[2] / "data" / "artificiel" / "pages"))
    a = ap.parse_args()
    racine = Path(a.dossier)
    pages = racine / f"pages_{a.prenom}"
    pages.mkdir(parents=True, exist_ok=True)
    lignes = []
    for id_, nature, cible, description, pourquoi, corps, tete, url in CAS:
        (pages / f"{id_}.html").write_text(GABARIT.format(tete=tete, corps=corps), encoding="utf-8")
        lignes.append({"id": id_, "url_defanged": url, "label": nature, "cible_test": cible,
                       "fichier_html": f"pages_{a.prenom}/{id_}.html", "description": description, "pourquoi": pourquoi})
    with open(racine / f"{a.prenom}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(lignes[0].keys()))
        w.writeheader()
        w.writerows(lignes)
    print(f"{len(lignes)} pages -> {pages} ; table -> {racine / (a.prenom + '.csv')}")


if __name__ == "__main__":
    main()
