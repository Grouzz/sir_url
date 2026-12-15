"""Format commun d'entrée et de sortie des collecteurs (issue #13).

Description complète : docs/format_commun.md

Entrée  : CSV UTF-8 avec au moins les colonnes `id` et `url_defanged`.
          Les outils ne lisent que `url_defanged` (jamais `label` ni `marque_ciblee`).
Sortie  : CSV UTF-8, une ligne par URL, une colonne par métrique.
          Chaque métrique X a trois colonnes : X (état), X_valeur, X_detail.
          État : 1 = déclenchée, 0 = non déclenchée, NA = non mesurable.

Commandes :
    python format_commun.py verifier resultats_url.csv
    python format_commun.py fusionner resultats_url.csv resultats_rdap_dns.csv --sortie tout.csv
    python format_commun.py evaluer tout.csv ../data/50_phishing_urls.csv ../data/50_legitimes_provisoire.csv
    python format_commun.py convertir-rdap-dns resultats.json ../data/50_phishing_urls.csv --sortie resultats_rdap_dns.csv
    python format_commun.py convertir-check-urls sortie_check.csv --sortie disponibilite.csv
"""
import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

DECLENCHEE, NON_DECLENCHEE, NON_MESURABLE = "1", "0", "NA"
ETATS = (DECLENCHEE, NON_DECLENCHEE, NON_MESURABLE)

COLONNES_BASE = ["id", "url_defanged", "outil", "date_analyse", "hote", "domaine", "erreur"]
COLONNES_TEST = ["cible_test", "attendu"]          # présentes seulement pour un jeu artificiel
COLONNES_INFO = ["disponibilite"]                   # informations utiles qui ne sont pas des métriques
MOTIF_METRIQUE = re.compile(r"^([A-Z]+)(\d+)([a-z]?)$")
ORDRE_MODULES = "UDRCHP"                            # URL, Domaine, Réputation, Certificat, HTTP, Page


# ------------------------------------------------------------------ états et métriques
def etat(valeur):
    """True -> '1', False -> '0', None -> 'NA'."""
    if valeur is None:
        return NON_MESURABLE
    return DECLENCHEE if valeur else NON_DECLENCHEE


def metrique(valeur_booleenne, valeur=None, detail=""):
    """Construit les trois champs d'une métrique. valeur_booleenne=None signifie non mesurable :
    dans ce cas, `detail` doit dire pourquoi."""
    if isinstance(valeur, (list, tuple, set)):
        valeur = ";".join(str(v) for v in valeur)
    return {"etat": etat(valeur_booleenne), "valeur": "" if valeur is None else valeur, "detail": detail or ""}


def est_metrique(colonne):
    return bool(MOTIF_METRIQUE.match(colonne))


def cle_tri(id_metrique):
    m = MOTIF_METRIQUE.match(id_metrique)
    module, numero, suffixe = m.groups()
    rang = ORDRE_MODULES.index(module) if module in ORDRE_MODULES else len(ORDRE_MODULES)
    return (rang, module, int(numero), suffixe)


def maintenant():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ entrée
def lire_entree(chemin):
    """Lit un jeu de test. CSV : colonnes `id` et `url_defanged` obligatoires.
    Fichier texte : une URL par ligne, les identifiants T001, T002... sont créés."""
    chemin = Path(chemin)
    with open(chemin, newline="", encoding="utf-8-sig") as f:
        if chemin.suffix.lower() != ".csv":
            urls = [l.strip() for l in f if l.strip() and not l.startswith("#")]
            return [{"id": f"T{i:03d}", "url_defanged": u} for i, u in enumerate(urls, 1)]
        lignes = list(csv.DictReader(f))
    if not lignes:
        return []
    manquantes = {"id", "url_defanged"} - set(lignes[0])
    if manquantes:
        sys.exit(f"{chemin} : colonne(s) obligatoire(s) absente(s) : {', '.join(sorted(manquantes))}")
    ids = Counter(l["id"] for l in lignes)
    doublons = [i for i, n in ids.items() if n > 1]
    if doublons:
        sys.exit(f"{chemin} : identifiants en double : {', '.join(doublons[:10])}")
    # Seules ces colonnes sont transmises aux outils : jamais label, marque_ciblee...
    return [{k: l[k] for k in ["id", "url_defanged"] + COLONNES_TEST if k in l} for l in lignes]


# ------------------------------------------------------------------ sortie
def ligne_sortie(entree, outil, metriques, hote="", domaine="", erreur="", info=None):
    """Assemble une ligne de sortie.
    entree    : dict issu de lire_entree (id, url_defanged, éventuellement cible_test / attendu)
    metriques : {"U4": metrique(True, detail="PayPal (sous-domaine)"), ...}"""
    ligne = {"id": entree["id"], "url_defanged": entree["url_defanged"], "outil": outil,
             "date_analyse": maintenant(), "hote": hote, "domaine": domaine, "erreur": erreur}
    for c in COLONNES_TEST:
        if c in entree:
            ligne[c] = entree[c]
    ligne.update(info or {})
    for id_m, m in metriques.items():
        if not est_metrique(id_m):
            raise ValueError(f"identifiant de métrique invalide : {id_m}")
        ligne[id_m] = m["etat"]
        ligne[f"{id_m}_valeur"] = m["valeur"]
        ligne[f"{id_m}_detail"] = m["detail"]
    return ligne


def colonnes_ordonnees(lignes):
    presentes = list(dict.fromkeys(k for l in lignes for k in l))
    ids = sorted({k for k in presentes if est_metrique(k)}, key=cle_tri)
    base = [c for c in COLONNES_BASE + COLONNES_TEST + COLONNES_INFO if c in presentes]
    metriques = [c for i in ids for c in (i, f"{i}_valeur", f"{i}_detail") if c in presentes]
    autres = [c for c in presentes if c not in base and c not in metriques]
    return base + metriques + autres


def ecrire_sortie(lignes, chemin):
    """Écrit le CSV commun (et un JSON identique si le chemin finit par .json)."""
    chemin = Path(chemin)
    if chemin.suffix.lower() == ".json":
        chemin.write_text(json.dumps(lignes, ensure_ascii=False, indent=2), encoding="utf-8")
        return
    with open(chemin, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=colonnes_ordonnees(lignes), restval="")
        w.writeheader()
        w.writerows(lignes)


def lire_sortie(chemin):
    with open(chemin, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


# ------------------------------------------------------------------ vérification
def verifier(chemin):
    """Contrôle qu'un fichier respecte le format commun. Renvoie la liste des problèmes."""
    lignes = lire_sortie(chemin)
    if not lignes:
        return ["fichier vide"]
    colonnes = list(lignes[0])
    pb = [f"colonne obligatoire absente : {c}" for c in ("id", "url_defanged", "outil") if c not in colonnes]
    ids = [c for c in colonnes if est_metrique(c)]
    if not ids:
        pb.append("aucune colonne de métrique (U4, D1, C2...)")
    for i in ids:
        for suffixe in ("_valeur", "_detail"):
            if i + suffixe not in colonnes:
                pb.append(f"{i} : colonne {i}{suffixe} absente")
    for n, l in enumerate(lignes, 2):
        for i in ids:
            if l[i] not in ETATS:
                pb.append(f"ligne {n}, {i} : état « {l[i]} » (attendu 1, 0 ou NA)")
            elif l[i] == NON_MESURABLE and not l.get(f"{i}_detail"):
                pb.append(f"ligne {n}, {i} : NA sans raison dans {i}_detail")
    vus = Counter(l["id"] for l in lignes)
    pb += [f"identifiant en double : {i}" for i, k in vus.items() if k > 1]
    return pb


# ------------------------------------------------------------------ fusion
def fusionner(chemins):
    """Assemble les sorties de plusieurs outils en une ligne par id."""
    par_id, outils = {}, defaultdict(list)
    for chemin in chemins:
        for l in lire_sortie(chemin):
            cible = par_id.setdefault(l["id"], {"id": l["id"], "url_defanged": l["url_defanged"]})
            outils[l["id"]].append(l.get("outil", Path(chemin).stem))
            for k, v in l.items():
                if k in ("outil", "date_analyse", "erreur"):
                    continue
                if est_metrique(k) and k in cible and cible[k] != v:
                    print(f"attention : {k} présent dans deux fichiers pour {l['id']}", file=sys.stderr)
                if v != "" or k not in cible:
                    cible[k] = v
            if l.get("erreur"):
                cible["erreur"] = "; ".join(filter(None, [cible.get("erreur", ""), f"{l.get('outil')}: {l['erreur']}"]))
    for i, l in par_id.items():
        l["outil"] = "+".join(dict.fromkeys(outils[i]))
        l.setdefault("erreur", "")
    return list(par_id.values())


# ------------------------------------------------------------------ évaluation
def evaluer(chemin_sortie, chemins_jeux):
    """Pour chaque métrique : part des URL de phishing et des URL légitimes qui la déclenchent,
    et nombre de NA. Le label est lu dans les jeux de test, jamais dans la sortie de l'outil.
    Pour un jeu artificiel (colonnes cible_test / attendu) : contrôle ligne par ligne."""
    sortie = {l["id"]: l for l in lire_sortie(chemin_sortie)}
    labels, tests = {}, []
    for chemin in chemins_jeux:
        with open(chemin, newline="", encoding="utf-8-sig") as f:
            for l in csv.DictReader(f):
                if l.get("label"):
                    labels[l["id"]] = l["label"]
                if l.get("cible_test"):
                    tests.append(l)
    ids_metriques = sorted({k for l in sortie.values() for k in l if est_metrique(k)}, key=cle_tri)
    classes = sorted(set(labels.values()))
    if classes:
        print("| Métrique | " + " | ".join(f"{c} : déclenchée" for c in classes) + " | NA |")
        print("|---|" + "---|" * (len(classes) + 1))
        for m in ids_metriques:
            cases, na = [], 0
            for c in classes:
                vals = [sortie[i][m] for i, lab in labels.items() if lab == c and i in sortie]
                mesurables = [v for v in vals if v in (DECLENCHEE, NON_DECLENCHEE)]
                na += sum(v == NON_MESURABLE for v in vals)
                k = sum(v == DECLENCHEE for v in mesurables)
                cases.append(f"{k}/{len(mesurables)} ({100 * k / len(mesurables):.0f} %)" if mesurables else "—")
            print(f"| {m} | " + " | ".join(cases) + f" | {na} |")
        absents = [i for i in labels if i not in sortie]
        if absents:
            print(f"\n{len(absents)} id du jeu absents de la sortie : {', '.join(absents[:10])}")
    if tests:
        ok = ko = na = 0
        print("\nJeu artificiel : lignes en échec")
        for t in tests:
            r = sortie.get(t["id"], {})
            obtenu = r.get(t["cible_test"], "absent")
            if obtenu == NON_MESURABLE or obtenu == "absent":
                na += 1
                print(f"- {t['id']} {t['cible_test']} : {obtenu} ({r.get(t['cible_test'] + '_detail', '')})")
            elif obtenu == t.get("attendu"):
                ok += 1
            else:
                ko += 1
                print(f"- {t['id']} {t['cible_test']} : attendu {t.get('attendu')}, obtenu {obtenu} — {t['url_defanged']}")
        print(f"Bilan : {ok} conformes, {ko} en échec, {na} non mesurables")


# ------------------------------------------------------------------ convertisseurs (outils existants)
REGISTRARS_MARQUE = ("nameshield", "markmonitor", "csc corporate", "cscglobal", "safebrands", "com laude")


def convertir_rdap_dns(chemin_json, chemin_entree):
    """Convertit la sortie de outils_RDAP_et_DNS/main.py (résultats par hôte) au format commun
    (une ligne par id). Le fichier d'origine n'est pas modifié."""
    sys.path.insert(0, str(Path(__file__).resolve().parent / "outils_RDAP_et_DNS"))
    from entrees_sorties import analyser_entree  # même normalisation que le collecteur

    resultats = json.loads(Path(chemin_json).read_text(encoding="utf-8"))
    par_hote = {r["hote"]: r for r in resultats}
    lignes = []
    for e in lire_entree(chemin_entree):
        analyse = analyser_entree(e["url_defanged"])
        hote, domaine = analyse if analyse else ("", "")
        r = par_hote.get(hote) if analyse else None
        m, erreur = {}, ""
        if r is None:
            raison = "entrée non reconnue comme domaine" if not analyse else "hôte absent des résultats RDAP/DNS"
            for i in ("D1", "D2", "D3", "D4", "D5"):
                m[i] = metrique(None, detail=raison)
            lignes.append(ligne_sortie(e, "rdap_dns", m, hote, domaine, raison))
            continue

        # RDAP
        etat_rdap = r.get("etat_requete")
        if etat_rdap == "ok":
            age = r.get("age_jours")
            m["D1"] = (metrique(None, detail="date de création absente de la fiche") if age is None
                       else metrique(age < 365, age, f"domaine créé il y a {age} jours ({r.get('date_creation')})"))
            m["D3"] = metrique(False, detail=f"fiche trouvée ({r.get('source')})")
            suspendu = r.get("suspendu")
            m["D4"] = (metrique(suspendu == "oui", ";".join(r.get("statuts") or []),
                                "domaine suspendu par le registre" if suspendu == "oui" else "")
                       if suspendu in ("oui", "non") else metrique(None, detail="statut inconnu"))
            registrar = r.get("registrar") or ""
            protege = any(x in registrar.lower() for x in REGISTRARS_MARQUE)
            m["D5"] = (metrique(protege, registrar,
                                "registrar spécialisé dans la protection des marques" if protege else "")
                       if registrar else metrique(None, detail="registrar absent de la fiche"))
        elif etat_rdap == "introuvable":
            m["D3"] = metrique(True, detail="aucune fiche RDAP ni whois : domaine probablement supprimé")
            for i in ("D1", "D4", "D5"):
                m[i] = metrique(None, detail="pas de fiche RDAP")
        else:
            raison = f"RDAP {etat_rdap} : {r.get('erreur') or ''}".strip()
            for i in ("D1", "D3", "D4", "D5"):
                m[i] = metrique(None, detail=raison)
            erreur = raison

        # DNS
        etat_dns = r.get("dns_etat")
        mx = r.get("dns_mx") or []
        if etat_dns in ("ok", "vide"):
            m["D2"] = metrique(not mx, mx, "aucun serveur de messagerie (MX)" if not mx else "")
        elif etat_dns == "inexistant":
            m["D2"] = metrique(True, "", "domaine inexistant dans le DNS (NXDOMAIN)")
        else:
            m["D2"] = metrique(None, detail=f"DNS {etat_dns} : {r.get('dns_erreur') or ''}".strip())
            erreur = "; ".join(filter(None, [erreur, m["D2"]["detail"]]))
        lignes.append(ligne_sortie(e, "rdap_dns", m, hote, domaine, erreur))
    return lignes


def convertir_check_urls(chemin):
    """Convertit la sortie de check_urls_up.py : la disponibilité n'est pas une métrique,
    elle devient la colonne d'information `disponibilite` (elle explique les NA des collecteurs C, H, P)."""
    lignes = []
    for l in lire_sortie(chemin):
        e = {"id": l["id"], "url_defanged": l.get("url_defanged") or l.get("url", "")}
        lignes.append(ligne_sortie(e, "check_urls_up", {}, erreur=l.get("erreur", ""),
                                   info={"disponibilite": l.get("statut", "")}))
    return lignes


# ------------------------------------------------------------------ ligne de commande
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("verifier", help="vérifie qu'un fichier respecte le format commun")
    p.add_argument("fichiers", nargs="+")
    p = sp.add_parser("fusionner", help="assemble les sorties de plusieurs outils (une ligne par id)")
    p.add_argument("fichiers", nargs="+")
    p.add_argument("--sortie", required=True)
    p = sp.add_parser("evaluer", help="taux de déclenchement par label, et contrôle des jeux artificiels")
    p.add_argument("sortie")
    p.add_argument("jeux", nargs="+")
    p = sp.add_parser("convertir-rdap-dns", help="sortie JSON de outils_RDAP_et_DNS/main.py -> format commun")
    p.add_argument("json")
    p.add_argument("entree")
    p.add_argument("--sortie", required=True)
    p = sp.add_parser("convertir-check-urls", help="sortie CSV de check_urls_up.py -> format commun")
    p.add_argument("csv")
    p.add_argument("--sortie", required=True)
    a = ap.parse_args()

    if a.cmd == "verifier":
        code = 0
        for f in a.fichiers:
            pb = verifier(f)
            print(f"{f} : {'conforme' if not pb else f'{len(pb)} problème(s)'}")
            for x in pb[:20]:
                print(f"  - {x}")
            code |= bool(pb)
        sys.exit(code)
    if a.cmd == "fusionner":
        lignes = fusionner(a.fichiers)
        ecrire_sortie(lignes, a.sortie)
        print(f"{len(lignes)} URL -> {a.sortie}")
    if a.cmd == "evaluer":
        evaluer(a.sortie, a.jeux)
    if a.cmd == "convertir-rdap-dns":
        lignes = convertir_rdap_dns(a.json, a.entree)
        ecrire_sortie(lignes, a.sortie)
        print(f"{len(lignes)} URL -> {a.sortie}")
    if a.cmd == "convertir-check-urls":
        lignes = convertir_check_urls(a.csv)
        ecrire_sortie(lignes, a.sortie)
        print(f"{len(lignes)} URL -> {a.sortie}")


if __name__ == "__main__":
    main()
