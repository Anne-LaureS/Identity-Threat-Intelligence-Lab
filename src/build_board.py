"""Produit les données de CTI Board à partir des alertes du lab et de Governance.

  python3 src/build_board.py                               # données publiées du lab
  python3 src/build_board.py --alerts /tmp/alertes.jsonl   # vraies alertes, gardées en local
"""
import argparse
import json
from pathlib import Path

from commands import commands
from pipeline import process
from priority import priority

ROOT = Path(__file__).resolve().parent.parent

# Stade dans la Cyber Kill Chain : interprétation du lab, règle par règle.
KILL_CHAIN = {"100201": "Actions on Objectives", "100211": "Installation",
              "100304": "Installation", "100312": "Exploitation",
              "100313": "Actions on Objectives", "100401": "Delivery",  # bloquée : rien d'exploité
              "100502": "Reconnaissance"}

# Que faire, d'après la matrice Courses of Action : propositions du lab, règle par règle.
# Perturber = agir sur l'attaque en cours, Refuser = empêcher qu'elle recommence.
ACTIONS = {
    "100201": [["Perturber", "Fermer la session et changer le mot de passe du compte Administrateur."],
             ["Refuser", "N'autoriser le RDP vers DC1 que depuis le bastion."]],
    "100211": [["Perturber", "Retirer adm-cbonnin du groupe PAM-Privileged-Test et vérifier l'origine de l'ajout."],
             ["Refuser", "Réserver la modification des groupes PAM au circuit JIT."]],
    "100304": [["Perturber", "Vérifier que l'attribution est voulue, sinon retirer le rôle."],
             ["Refuser", "Soumettre tout rôle d'administration à une approbation."]],
    "100312": [["Perturber", "Révoquer les sessions et les jetons du compte puis vérifier son poste."],
             ["Refuser", "Garder la rotation des jetons et raccourcir leur durée de vie."]],
    "100313": [["Perturber", "Suspendre le provisionnement et lister les comptes supprimés."],
             ["Refuser", "Limiter le compte de service à la désactivation, sans droit de suppression."]],
    "100401": [["Perturber", "Requête déjà bloquée : bloquer l'IP source si elle insiste."],
             ["Refuser", "Tenir à jour les règles ModSecurity et corriger l'application visée."]],
    "100502": [["Perturber", "Vérifier que ce client est attendu, sinon bloquer l'IP."],
             ["Refuser", "Limiter l'accès à l'application aux noms d'hôte attendus."]],
}


def governance_directory(path):
    directory = {}
    for person in json.loads(path.read_text(encoding="utf-8"))["identities"]:
        types = {factor["type"] for factor in person["factors"]}
        context = {
            "name": person["displayName"], "department": person["department"],
            "level": person["level"], "governance_score": person["residualScore"],
            "privileged": "PRIVILEGED_ACCESS" in types or person["identityId"].startswith("adm-"),
            "factors": [factor["label"] for factor in person["factors"]],
            "origin": "IAM-Governance-Roadmap",
        }
        for login in [person["identityId"], *person["accounts"]]:
            directory[login.lower()] = context
    # Compte intégré de Windows : absent du référentiel Governance mais administrateur par nature.
    directory.setdefault("administrateur", {
        "name": "Compte intégré Windows", "department": "", "level": None,
        "governance_score": None, "privileged": True,
        "factors": ["Absent du référentiel Governance"], "origin": "Windows"})
    return directory


# Une alerte sortie de Wazuh ne porte pas de champ « origin ».
FROM_SIEM = {"repo": "Wazuh", "detail": "Alerte exportée du SIEM"}
PUBLISHED = ROOT / "data" / "alertes-lab.jsonl"


def build(alerts=PUBLISHED, tlp="CLEAR"):
    directory = governance_directory(ROOT / "data" / "governance-identity-risk.json")
    events = []
    with open(alerts, encoding="utf-8") as f:
        for line in filter(str.strip, f):
            alert = json.loads(line)
            event = process(alert, directory, tlp=tlp)
            event.update(origin=alert.get("origin", FROM_SIEM), priority=priority(event),
                         kill_chain=KILL_CHAIN.get(event["rule"]["id"]),
                         actions=ACTIONS.get(event["rule"]["id"]), commands=commands(event))
            events.append(event)
    return sorted(events, key=lambda e: e["priority"]["score"], reverse=True)


def identities(events):
    """Toutes les personnes de Governance, avec le nombre d'alertes qui les visent."""
    path = ROOT / "data" / "governance-identity-risk.json"
    count = {}
    for event in events:
        login = (event["identity"] or "").lower()
        count[login] = count.get(login, 0) + 1
    directory = governance_directory(path)
    return [{**directory[p["identityId"].lower()], "login": p["identityId"],
             "alerts": count.get(p["identityId"].lower(), 0)}
            for p in json.loads(path.read_text(encoding="utf-8"))["identities"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alerts", help="alertes Wazuh réelles, une par ligne")
    args = parser.parse_args()
    # Les données réelles vont dans un fichier ignoré par Git, marqué AMBER : jamais publiées.
    if args.alerts:
        out, events = ROOT / "docs" / "data" / "local.js", build(args.alerts, "AMBER")
    else:
        out, events = ROOT / "docs" / "data" / "cti-board.js", build()
    if not events:
        raise SystemExit("Aucune alerte dans ce fichier : rien n'a été modifié.")
    from export_stix import bundle  # importé ici : export_stix importe déjà ce module
    content = {"CTI_EVENTS": events, "CTI_IDENTITIES": identities(events),
               "CTI_STIX": bundle(events, "AMBER" if args.alerts else "CLEAR")}
    if args.alerts:
        content["CTI_LOCAL"] = True
    out.write_text("".join(f"window.{name} = {json.dumps(value, indent=1, ensure_ascii=False)};\n"
                           for name, value in content.items()), encoding="utf-8")
    print(f"{len(events)} alertes et {len(content['CTI_IDENTITIES'])} identités écrites dans {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
