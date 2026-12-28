"""Produit les données de CTI Board à partir des alertes du lab et de Governance.

  python3 src/build_board.py                               # données publiées du lab
  python3 src/build_board.py --alerts /tmp/alertes.jsonl   # vraies alertes, gardées en local
  python3 src/build_board.py --alerts /tmp/alertes.jsonl --okta   # et rôles lus dans Okta en direct
"""
import argparse
import csv
import json
import re
from pathlib import Path

from commands import commands
from okta_live import from_environment, merge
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


def rows(path):
    with open(path, encoding="utf-8-sig", newline="") as f:  # export PowerShell : avec BOM
        return list(csv.DictReader(f))


def technical_accounts():
    """Comptes non humains, depuis le registre et la revue d'IAM-Access-Recertification."""
    review = {r["Identity"].lower(): r for r in rows(ROOT / "data" / "technical-accounts-review.csv")}
    accounts = {}
    for account in rows(ROOT / "data" / "technical-accounts.csv"):
        login = account["SamAccountName"]
        factors = [f"Propriétaire : {account['Owner']}"] if account["Owner"] else []
        if login.lower() in review:
            factors.append(f"Revue des accès : {review[login.lower()]['Risk']}")
        accounts[login.lower()] = {
            "login": login, "name": account["Name"], "department": account["Type"], "level": None,
            "governance_score": None,
            "privileged": bool(account["Privileges"]) or account["Type"] in ("Admin", "Builtin"),
            "factors": factors, "origin": "IAM-Access-Recertification"}
    return accounts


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
    # Les personnes déjà connues de Governance gardent leur fiche.
    for login, account in technical_accounts().items():
        directory.setdefault(login, {k: v for k, v in account.items() if k != "login"})
    directory.setdefault("administrateur", {
        "name": "Compte intégré Windows", "department": "", "level": None,
        "governance_score": None, "privileged": True,
        "factors": ["Absent du référentiel Governance"], "origin": "Windows"})
    return directory


# Une alerte sortie de Wazuh ne porte pas de champ « origin ».
FROM_SIEM = {"repo": "Wazuh", "detail": "Alerte exportée du SIEM"}
PUBLISHED = ROOT / "data" / "alertes-lab.jsonl"


def group(events):
    """Une seule ligne pour les répétitions d'une même alerte (règle, compte, source, message)."""
    groups = {}
    for event in events:
        # Sans les paramètres de l'adresse web, qui changent à chaque requête.
        message = re.sub(r"\?\S*", "", event["rule"]["description"])
        message = re.sub(r"(\d+\.\d+\.\d+\.\d+):\d+ ->", r"\1 ->", message)  # ni du port source
        key = (event["rule"]["id"], event["identity"], (event.get("indicator") or {}).get("value"), message)
        groups.setdefault(key, []).append((event, message))
    result = []
    for members in groups.values():
        event, message = members[-1]
        hours = {}
        for e, _ in members:
            if len(e.get("timestamp") or "") >= 13:  # une date sans heure ne se place pas sur la courbe
                hour = e["timestamp"][:13]
                hours[hour] = hours.get(hour, 0) + 1
        if hours:
            event = {**event, "hours": hours}
        if len(members) > 1:
            times = sorted(e["timestamp"] for e, _ in members if e.get("timestamp"))
            # L'identifiant de la première occurrence reste le même : le suivi n'est pas perdu.
            first = min((e for e, _ in members), key=lambda e: e.get("timestamp") or "")
            event = {**event, "rule": {**event["rule"], "description": message}, "count": len(members),
                     "event_id": first.get("event_id")}
            if times:
                event.update(first_seen=times[0], timestamp=times[-1])
        result.append(event)
    return result


def build(alerts=PUBLISHED, tlp="CLEAR", okta=None):
    directory = governance_directory(ROOT / "data" / "governance-identity-risk.json")
    merge(directory, okta or {})
    events = []
    with open(alerts, encoding="utf-8") as f:
        for line in filter(str.strip, f):
            alert = json.loads(line)
            event = process(alert, directory, tlp=tlp)
            event.update(origin=alert.get("origin", FROM_SIEM), priority=priority(event),
                         kill_chain=KILL_CHAIN.get(event["rule"]["id"]),
                         actions=ACTIONS.get(event["rule"]["id"]), commands=commands(event))
            events.append(event)
    return sorted(group(events), key=lambda e: e["priority"]["score"], reverse=True)


def identities(events, okta=None):
    """Personnes de Governance puis comptes techniques, avec le nombre d'alertes qui les visent."""
    path = ROOT / "data" / "governance-identity-risk.json"
    count = {}
    for event in events:
        login = (event["identity"] or "").lower()
        count[login] = count.get(login, 0) + event.get("count", 1)
    directory = merge(governance_directory(path), okta or {})
    logins = [p["identityId"] for p in json.loads(path.read_text(encoding="utf-8"))["identities"]]
    people = {login.lower() for login in logins}
    logins += [a["login"] for key, a in technical_accounts().items() if key not in people]
    known = {login.lower() for login in logins}
    logins += [a["login"] for key, a in (okta or {}).items() if key not in known]
    return [{**directory[login.lower()], "login": login, "alerts": count.get(login.lower(), 0)}
            for login in logins]


def for_governance(events):
    """Ce que AccessRisk (IAM-Governance-Roadmap) lit : les alertes publiées qui visent un compte."""
    return [{"identity": e["identity"], "rule": e["rule"]["id"], "description": e["rule"]["description"],
             "score": e["priority"]["score"]} for e in events if e["identity"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alerts", help="alertes Wazuh réelles, une par ligne")
    parser.add_argument("--okta", action="store_true", help="lire les utilisateurs et les rôles dans Okta (avec --alerts)")
    args = parser.parse_args()
    if args.okta and not args.alerts:
        raise SystemExit("--okta lit de vraies personnes : à utiliser avec --alerts, en local.")
    okta = from_environment() if args.okta else None
    # Les données réelles vont dans un fichier ignoré par Git, marqué AMBER : jamais publiées.
    if args.alerts:
        out, events = ROOT / "docs" / "data" / "local.js", build(args.alerts, "AMBER", okta)
    else:
        out, events = ROOT / "docs" / "data" / "cti-board.js", build()
    if not events:
        raise SystemExit("Aucune alerte dans ce fichier : rien n'a été modifié.")
    from export_stix import bundle  # importé ici : export_stix importe déjà ce module
    content = {"CTI_EVENTS": events, "CTI_IDENTITIES": identities(events, okta),
               "CTI_STIX": bundle(events, "AMBER" if args.alerts else "CLEAR")}
    if args.alerts:
        content["CTI_LOCAL"] = True
    out.write_text("".join(f"window.{name} = {json.dumps(value, indent=1, ensure_ascii=False)};\n"
                           for name, value in content.items()), encoding="utf-8")
    if not args.alerts:  # jamais les alertes réelles
        (out.parent / "cti-alerts.json").write_text(
            json.dumps(for_governance(events), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(events)} alertes et {len(content['CTI_IDENTITIES'])} identités écrites dans {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
