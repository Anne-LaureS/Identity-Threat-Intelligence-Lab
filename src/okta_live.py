"""Lit dans Okta les utilisateurs et leurs rôles d'administration, pour compléter l'annuaire du board.

Le domaine et le jeton viennent de l'environnement (OKTA_DOMAIN, OKTA_API_TOKEN), jamais du dépôt.
Seules des lectures sont faites. Le résultat contient de vraies personnes : il ne sert qu'aux données
locales, qui ne sont pas publiées.
"""
import json
import os
import re
import urllib.request

NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


def get(url, token):
    """Une page de résultats et l'adresse de la suivante."""
    request = urllib.request.Request(url, headers={"Authorization": f"SSWS {token}", "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        found = NEXT.search(", ".join(response.headers.get_all("link") or []))
        return json.load(response), found.group(1) if found else None


def accounts(domain, token, fetch=get):
    """{identifiant court: fiche} pour chaque utilisateur. Les rôles hérités d'un groupe ne sont pas lus."""
    base = f"https://{domain}/api/v1"
    url, result = f"{base}/users?limit=200", {}
    while url:
        # Le jeton ne part que vers l'organisation demandée.
        if not url.startswith(base + "/"):
            raise ValueError("Adresse de page suivante inattendue")
        users, url = fetch(url, token)
        for user in users:
            login = user["profile"]["login"]
            roles = [role["label"] for role in fetch(f"{base}/users/{user['id']}/roles", token)[0]]
            name = f"{user['profile'].get('firstName') or ''} {user['profile'].get('lastName') or ''}".strip()
            result[login.split("@")[0].lower()] = {
                "login": login.split("@")[0], "name": name or login, "roles": roles, "status": user["status"]}
    return result


def merge(directory, found):
    """Un rôle d'administration Okta rend le compte privilégié. Le reste de la fiche Governance est gardé."""
    for key, account in found.items():
        context = directory.get(key) or {
            "name": account["name"], "department": "Okta", "level": None, "governance_score": None,
            "privileged": False, "factors": [], "origin": "Okta"}
        if account["roles"]:
            context = {**context, "privileged": True,
                       "factors": context["factors"] + [f"Rôle Okta : {role}" for role in account["roles"]]}
        directory[key] = context
    return directory


def from_environment():
    domain, token = os.environ.get("OKTA_DOMAIN"), os.environ.get("OKTA_API_TOKEN")
    if not domain or not token:
        raise SystemExit("OKTA_DOMAIN et OKTA_API_TOKEN doivent être définis dans ce terminal.")
    return accounts(domain, token)
