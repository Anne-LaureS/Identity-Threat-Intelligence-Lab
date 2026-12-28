"""Commandes proposées à l'analyste. Rien n'est exécuté : elles sont à relire puis à lancer soi-même.

Le compte et l'adresse viennent de l'alerte, donc d'une donnée qu'un attaquant peut choisir : ils ne sont
recopiés dans une commande que s'ils ont une forme sûre, sinon un emplacement à compléter les remplace.
"""
import ipaddress
import re

ACCOUNT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")
OKTA = '-H "Authorization: SSWS $OKTA_API_TOKEN"'

COMMANDS = {
    "100201": [("Voir les sessions ouvertes sur DC1", "quser /server:DC1"),
               ("Fermer la session, avec l'identifiant lu ci-dessus", "logoff <ID> /server:DC1"),
               ("Changer le mot de passe", "Set-ADAccountPassword -Identity {account} -Reset")],
    "100211": [("Retirer le compte du groupe",
                "Remove-ADGroupMember -Identity PAM-Privileged-Test -Members {account}"),
               ("Retrouver qui a fait l'ajout",
                "Get-WinEvent -ComputerName DC1 -FilterHashtable @{{LogName='Security';Id=4728,4732,4756}} -MaxEvents 20 | Format-List TimeCreated, Message")],
    "100312": [("Révoquer les sessions et les jetons Okta",
                'curl -X DELETE "https://$OKTA_DOMAIN/api/v1/users/<identifiant-00u>/sessions?oauthTokens=true" ' + OKTA)],
    "100313": [("Lister les suppressions dans le journal Okta",
                'curl -G "https://$OKTA_DOMAIN/api/v1/logs" --data-urlencode '
                "'filter=eventType eq \"user.lifecycle.delete.initiated\"' " + OKTA)],
    "100502": [("Bloquer l'adresse sur la VM cible", "sudo iptables -I DOCKER-USER -s {ip} -j DROP")],
}


def safe_account(value):
    return value if value and ACCOUNT.fullmatch(value) else "<compte>"


def safe_ip(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return "<adresse>"


def commands(event):
    values = {"account": safe_account(event.get("identity")),
              "ip": safe_ip((event.get("indicator") or {}).get("value"))}
    return [[label, text.format(**values)] for label, text in COMMANDS.get(event["rule"]["id"], [])]
