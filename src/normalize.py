"""Étape 1 du pipeline : réduire une alerte Wazuh aux champs utiles à l'enrichissement CTI.

Usage : python3 src/normalize.py examples/alertes-wazuh.jsonl
"""
import ipaddress
import json
import sys

# Plages réservées à la documentation (RFC 5737) : utilisées dans nos exemples.
DOCUMENTATION = [ipaddress.ip_network(n) for n in
                 ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def ip_scope(value):
    """Dit si une IP a un sens pour une source CTI externe.

    « internal » : adresse privée ou locale, inconnue d'AbuseIPDB et d'OTX.
    """
    ip = ipaddress.ip_address(value)
    if any(ip in net for net in DOCUMENTATION):
        return "documentation"
    return "public" if ip.is_global else "internal"


def source_ip(data):
    """L'IP source n'est pas au même endroit selon l'origine de l'alerte."""
    eventdata = data.get("win", {}).get("eventdata", {})
    value = data.get("srcip") or eventdata.get("ipAddress")
    try:
        return {"type": "ip", "value": value, "scope": ip_scope(value)}
    except ValueError:  # absente, ou « - » dans certains évènements Windows
        return None


def normalize(alert):
    data = alert.get("data", {})
    win = data.get("win", {})
    rule = alert["rule"]
    return {
        "event_id": f"wazuh-{rule['id']}-{alert['id']}",
        "timestamp": alert["timestamp"],
        "rule": {"id": rule["id"], "level": rule["level"],
                 "description": rule["description"]},
        "host": win.get("system", {}).get("computer") or data.get("dstip"),
        # Une alerte réseau ne porte aucun compte : on laisse vide plutôt que de deviner.
        "identity": win.get("eventdata", {}).get("targetUserName"),
        "indicator": source_ip(data),
        "mitre_techniques": rule.get("mitre", {}).get("id", []),
    }


def main(path):
    # alerts.json de Wazuh contient une alerte JSON par ligne.
    with open(path, encoding="utf-8") as f:
        alerts = [normalize(json.loads(line)) for line in f if line.strip()]
    print(json.dumps(alerts, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
