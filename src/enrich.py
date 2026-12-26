"""Étape 2 : demander à AbuseIPDB ce qu'on sait de l'IP."""
import json
import os
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.abuseipdb.com/api/v2/check"


def query_abuseipdb(ip, key):
    url = API + "?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    request = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)["data"]


def reputation(indicator, simulated=None):
    """Renvoie (statut, données). `simulated` : réponses fictives {ip: données}, sans réseau."""
    if indicator is None:
        return "sans_indicateur", None
    ip = indicator["value"]
    if simulated is not None:
        return ("simule", simulated[ip]) if ip in simulated else ("non_interroge", None)
    # Une IP privée ou de documentation ne sort jamais de chez nous.
    if indicator["scope"] != "public":
        return "non_interroge", None
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        return "cle_absente", None
    try:
        return "ok", query_abuseipdb(ip, key)
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError) as error:
        return f"erreur : {error}", None
