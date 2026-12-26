"""Étape 3 : dire à quel point on peut croire le renseignement et ce qu'il vaut.

Les seuils ci-dessous sont des choix de ce lab, pas une norme : à ajuster à l'usage.
"""

# Fiabilité de la source (A à F). AbuseIPDB : signalements communautaires, « généralement fiable ».
RELIABILITY = "B"


def credibility(data):
    """Crédibilité de l'information, de 1 (confirmée) à 6 (impossible à juger).

    Jamais « 1 » : il faudrait une seconde source indépendante.
    """
    if not data.get("totalReports"):
        return "6"  # aucun signalement : cela ne prouve pas que l'IP est saine
    score = data.get("abuseConfidenceScore", 0)
    if score >= 75 and data.get("numDistinctUsers", 0) >= 5:
        return "2"  # probablement vraie
    if score >= 25:
        return "3"  # peut-être vraie
    return "4"      # douteuse


def pyramid_of_pain(indicator):
    """Position de l'indicateur dans la pyramide (ce lab ne traite que les IP)."""
    return indicator["type"] if indicator else None
