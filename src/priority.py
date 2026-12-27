"""Classer les alertes : chaque point ajouté est expliqué.

Les barèmes sont des choix de ce lab, pas une norme.
"""
GOVERNANCE_POINTS = {"MEDIUM": 3, "HIGH": 5, "CRITICAL": 8}
REPUTATION_POINTS = {"1": 6, "2": 5, "3": 3}


def priority(event):
    identity = event.get("iam_context") or {}
    source = event.get("source") or {}
    reasons = [["Gravité de la règle Wazuh", event["rule"]["level"]]]
    if identity.get("privileged"):
        reasons.append(["Compte à privilèges", 3])
    level = identity.get("level")
    if level in GOVERNANCE_POINTS:
        reasons.append([f"Risque {level} dans IAM-Governance-Roadmap", GOVERNANCE_POINTS[level]])
    points = REPUTATION_POINTS.get(source.get("credibility"))
    if points:
        reasons.append(["IP signalée sur AbuseIPDB", points])
    return {"score": sum(value for _, value in reasons), "reasons": reasons}
