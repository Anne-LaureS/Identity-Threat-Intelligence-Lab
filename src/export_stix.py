"""Exporte les alertes enrichies en STIX 2.1, le format lu par des plateformes comme OpenCTI.

  python3 src/export_stix.py                                 # alertes publiées du lab
  python3 src/export_stix.py --alerts /tmp/alertes.jsonl     # vraies alertes, gardées dans out/
"""
import argparse
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from build_board import PUBLISHED, ROOT, build

# Espace de noms imposé par STIX 2.1 pour les observables (IP, compte).
OBSERVABLES = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
# Espace de noms du lab : un même objet garde le même identifiant d'un export à l'autre.
LAB = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/Anne-LaureS/Identity-Threat-Intelligence-Lab")

# Marquages prédéfinis par STIX 2.1. TLP:CLEAR s'appelle encore « white » dans la norme.
TLP = {"CLEAR": ("white", "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"),
       "AMBER": ("amber", "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82")}

TECHNIQUES = {"T1021.001": "Remote Desktop Protocol", "T1098": "Account Manipulation",
              "T1098.003": "Additional Cloud Roles", "T1190": "Exploit Public-Facing Application",
              "T1531": "Account Access Removal", "T1550.001": "Application Access Token"}


def stamp(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def seen_at(event):
    """Date de l'alerte, seulement si son fuseau horaire est connu."""
    try:
        moment = datetime.fromisoformat(event.get("timestamp") or "")
    except ValueError:
        return None
    return stamp(moment) if moment.tzinfo else None


def bundle(events, tlp="CLEAR", now=None):
    now = now or stamp(datetime.now(timezone.utc))
    colour, marking = TLP[tlp]
    objects = {marking: {"type": "marking-definition", "spec_version": "2.1", "id": marking,
                         "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp",
                         "name": f"TLP:{colour.upper()}", "definition": {"tlp": colour}}}

    def domain(kind, key, **fields):
        ref = f"{kind}--{uuid.uuid5(LAB, f'{kind}|{key}')}"
        objects[ref] = {"type": kind, "spec_version": "2.1", "id": ref, "created": now, "modified": now,
                        "object_marking_refs": [marking], **fields}
        if ref != producer:
            objects[ref]["created_by_ref"] = producer
        return ref

    def observable(kind, **fields):
        key = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        ref = f"{kind}--{uuid.uuid5(OBSERVABLES, key)}"
        objects[ref] = {"type": kind, "spec_version": "2.1", "id": ref,
                        "object_marking_refs": [marking], **fields}
        return ref

    def link(source, target):
        domain("relationship", f"{source}|{target}", relationship_type="related-to",
               source_ref=source, target_ref=target)

    producer = f"identity--{uuid.uuid5(LAB, 'identity|CTI Board')}"
    domain("identity", "CTI Board", name="CTI Board", identity_class="system")

    for event in events:
        rule, score = event["rule"], event["priority"]["score"]
        extra = {"first_seen": seen_at(event)} if seen_at(event) else {}
        incident = domain("incident", event["event_id"], name=rule["description"],
                          description=f"Score de priorité CTI Board : {score}",
                          external_references=[{"source_name": "wazuh-rule", "external_id": rule["id"]}],
                          **extra)
        if event["identity"]:
            link(incident, observable("user-account", account_login=event["identity"]))
        address = event.get("indicator")
        if address:
            link(incident, observable("ipv4-addr" if ":" not in address["value"] else "ipv6-addr",
                                      value=address["value"]))
            source = event.get("source") or {}
            # Un indicateur seulement pour une IP publique que la source externe juge suspecte.
            if address["scope"] == "public" and source.get("credibility") in ("1", "2", "3"):
                kind = "ipv6-addr" if ":" in address["value"] else "ipv4-addr"
                link(domain("indicator", address["value"], name=f"IP signalée : {address['value']}",
                            pattern=f"[{kind}:value = '{address['value']}']", pattern_type="stix",
                            valid_from=seen_at(event) or now,
                            confidence=source["confidence_score"]), incident)
        for technique in event["mitre_techniques"]:
            link(incident, domain(
                "attack-pattern", technique, name=TECHNIQUES.get(technique, technique),
                external_references=[{
                    "source_name": "mitre-attack", "external_id": technique,
                    "url": f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"}]))
        for kind, text in event.get("actions") or []:
            link(domain("course-of-action", f"{rule['id']}|{kind}", name=f"{kind} : {text}"), incident)

    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(LAB, now + ''.join(objects))}",
            "objects": list(objects.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alerts", help="alertes Wazuh réelles, une par ligne")
    args = parser.parse_args()
    # Comme CTI Board : les données réelles sont marquées AMBER et restent dans out/, ignoré par Git.
    alerts, tlp, out = ((args.alerts, "AMBER", ROOT / "out" / "stix.json") if args.alerts
                        else (PUBLISHED, "CLEAR", ROOT / "examples" / "cti-board-stix.json"))
    result = bundle(build(alerts, tlp), tlp)
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(result['objects'])} objets STIX 2.1 écrits dans {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
