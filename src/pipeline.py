"""Enchaîne les étapes : alertes Wazuh -> JSON enrichi (étape 5).

Démonstration sans clé ni réseau :
  python3 src/pipeline.py examples/alertes-wazuh.jsonl --identities examples/identites.json \\
      --simulate examples/abuseipdb-simule.json --tlp CLEAR
"""
import argparse
import json
from pathlib import Path

from enrich import confirmation, reputation
from identity import iam_context, load_directory
from normalize import normalize
from rating import RELIABILITY, credibility, pyramid_of_pain


def process(alert, directory, simulated=None, tlp="AMBER", otx=None):
    event = normalize(alert)
    status, data = reputation(event["indicator"], simulated)
    source = None
    if data is not None:
        source = {"name": "AbuseIPDB", "reliability": RELIABILITY,
                  "credibility": credibility(data),
                  "confidence_score": data.get("abuseConfidenceScore"),
                  "total_reports": data.get("totalReports")}
        # En démonstration, aucun appel réel : OTX n'est consulté que sur des réponses fictives.
        if simulated is None or otx is not None:
            found = confirmation(event["indicator"], otx)[1]
            if found:
                source["credibility"] = credibility(data, found["pulses"])
                source["confirmation"] = {"name": "AlienVault OTX", "pulses": found["pulses"]}
    return {**event,
            "enrichment_status": status,
            "pyramid_of_pain": pyramid_of_pain(event["indicator"]),
            "source": source,
            "iam_context": iam_context(event["identity"], directory),
            "tlp": tlp}


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("alerts", help="fichier d'alertes, une par ligne")
    parser.add_argument("--identities", required=True, help="rôles et privilèges (JSON)")
    parser.add_argument("--simulate", help="réponses AbuseIPDB fictives (JSON)")
    parser.add_argument("--simulate-otx", help="réponses AlienVault OTX fictives (JSON)")
    # AMBER par défaut : une donnée réelle n'est pas diffusable sans décision explicite.
    parser.add_argument("--tlp", default="AMBER",
                        choices=["RED", "AMBER+STRICT", "AMBER", "GREEN", "CLEAR"])
    parser.add_argument("--out", help="fichier de sortie (sinon affichage)")
    args = parser.parse_args()

    directory = load_directory(args.identities)
    simulated = None
    if args.simulate:
        simulated = json.loads(Path(args.simulate).read_text(encoding="utf-8"))
    otx = None
    if args.simulate_otx:
        otx = json.loads(Path(args.simulate_otx).read_text(encoding="utf-8"))
    with open(args.alerts, encoding="utf-8") as f:
        results = [process(json.loads(line), directory, simulated, args.tlp, otx)
                   for line in f if line.strip()]

    text = json.dumps(results, indent=2, ensure_ascii=False)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
        print(f"{len(results)} évènement(s) écrit(s) dans {out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
