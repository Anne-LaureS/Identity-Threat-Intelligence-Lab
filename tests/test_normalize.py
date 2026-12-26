import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from normalize import normalize  # noqa: E402

LINES = (ROOT / "examples" / "alertes-wazuh.jsonl").read_text(encoding="utf-8").splitlines()
RDP, SURICATA = (normalize(json.loads(line)) for line in LINES)


class NormalizeTest(unittest.TestCase):
    def test_rdp_alert_carries_identity(self):
        self.assertEqual(RDP["identity"], "demo-admin")
        self.assertEqual(RDP["indicator"]["value"], "203.0.113.42")
        self.assertEqual(RDP["mitre_techniques"], ["T1021.001"])

    def test_network_alert_has_no_identity_and_internal_ip(self):
        self.assertIsNone(SURICATA["identity"])
        self.assertEqual(SURICATA["indicator"]["scope"], "internal")

    def test_missing_ip(self):
        alert = json.loads(LINES[0])
        alert["data"]["win"]["eventdata"]["ipAddress"] = "-"
        self.assertIsNone(normalize(alert)["indicator"])


if __name__ == "__main__":
    unittest.main()
