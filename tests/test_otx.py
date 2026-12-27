import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
import enrich  # noqa: E402
from pipeline import process  # noqa: E402

ALERT = json.loads((ROOT / "examples" / "alertes-wazuh.jsonl").read_text(encoding="utf-8").splitlines()[0])
ABUSE = json.loads((ROOT / "examples" / "abuseipdb-simule.json").read_text(encoding="utf-8"))
OTX = json.loads((ROOT / "examples" / "otx-simule.json").read_text(encoding="utf-8"))


class OtxTest(unittest.TestCase):
    def test_second_source_confirms(self):
        source = process(ALERT, {}, ABUSE, otx=OTX)["source"]
        self.assertEqual(source["credibility"], "1")
        self.assertEqual(source["confirmation"]["pulses"], 4)

    def test_demo_never_calls_the_network(self):
        with mock.patch.object(enrich, "query_otx") as api:
            self.assertEqual(process(ALERT, {}, ABUSE)["source"]["credibility"], "2")
        api.assert_not_called()

    def test_internal_ip_is_never_sent(self):
        indicator = {"type": "ip", "value": "192.168.1.1", "scope": "internal"}
        with mock.patch.object(enrich, "query_otx") as api:
            self.assertEqual(enrich.confirmation(indicator)[0], "non_interroge")
        api.assert_not_called()


if __name__ == "__main__":
    unittest.main()
