import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
import enrich  # noqa: E402
from identity import load_directory  # noqa: E402
from pipeline import process  # noqa: E402
from rating import credibility  # noqa: E402

EXAMPLES = ROOT / "examples"
ALERTS = [json.loads(line) for line in
          (EXAMPLES / "alertes-wazuh.jsonl").read_text(encoding="utf-8").splitlines()]
DIRECTORY = load_directory(EXAMPLES / "identites.json")
SIMULATED = json.loads((EXAMPLES / "abuseipdb-simule.json").read_text(encoding="utf-8"))


class PipelineTest(unittest.TestCase):
    def test_full_chain(self):
        result = process(ALERTS[0], DIRECTORY, SIMULATED)
        self.assertEqual(result["source"]["credibility"], "2")
        self.assertTrue(result["iam_context"]["privileged"])
        self.assertEqual(result["tlp"], "AMBER")

    def test_internal_ip_is_never_sent(self):
        with mock.patch.object(enrich, "query_abuseipdb") as api:
            result = process(ALERTS[1], DIRECTORY)
        api.assert_not_called()
        self.assertEqual(result["enrichment_status"], "non_interroge")
        self.assertIsNone(result["iam_context"])

    def test_public_ip(self):
        indicator = {"type": "ip", "value": "8.8.8.8", "scope": "public"}
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertEqual(enrich.reputation(indicator)[0], "cle_absente")
        with mock.patch.dict("os.environ", {"ABUSEIPDB_API_KEY": "test"}), \
                mock.patch.object(enrich, "query_abuseipdb", return_value={"totalReports": 0}):
            self.assertEqual(enrich.reputation(indicator), ("ok", {"totalReports": 0}))

    def test_credibility(self):
        self.assertEqual(credibility({"totalReports": 0}), "6")
        self.assertEqual(credibility({"totalReports": 2, "abuseConfidenceScore": 30}), "3")
        self.assertEqual(credibility({"totalReports": 1, "abuseConfidenceScore": 5}), "4")


if __name__ == "__main__":
    unittest.main()
