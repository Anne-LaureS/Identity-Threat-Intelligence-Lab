import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from build_board import build, for_governance  # noqa: E402

EVENTS = {e["rule"]["id"]: e for e in build()}


class BoardTest(unittest.TestCase):
    def test_group_change_targets_the_member_not_the_group(self):
        self.assertEqual(EVENTS["100211"]["identity"], "adm-cbonnin")
        self.assertEqual(EVENTS["100211"]["iam_context"]["origin"], "IAM-Governance-Roadmap")

    def test_blocked_request_stops_at_delivery(self):
        self.assertEqual(EVENTS["100401"]["kill_chain"], "Delivery")

    def test_score_is_the_sum_of_its_reasons(self):
        for event in EVENTS.values():
            self.assertEqual(event["priority"]["score"], sum(p for _, p in event["priority"]["reasons"]))

    def test_nothing_internal_is_sent_outside(self):
        self.assertTrue(all(e["source"] is None for e in EVENTS.values()))


class GovernanceExportTest(unittest.TestCase):
    def test_only_alerts_with_an_account_and_the_published_file_is_current(self):
        expected = for_governance(build())
        self.assertTrue(all(item["identity"] for item in expected))
        published = Path(__file__).resolve().parent.parent / "docs" / "data" / "cti-alerts.json"
        self.assertEqual(json.loads(published.read_text(encoding="utf-8")), expected)


class RealAlertTest(unittest.TestCase):
    def test_raw_wazuh_alert_has_no_origin_field(self):
        events = build(Path(__file__).resolve().parent.parent / "examples" / "alertes-wazuh.jsonl", "AMBER")
        self.assertEqual({e["origin"]["repo"] for e in events}, {"Wazuh"})
        self.assertEqual({e["tlp"] for e in events}, {"AMBER"})


if __name__ == "__main__":
    unittest.main()
