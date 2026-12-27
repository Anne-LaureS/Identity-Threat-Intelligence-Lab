import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from build_board import build  # noqa: E402

EVENTS = {e["rule"]["id"]: e for e in build()}


class TechnicalAccountTest(unittest.TestCase):
    def test_service_application_is_known_and_privileged(self):
        context = EVENTS["100304"]["iam_context"]
        self.assertEqual(context["origin"], "IAM-Access-Recertification")
        self.assertTrue(context["privileged"])
        self.assertIn("Revue des accès : Conforme", context["factors"])

    def test_governance_keeps_priority_for_people(self):
        self.assertEqual(EVENTS["100211"]["iam_context"]["origin"], "IAM-Governance-Roadmap")


if __name__ == "__main__":
    unittest.main()
