import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from identity import iam_context  # noqa: E402
from normalize import account  # noqa: E402

GRANT = {"okta": {"actor": {"alternateId": "admin@society.local"}},
         "okta_targets": "User:Zoe Petit (zoe.petit@society.local) | ROLE:Super Administrator"}


class OktaTargetTest(unittest.TestCase):
    def test_role_grant_names_who_receives_the_role(self):
        self.assertEqual(account(GRANT, "100304"), "zoe.petit@society.local")

    def test_other_rules_keep_who_acted(self):
        self.assertEqual(account(GRANT, "100312"), "admin@society.local")

    def test_application_target_has_no_login_in_brackets(self):
        data = {"okta_targets": "PublicClientAppEntity:wazuh-okta-logs | ROLE:Read-only Admin"}
        self.assertEqual(account(data, "100304"), "wazuh-okta-logs")

    def test_lab_domain_is_ignored_to_find_the_account(self):
        directory = {"mkaci": {"privileged": False}}
        self.assertIsNotNone(iam_context("MKaci@society.local", directory))
        self.assertIsNone(iam_context("mkaci@autre.example", directory))


if __name__ == "__main__":
    unittest.main()
