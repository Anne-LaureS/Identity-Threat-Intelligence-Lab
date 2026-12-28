import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from okta_live import accounts, merge  # noqa: E402

BASE = "https://exemple.okta.com/api/v1"


def user(uid, login):
    return {"id": uid, "status": "ACTIVE", "profile": {"login": login, "firstName": "Demo", "lastName": uid}}


def pages(following):
    data = {f"{BASE}/users?limit=200": ([user("u1", "demo-admin@example.com")], following),
            f"{BASE}/users?after=u1": ([user("u2", "demo@example.com")], None),
            f"{BASE}/users/u1/roles": ([{"label": "Read-only Administrator"}], None),
            f"{BASE}/users/u2/roles": ([], None)}
    return lambda url, token: data[url]


class OktaLiveTest(unittest.TestCase):
    def test_every_page_is_read(self):
        found = accounts("exemple.okta.com", "jeton", pages(f"{BASE}/users?after=u1"))
        self.assertEqual(sorted(found), ["demo", "demo-admin"])

    def test_the_token_never_follows_a_link_to_another_host(self):
        with self.assertRaises(ValueError):
            accounts("exemple.okta.com", "jeton", pages("https://ailleurs.example/api/v1/users"))

    def test_an_admin_role_makes_the_account_privileged(self):
        found = accounts("exemple.okta.com", "jeton", pages(None))
        directory = merge({}, found)
        self.assertTrue(directory["demo-admin"]["privileged"])
        self.assertIn("Rôle Okta : Read-only Administrator", directory["demo-admin"]["factors"])


if __name__ == "__main__":
    unittest.main()
