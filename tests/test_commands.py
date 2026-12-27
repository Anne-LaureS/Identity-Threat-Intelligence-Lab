import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from commands import commands  # noqa: E402


def lines(rule, identity=None, ip=None):
    event = {"rule": {"id": rule}, "identity": identity, "indicator": {"value": ip} if ip else None}
    return " ".join(text for _, text in commands(event))


class CommandTest(unittest.TestCase):
    def test_account_of_the_alert_is_used(self):
        self.assertIn("-Members adm-cbonnin", lines("100211", "adm-cbonnin"))

    def test_hostile_account_name_never_reaches_a_command(self):
        for name in ("x; Remove-Item C:\\ -Recurse", "a$(whoami)", "-Server", "a b", "x\ny"):
            text = lines("100211", name)
            self.assertIn("-Members <compte>", text, name)

    def test_hostile_address_never_reaches_a_command(self):
        self.assertIn("-s <adresse> ", lines("100502", ip="1.2.3.4; reboot"))

    def test_unknown_rule_has_no_command(self):
        self.assertEqual(lines("999999"), "")


if __name__ == "__main__":
    unittest.main()
