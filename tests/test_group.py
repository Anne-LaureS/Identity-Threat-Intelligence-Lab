import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from build_board import group  # noqa: E402


def event(uri, account=None):
    return {"rule": {"id": "100401", "description": f"WAF sur {uri} bloquée"}, "identity": account,
            "indicator": {"value": "172.20.0.2"}, "timestamp": uri}


class GroupTest(unittest.TestCase):
    def test_repeats_become_one_line(self):
        grouped = group([event("/socket.io/?t=1"), event("/socket.io/?t=2")])
        self.assertEqual(len(grouped), 1)
        self.assertEqual(grouped[0]["count"], 2)
        self.assertEqual(grouped[0]["rule"]["description"], "WAF sur /socket.io/ bloquée")

    def test_identifier_does_not_change_when_it_repeats_again(self):
        first, second, third = (dict(event(f"/a?t={n}"), event_id=str(n)) for n in (1, 2, 3))
        self.assertEqual(group([first, second])[0]["event_id"], group([first, second, third])[0]["event_id"])

    def test_different_path_or_account_stays_apart(self):
        self.assertEqual(len(group([event("/a"), event("/b"), event("/a", "adm-x")])), 3)


if __name__ == "__main__":
    unittest.main()
