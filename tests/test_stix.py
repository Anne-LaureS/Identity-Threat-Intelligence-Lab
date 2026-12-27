import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from build_board import build  # noqa: E402
from export_stix import TLP, bundle  # noqa: E402

EVENTS = build()
NOW = "2026-12-28T00:00:00.000Z"


def of(result, kind):
    return [o for o in result["objects"] if o["type"] == kind]


class StixTest(unittest.TestCase):
    def test_one_incident_per_alert(self):
        self.assertEqual(len(of(bundle(EVENTS, now=NOW), "incident")), len(EVENTS))

    def test_every_reference_points_to_an_exported_object(self):
        objects = bundle(EVENTS, now=NOW)["objects"]
        ids = {o["id"] for o in objects}
        for o in objects:
            refs = [o.get("source_ref"), o.get("target_ref"), o.get("created_by_ref"),
                    *o.get("object_marking_refs", [])]
            self.assertTrue(all(ref in ids for ref in refs if ref), o["id"])

    def test_no_indicator_for_internal_addresses(self):
        self.assertEqual(of(bundle(EVENTS, now=NOW), "indicator"), [])

    def test_public_reported_address_becomes_an_indicator(self):
        event = dict(EVENTS[0], indicator={"value": "203.0.113.42", "scope": "public"},
                     source={"credibility": "2", "confidence_score": 90})
        [indicator] = of(bundle([event], now=NOW), "indicator")
        self.assertEqual(indicator["pattern"], "[ipv4-addr:value = '203.0.113.42']")

    def test_same_input_gives_same_file(self):
        self.assertEqual(bundle(EVENTS, now=NOW), bundle(EVENTS, now=NOW))

    def test_real_data_is_marked_amber(self):
        objects = bundle(EVENTS, "AMBER", now=NOW)["objects"]
        marked = [o["object_marking_refs"] for o in objects if o["type"] != "marking-definition"]
        self.assertTrue(all(refs == [TLP["AMBER"][1]] for refs in marked))


if __name__ == "__main__":
    unittest.main()
