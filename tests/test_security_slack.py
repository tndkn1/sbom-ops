import unittest

from sbomops.notify.slack import SlackNotifier, _chunks
from tests.spec_support import load, report_from_json


class SlackSecurity(unittest.TestCase):
    def test_long(self):
        self.assertLessEqual(len(_chunks(["界" * 4000])[0]), 2900)

    def test_visible(self):
        case = load("cases/slack/overflow.json")
        case["report"]["repeat_items"] = dict(count=6, kind="new",
                                              row=dict(key="{i}", vuln_id="CVE-{i}", pkg="{i%7}"))
        rp = report_from_json(case)
        for r, _ in rp.items[:5]:
            r["pkg"] = "same"
        SlackNotifier({}, {"max_items": 1}).render(rp)
        self.assertEqual(rp.displayed, ["0", "1", "2", "3"])

    def test_blocks(self):
        case = load("cases/slack/overflow.json")
        case["report"] = dict(host="host", date="2026-12-26", repeat_items=dict(
            count=60, kind="new", row=dict(key="{i}", vuln_id="CVE-{i}", location="&" * 900)))
        rp = report_from_json(case)
        payload = SlackNotifier({}, {"max_items": 60, "group_by_package": False}).render(rp)
        self.assertEqual(rp.displayed, [str(i) for i in range(45)])
        self.assertEqual(len(payload["blocks"]), 48)
