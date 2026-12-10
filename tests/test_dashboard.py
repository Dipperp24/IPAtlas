from contextlib import redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch
from ipaddress import ip_address

from ipatlas import screen
from ipatlas.__main__ import main


def sample(ip, *args):
    empty = {"status": "unavailable", "detail": "нет данных", "facts": {}}
    names = ("RIPE RIS", "IPQuery", "DB-IP", "proxycheck.io", "Spamhaus DROP",
             "Emerging Threats", "Google Crawlers", "AbuseIPDB", "VirusTotal")
    return {"ip": str(ip), "checked_at": "2026-01-01T00:00:00Z",
            "checks": dict.fromkeys(names, empty),
            "summary": {"answered": 0, "signals": 0, "unavailable": len(names)}}


class DashboardTests(unittest.TestCase):
    def test_sidebar_switches_without_overflow(self):
        for width in (40, 80, 94, 120):
            text = screen.render([sample("1.1.1.1")], [6], {}, width, color=False)
            self.assertEqual(text.count("Качество IP"), 2)
            self.assertLessEqual(max(map(len, text.splitlines())), width)
            self.assertEqual(text.splitlines()[1].count("╭"), 2 if width >= 94 else 1)

    @patch("ipatlas.__main__.services.SERVICES", {})
    @patch("ipatlas.__main__.collect", side_effect=sample)
    @patch("ipatlas.__main__.discover")
    def test_ipv6_failure_preserves_ipv4_in_json(self, discover, collect):
        def one_family(family):
            if family == 6:
                raise OSError()
            return ip_address("1.1.1.1")
        discover.side_effect = one_family
        output = StringIO()
        with patch("sys.argv", ["ipatlas", "--dual", "--json"]), redirect_stdout(output):
            main()
        doc = json.loads(output.getvalue())
        self.assertEqual(doc["missing_families"], [6])
        self.assertEqual(doc["reports"][0]["ip"], "1.1.1.1")
