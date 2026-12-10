import os
import unittest
from ipaddress import ip_address
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError

from ipatlas import checks, feeds
from ipatlas.__main__ import checked, collect, public_ip

IP = ip_address("1.1.1.1")


class AtlasTests(unittest.TestCase):
    def test_only_public_unicast(self):
        for addr in ["127.0.0.1", "ff02::1", "10.0.0.2", "100.64.0.1", "1.1.1.1/24"]:
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                public_ip(addr)
        self.assertEqual(public_ip("::ffff:1.1.1.1"), IP)

    def test_drop_requires_complete_feed(self):
        rows = b'{"cidr":"1.1.1.0/24","sblid":"SBL1"}\n'
        meta = b'{"type":"metadata","records":1,"timestamp":1,"copyright":"test"}'
        self.assertEqual(feeds.drop(rows + meta, IP)["status"], "signal")
        self.assertEqual(feeds.drop(rows + meta, ip_address("8.8.8.8"))["status"], "clear")
        self.assertEqual(checked(lambda: feeds.drop(rows, IP))["status"], "unavailable")

    @patch("ipatlas.checks.get_json")
    def test_keyed_checks(self, get):
        get.return_value = {"data": {"ipAddress": str(IP), "totalReports": 2, "abuseConfidenceScore": 4}}
        self.assertEqual(checks.abuse(IP, "test")["status"], "signal")
        stats = {"malicious": 0, "suspicious": 0, "harmless": 7, "undetected": 24}
        get.return_value = {"data": {"type": "ip_address", "id": str(IP),
                                     "attributes": {"last_analysis_stats": stats}}}
        self.assertEqual(checks.virustotal(IP, "test")["status"], "clear")
        del stats["malicious"]
        self.assertEqual(checked(lambda: checks.virustotal(IP, "test"))["status"], "unavailable")

    def test_http_failure_preserves_uncertainty(self):
        def limited():
            raise HTTPError("https://example.test", 429, "", {}, None)
        self.assertEqual(checked(limited)["status"], "unavailable")

    def test_offline_never_fetches(self):
        with TemporaryDirectory() as cache, patch.dict(os.environ, XDG_CACHE_HOME=cache), \
                patch("urllib.request.OpenerDirector.open", side_effect=AssertionError):
            report = collect(IP, offline=True)
            self.assertEqual(report["summary"]["answered"], 0)

    def test_feed_cache_round_trip_and_expiry(self):
        with TemporaryDirectory() as cache, patch.dict(os.environ, XDG_CACHE_HOME=cache), \
                patch("ipatlas.feeds.fetch", return_value=b"1.1.1.1\n") as fetch:
            args = ("et", feeds.ET, feeds.compromised, IP)
            self.assertEqual(feeds.check_feed(*args, False)["status"], "signal")
            self.assertEqual(feeds.check_feed(*args, True)["status"], "signal")
            fetch.assert_called_once()
            os.utime(os.path.join(cache, "ipatlas", "et"), (1, 1))
            self.assertEqual(feeds.check_feed(*args, True)["status"], "unavailable")

    @patch("ipatlas.checks.ripe")
    def test_multiple_origins(self, ripe):
        ripe.return_value = {"asns": ["1", "2"], "prefix": "1.1.1.0/24"}
        self.assertEqual(checks.route(IP)["facts"]["origins"], [1, 2])
