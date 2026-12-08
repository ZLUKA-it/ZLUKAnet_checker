import unittest
from unittest import mock

from netcheck import checks, platforms, web
from netcheck.models import IpDetails, Probe


class CollectTests(unittest.TestCase):
    def _patch(self, details_ok=True, ping_ok=True):
        def fetch(family, timeout):
            if details_ok:
                return IpDetails(family=family, ip="192.0.2.%d" % family), Probe(True, 0.1)
            return None, Probe(False, 1.0, "таймаут")

        def ping(host, family, timeout):
            return platforms.PingOutcome(ping_ok, 0.05, "ping", None if ping_ok else "код 1")

        return (
            mock.patch.object(web, "fetch_details", side_effect=fetch),
            mock.patch.object(platforms, "ping", side_effect=ping),
        )

    def test_everything_ok(self):
        web_patch, ping_patch = self._patch(True, True)
        with web_patch, ping_patch:
            report = checks.collect((4, 6), use_http=True, use_ping=True, use_geo=True)

        self.assertTrue(report.internet)
        self.assertIsNotNone(report.ipv4)
        self.assertIsNotNone(report.ipv6)
        self.assertEqual(report.ping[4].ok, len(checks.IPV4_TARGETS))
        self.assertEqual(report.ping[6].total, len(checks.IPV6_TARGETS))

    def test_http_only_when_ping_disabled(self):
        web_patch, ping_patch = self._patch(True, False)
        with web_patch, ping_patch:
            report = checks.collect((4, 6), use_http=True, use_ping=False, use_geo=True)

        self.assertTrue(report.internet)
        self.assertEqual(report.ping, {})

    def test_ping_only_when_http_disabled(self):
        web_patch, ping_patch = self._patch(False, True)
        with web_patch, ping_patch:
            report = checks.collect((4, 6), use_http=False, use_ping=True, use_geo=True)

        self.assertTrue(report.internet)
        self.assertEqual(report.http, {})
        self.assertIsNone(report.ipv4)

    def test_no_signal_at_all(self):
        web_patch, ping_patch = self._patch(False, False)
        with web_patch, ping_patch:
            report = checks.collect((4,), use_http=True, use_ping=True, use_geo=True)

        self.assertFalse(report.internet)

    def test_geo_disabled_still_checks_http(self):
        web_patch, ping_patch = self._patch(True, False)
        with web_patch, ping_patch:
            report = checks.collect((4,), use_http=True, use_ping=False, use_geo=False)

        self.assertIsNone(report.ipv4)
        self.assertTrue(report.http[4].ok)
        self.assertTrue(report.internet)

    def test_family_filter(self):
        web_patch, ping_patch = self._patch(True, True)
        with web_patch, ping_patch:
            report = checks.collect((6,), use_http=True, use_ping=True, use_geo=True)

        self.assertEqual(report.families, (6,))
        self.assertNotIn(4, report.ping)
        self.assertNotIn(4, report.http)
        self.assertIsNone(report.ipv4)
        self.assertIsNotNone(report.ipv6)


if __name__ == "__main__":
    unittest.main()
