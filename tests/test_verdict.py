import unittest

from netcheck import verdict
from netcheck.models import (
    DnsInfo,
    FamilyPing,
    HttpEndpointResult,
    HttpFamilyResult,
    IpDetails,
    Report,
)


def _http(family=4, state="ok", ok_count=4, total=4, endpoint_ok=True, error_kind=None):
    endpoints = [
        HttpEndpointResult(
            name="cloudflare",
            url="https://cp.cloudflare.com/generate_204",
            ok=endpoint_ok,
            error_kind=None if endpoint_ok else (error_kind or "timeout_connect"),
        )
    ]
    result = HttpFamilyResult(
        family=family,
        ok=ok_count > 0,
        state=state,
        ok_count=ok_count,
        total=total,
        endpoints=endpoints,
    )
    return result


def _geo(family=4):
    return IpDetails(family=family, ip="192.0.2.%d" % family, source="ipinfo.io")


def _ping(family=4, ok=6, total=6, state="ok"):
    return FamilyPing(family=family, ok=ok, total=total, state=state)


class VerdictMatrixTests(unittest.TestCase):
    def test_http_ok_is_online_even_without_ping(self):
        report = Report(families=(4,), http={4: _http()})
        result = verdict.evaluate(report, use_http=True, use_ping=True)
        self.assertEqual(result[0], "online")
        self.assertTrue(result[1])

    def test_http_failed_but_ping_ok_is_restricted(self):
        report = Report(
            families=(4,),
            http={4: _http(state="none", ok_count=0, endpoint_ok=False)},
            ping={4: _ping()},
        )
        result = verdict.evaluate(report, use_http=True, use_ping=True)
        self.assertEqual(result[0], "restricted")
        self.assertTrue(result[1])

    def test_tls_intercepted_is_restricted(self):
        report = Report(
            families=(4,),
            http={4: _http(state="tls_intercepted", ok_count=0, endpoint_ok=False, error_kind="tls_error")},
            ping={4: _ping(state="all_failed", ok=0)},
        )
        result = verdict.evaluate(report, use_http=True, use_ping=True)
        self.assertEqual(result[0], "restricted")
        self.assertTrue(result[1])
        self.assertIn("tls_intercepted", result[2])

    def test_nothing_confirms_is_offline(self):
        report = Report(
            families=(4,),
            http={4: _http(state="none", ok_count=0, endpoint_ok=False)},
            ping={4: _ping(state="all_failed", ok=0)},
        )
        result = verdict.evaluate(report, use_http=True, use_ping=True)
        self.assertEqual(result[0], "offline")
        self.assertFalse(result[1])

    def test_no_http_ping_decides(self):
        ok = Report(families=(4,), ping={4: _ping()})
        self.assertEqual(verdict.evaluate(ok, use_http=False, use_ping=True)[:2], ("online", True))

        dead = Report(families=(4,), ping={4: _ping(state="all_failed", ok=0)})
        self.assertEqual(verdict.evaluate(dead, use_http=False, use_ping=True)[:2], ("offline", False))

    def test_nothing_selected_is_unknown(self):
        report = Report(families=(4,))
        self.assertEqual(verdict.evaluate(report, use_http=False, use_ping=False), ("unknown", None, []))


class IssueTests(unittest.TestCase):
    def test_dns_failure(self):
        report = Report(
            families=(4,),
            http={4: _http()},
            ipv4=_geo(),
            dns=DnsInfo(system_ok=False),
        )
        issues = verdict.evaluate(report)[2]
        self.assertEqual(issues, ["dns_failed"])

    def test_http_dns_problem(self):
        report = Report(families=(4,), http={4: _http(state="dns_problem", ok_count=1)})
        issues = verdict.evaluate(report)[2]
        self.assertIn("dns_failed", issues)
        self.assertNotIn("http_service_failed", issues)

    def test_partial_http(self):
        report = Report(families=(4,), http={4: _http(state="partial", ok_count=3)}, ipv4=_geo())
        issues = verdict.evaluate(report)[2]
        self.assertEqual(issues, ["http_service_failed"])

    def test_ipv6_unavailable(self):
        report = Report(
            families=(4, 6),
            http={
                4: _http(4),
                6: _http(6, state="none", ok_count=0, endpoint_ok=False),
            },
        )
        issues = verdict.evaluate(report)[2]
        self.assertIn("ipv6_unavailable", issues)
        self.assertNotIn("http_service_failed", issues)

    def test_geo_failed_for_connected_family(self):
        report = Report(families=(4,), http={4: _http()}, ipv4=None)
        issues = verdict.evaluate(report, use_geo=True)[2]
        self.assertIn("geo_service_failed", issues)

    def test_geo_failure_ignored_when_geo_disabled(self):
        report = Report(families=(4,), http={4: _http()}, ipv4=None)
        issues = verdict.evaluate(report, use_geo=False)[2]
        self.assertNotIn("geo_service_failed", issues)

    def test_geo_present_no_issue(self):
        details = IpDetails(family=4, ip="192.0.2.1", source="ipinfo.io")
        report = Report(families=(4,), http={4: _http()}, ipv4=details)
        issues = verdict.evaluate(report, use_geo=True)[2]
        self.assertEqual(issues, [])

    def test_icmp_unavailable_and_no_replies(self):
        unavailable = Report(
            families=(4,),
            http={4: _http()},
            ping={4: _ping(state="unavailable", ok=0)},
        )
        issues = verdict.evaluate(unavailable)[2]
        self.assertIn("icmp_unavailable", issues)
        self.assertNotIn("icmp_no_replies", issues)

        failed = Report(
            families=(4,),
            http={4: _http()},
            ping={4: _ping(state="all_failed", ok=0)},
        )
        issues = verdict.evaluate(failed)[2]
        self.assertIn("icmp_no_replies", issues)
        self.assertNotIn("icmp_unavailable", issues)

    def test_ping_issue_ignored_when_ping_disabled(self):
        report = Report(
            families=(4,),
            http={4: _http()},
            ipv4=_geo(),
            ping={4: _ping(state="all_failed", ok=0)},
        )
        issues = verdict.evaluate(report, use_ping=False)[2]
        self.assertEqual(issues, [])

    def test_issue_order_is_stable(self):
        report = Report(
            families=(4, 6),
            http={
                4: _http(4, state="partial", ok_count=3),
                6: _http(6, state="none", ok_count=0, endpoint_ok=False),
            },
            dns=DnsInfo(system_ok=False),
            ping={4: _ping(4, state="unavailable", ok=0), 6: _ping(6, state="unavailable", ok=0)},
            ipv4=None,
        )
        issues = verdict.evaluate(report)[2]
        expected = [
            "dns_failed",
            "ipv6_unavailable",
            "geo_service_failed",
            "http_service_failed",
            "icmp_unavailable",
        ]
        self.assertEqual(issues, expected)


if __name__ == "__main__":
    unittest.main()
