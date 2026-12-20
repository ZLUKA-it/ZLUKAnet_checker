import unittest
from contextlib import ExitStack
from unittest import mock

from netcheck import checks, dnscheck, httpcheck, localinfo, platforms, proxy, stun
from netcheck.models import (
    DnsInfo,
    HttpEndpointResult,
    LocalInfo,
    ProviderAttempt,
    StunResult,
)


class CollectTests(unittest.TestCase):
    def _patch(self, http_ok=True, geo_ok=True, ping_ok=True, ping_error_kind="timeout"):
        calls = {"endpoints": [], "geo": [], "proxy": []}

        def endpoint(name, family, timeout, use_proxy=True, bind=None):
            calls["endpoints"].append((name, family, timeout, use_proxy))
            return HttpEndpointResult(
                name=name,
                url=httpcheck.endpoint_url(name, family),
                ok=http_ok,
                status=200 if http_ok else None,
                elapsed=0.01,
                error_kind=None if http_ok else "timeout_connect",
            )

        def geo(provider, family, timeout, use_proxy=True, bind=None):
            calls["geo"].append((provider, family, timeout, use_proxy))
            if geo_ok:
                return (
                    {"ip": "192.0.2.%d" % family, "country": "RU", "asn": "AS64500"},
                    ProviderAttempt(provider=provider, ok=True, elapsed=0.01),
                )
            return (
                None,
                ProviderAttempt(provider=provider, ok=False, elapsed=0.01, error_kind="timeout"),
            )

        def ping(host, family, timeout, interface=None, source=None):
            return platforms.PingOutcome(
                ok=ping_ok,
                elapsed=0.05,
                tool="ping",
                error=None if ping_ok else "code 1",
                error_kind=None if ping_ok else ping_error_kind,
            )

        def local():
            return LocalInfo(
                primary="eth0",
                interfaces=[{"name": "eth0", "mtu": 1500, "ipv4": [], "ipv6": [], "gateways": []}],
                dns_servers=["192.0.2.53"],
            )

        def dns(servers=None, timeout=2.0, bind=None, custom_servers=None, check_names=True):
            return DnsInfo(servers=[], checks=[], system_ok=True)

        def stun_check(family, timeout=3.0, servers=None, bind=None):
            return StunResult(
                family=family,
                ok=True,
                external_ip="192.0.2.%d" % family,
                external_port=1234,
                server="stun.example",
            )

        def describe(use_proxy=True):
            calls["proxy"].append(use_proxy)
            return {
                "active": False,
                "url": None,
                "source": "none",
                "disabled_by_flag": not use_proxy,
            }

        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(httpcheck, "check_endpoint", side_effect=endpoint))
        stack.enter_context(mock.patch.object(httpcheck, "fetch_geo_provider", side_effect=geo))
        stack.enter_context(mock.patch.object(platforms, "ping", side_effect=ping))
        stack.enter_context(mock.patch.object(localinfo, "collect_local", side_effect=local))
        stack.enter_context(mock.patch.object(dnscheck, "check_dns", side_effect=dns))
        stack.enter_context(mock.patch.object(stun, "check_stun", side_effect=stun_check))
        stack.enter_context(mock.patch.object(proxy, "describe_proxy", side_effect=describe))
        return calls

    def test_everything_ok(self):
        self._patch(True, True, True)
        report = checks.collect((4, 6), use_http=True, use_ping=True, use_geo=True)

        self.assertTrue(report.internet)
        self.assertEqual(report.verdict, "online")
        self.assertIsNotNone(report.ipv4)
        self.assertIsNotNone(report.ipv6)
        self.assertEqual(report.ping[4].ok, len(checks.IPV4_TARGETS))
        self.assertEqual(report.ping[6].total, len(checks.IPV6_TARGETS))
        self.assertIsNotNone(report.local)
        self.assertIsNotNone(report.dns)
        self.assertIn(4, report.stun)
        self.assertEqual(report.issues, [])

    def test_http_only_when_ping_disabled(self):
        self._patch(True, True, False)
        report = checks.collect((4, 6), use_http=True, use_ping=False, use_geo=True)

        self.assertTrue(report.internet)
        self.assertEqual(report.ping, {})
        self.assertIsNotNone(report.dns)

    def test_ping_only_when_http_disabled(self):
        self._patch(False, False, True)
        report = checks.collect((4, 6), use_http=False, use_ping=True, use_geo=True)

        self.assertTrue(report.internet)
        self.assertEqual(report.verdict, "online")
        self.assertEqual(report.http, {})
        self.assertIsNone(report.ipv4)
        self.assertIsNone(report.ipv6)

    def test_no_signal_at_all(self):
        self._patch(False, False, False)
        report = checks.collect((4,), use_http=True, use_ping=True, use_geo=True)

        self.assertFalse(report.internet)
        self.assertEqual(report.verdict, "offline")
        self.assertIn("icmp_no_replies", report.issues)
        self.assertNotIn("tls_intercepted", report.issues)

    def test_geo_disabled_still_checks_http(self):
        calls = self._patch(True, True, False)
        report = checks.collect((4,), use_http=True, use_ping=False, use_geo=False)

        self.assertIsNone(report.ipv4)
        self.assertTrue(report.http[4].ok)
        self.assertTrue(report.internet)
        self.assertEqual(calls["geo"], [])
        self.assertNotIn("geo_service_failed", report.issues)

    def test_family_filter(self):
        self._patch(True, True, True)
        report = checks.collect((6,), use_http=True, use_ping=True, use_geo=True)

        self.assertEqual(report.families, (6,))
        self.assertNotIn(4, report.ping)
        self.assertNotIn(4, report.http)
        self.assertIsNone(report.ipv4)
        self.assertIsNotNone(report.ipv6)

    def test_disabled_sections_are_skipped(self):
        calls = self._patch(True, True, True)
        report = checks.collect(
            (4,),
            use_http=False,
            use_ping=False,
            use_geo=False,
            use_local=False,
            use_dns=False,
            use_stun=False,
        )

        self.assertIsNone(report.local)
        self.assertIsNone(report.dns)
        self.assertEqual(report.stun, {})
        self.assertEqual(report.verdict, "unknown")
        self.assertIsNone(report.internet)
        self.assertEqual(calls["endpoints"], [])

    def test_proxy_flag_is_forwarded(self):
        calls = self._patch(True, True, True)
        checks.collect((4,), use_http=True, use_ping=False, use_geo=True, use_proxy=False)

        self.assertEqual(calls["proxy"], [False])
        self.assertTrue(calls["endpoints"])
        self.assertTrue(all(call[3] is False for call in calls["endpoints"]))
        self.assertTrue(all(call[3] is False for call in calls["geo"]))

    def test_custom_ping_targets_replace_defaults(self):
        self._patch(True, True, True)
        report = checks.collect(
            (4,), use_http=False, use_ping=True, ping_targets=["198.51.100.7", "::1"]
        )

        hosts = [target["host"] for target in report.ping[4].targets]
        self.assertEqual(hosts, ["198.51.100.7"])

    def test_ping_unavailable_does_not_change_verdict(self):
        self._patch(True, True, False, ping_error_kind="tool_missing")
        report = checks.collect((4,), use_http=True, use_ping=True, use_geo=True)

        self.assertEqual(report.ping[4].state, "unavailable")
        self.assertEqual(report.verdict, "online")
        self.assertTrue(report.internet)
        self.assertIn("icmp_unavailable", report.issues)

    def test_geo_failure_reported_as_issue(self):
        self._patch(True, False, False)
        report = checks.collect((4,), use_http=True, use_ping=False, use_geo=True)

        self.assertIsNone(report.ipv4)
        self.assertEqual(report.verdict, "online")
        self.assertIn("geo_service_failed", report.issues)


    def test_additional_checks_and_bind(self):
        from netcheck import binding

        self._patch(True, True, True)
        bind = binding.make_binding(
            {
                "name": "Ethernet",
                "index": 7,
                "ipv4": [{"address": "192.0.2.10", "prefix": 24}],
                "ipv6": [],
                "gateways": [],
            }
        )
        url_binds = []

        def fake_url(url, family, timeout, use_proxy=True, bind=None):
            url_binds.append(bind.name if bind is not None else None)
            return HttpEndpointResult(
                name="custom-url",
                url=url,
                ok=True,
                family=family,
                status=200,
                elapsed=0.01,
            )

        with mock.patch.object(httpcheck, "check_url", side_effect=fake_url):
            report = checks.collect(
                (4,),
                use_geo=False,
                use_local=False,
                use_dns=False,
                use_stun=False,
                bind=bind,
                check_urls=["https://example.com"],
                check_pings=["1.1.1.1", "2001:db8::1"],
            )

        self.assertEqual(report.interface, {"name": "Ethernet", "index": 7})
        self.assertEqual(len(report.url_checks), 1)
        self.assertEqual(report.url_checks[0].url, "https://example.com")
        self.assertEqual(report.url_checks[0].family, 4)
        self.assertEqual(url_binds, ["Ethernet"])
        self.assertEqual(len(report.extra_ping), 1)
        self.assertEqual(report.extra_ping[0]["host"], "1.1.1.1")
        self.assertEqual(report.extra_ping[0]["family"], 4)


class HelperTests(unittest.TestCase):
    def test_targets_for_defaults(self):
        self.assertEqual(checks.targets_for(4), list(checks.IPV4_TARGETS))
        self.assertEqual(checks.targets_for(6), list(checks.IPV6_TARGETS))
        self.assertEqual(len(checks.IPV4_TARGETS), 6)
        self.assertEqual(len(checks.IPV6_TARGETS), 6)

    def test_targets_for_custom_filters_by_family(self):
        self.assertEqual(checks.targets_for(4, ["::1", "1.1.1.1"]), ["1.1.1.1"])
        self.assertEqual(checks.targets_for(6, ["::1", "1.1.1.1"]), ["::1"])

    def test_build_ping_states(self):
        targets = [
            {"host": "1.1.1.1", "ok": True, "elapsed_seconds": 0.1, "error_kind": None},
            {"host": "1.0.0.1", "ok": False, "elapsed_seconds": 0.2, "error_kind": "timeout"},
        ]
        mixed = checks._build_ping(4, targets)
        self.assertEqual(mixed.state, "mixed")
        self.assertEqual((mixed.ok, mixed.total), (1, 2))

        failed = checks._build_ping(
            4, [{"host": "1.1.1.1", "ok": False, "elapsed_seconds": 0.1, "error_kind": "timeout"}]
        )
        self.assertEqual(failed.state, "all_failed")

        missing = checks._build_ping(
            4,
            [{"host": "1.1.1.1", "ok": False, "elapsed_seconds": 0.1, "error_kind": "tool_missing"}],
        )
        self.assertEqual(missing.state, "unavailable")

        self.assertEqual(checks._build_ping(4, []).state, "unavailable")


if __name__ == "__main__":
    unittest.main()
