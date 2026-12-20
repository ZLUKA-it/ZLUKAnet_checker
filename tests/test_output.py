import io
import json
import os
import re
import unittest
from unittest import mock

from netcheck import __version__, i18n, output
from netcheck.models import (
    DnsInfo,
    FamilyPing,
    HttpEndpointResult,
    HttpFamilyResult,
    IpDetails,
    LocalInfo,
    ProviderAttempt,
    Report,
    SCHEMA_VERSION,
    StunResult,
)


def _endpoint(name="cloudflare", ok=True, error_kind=None, via_proxy=False, detail=None):
    return HttpEndpointResult(
        name=name,
        url="https://example.invalid/" + name,
        ok=ok,
        status=204 if ok else None,
        elapsed=0.123,
        dns_seconds=0.01,
        connect_seconds=0.02,
        tls_seconds=0.03,
        http_seconds=0.04,
        error_kind=None if ok else error_kind,
        error_detail=detail,
        via_proxy=via_proxy,
    )


def _report(proxy_active=False):
    report = Report(families=(4, 6), elapsed=1.25, verdict="online", internet=True)
    report.proxy = (
        {
            "active": True,
            "url": "http://proxy.local:3128",
            "source": "env",
            "disabled_by_flag": False,
        }
        if proxy_active
        else {"active": False, "url": None, "source": "none", "disabled_by_flag": False}
    )
    report.ipv4 = IpDetails(
        family=4,
        ip="203.0.113.5",
        asn="AS12345",
        organization="Example LLC",
        isp="ExampleISP",
        country="RU",
        country_name="Russia",
        continent="Europe",
        region="Moscow",
        city="Moscow",
        timezone="Europe/Moscow",
        postal="101000",
        coordinates="55.7500,37.6100",
        source="ipinfo.io",
        via_proxy=proxy_active,
        attempts=[
            ProviderAttempt("ipinfo.io", True, 0.05, via_proxy=proxy_active),
            ProviderAttempt("ipwho.is", False, 0.2, "timeout"),
        ],
    )
    report.ipv6 = IpDetails(
        family=6,
        ip="2001:db8::1",
        city="Moscow",
        source="ipwho.is",
        via_proxy=proxy_active,
    )
    report.stun = {
        4: StunResult(
            family=4,
            ok=True,
            external_ip="203.0.113.5",
            external_port=54321,
            server="stun.l.google.com:19302",
            elapsed=0.1,
        ),
        6: StunResult(family=6, ok=False, elapsed=0.2, error_kind="timeout"),
    }
    report.local = LocalInfo(
        primary="Ethernet",
        interfaces=[
            {
                "name": "Ethernet",
                "up": True,
                "mtu": 1500,
                "ipv4": [{"address": "192.168.1.10", "prefix": 24}],
                "ipv6": [
                    {"address": "2001:db8::10", "prefix": 64, "link_local": False},
                    {"address": "fe80::10", "prefix": 64, "link_local": True},
                ],
                "gateways": ["192.168.1.1"],
            },
            {
                "name": "Wi-Fi",
                "up": True,
                "mtu": 1400,
                "ipv4": [{"address": "10.0.0.2", "prefix": 24}],
                "ipv6": [],
                "gateways": ["10.0.0.1"],
            },
        ],
        dns_servers=["192.168.1.1", "8.8.8.8"],
    )
    report.dns = DnsInfo(
        servers=[
            {
                "address": "192.168.1.1",
                "family": 4,
                "query": {"ok": True, "elapsed_seconds": 0.01, "error_kind": None},
            },
            {
                "address": "8.8.8.8",
                "family": 4,
                "query": {"ok": False, "elapsed_seconds": 2.0, "error_kind": "timeout"},
            },
        ],
        checks=[
            {
                "name": "example.com",
                "type": "A",
                "ok": True,
                "addresses": ["93.184.216.34"],
                "elapsed_seconds": 0.02,
                "error_kind": None,
            },
            {
                "name": "example.com",
                "type": "AAAA",
                "ok": False,
                "addresses": [],
                "elapsed_seconds": 0.03,
                "error_kind": "dns_no_address",
            },
        ],
        system_ok=True,
    )
    report.http = {
        4: HttpFamilyResult(
            family=4,
            ok=True,
            state="ok",
            ok_count=4,
            total=4,
            via_proxy=proxy_active,
            endpoints=[
                _endpoint("cloudflare-ip", via_proxy=proxy_active),
                _endpoint("cloudflare", via_proxy=proxy_active),
                _endpoint("google", via_proxy=proxy_active),
                _endpoint("apple", via_proxy=proxy_active),
            ],
        ),
        6: HttpFamilyResult(
            family=6,
            ok=True,
            state="partial",
            ok_count=3,
            total=4,
            endpoints=[
                _endpoint("cloudflare"),
                _endpoint("cloudflare-ip"),
                _endpoint("google"),
                _endpoint("apple", ok=False, error_kind="tls_error", detail="TLS error: wrong"),
            ],
        ),
    }
    report.ping = {
        4: FamilyPing(
            family=4,
            ok=6,
            total=6,
            state="ok",
            targets=[{"host": "1.1.1.1", "ok": True, "elapsed_seconds": 0.01, "error_kind": None}],
        ),
        6: FamilyPing(family=6, ok=0, total=6, state="all_failed"),
    }
    return report


def _empty_report():
    report = Report(families=(4,), elapsed=0.1, verdict="offline", internet=False)
    report.proxy = {"active": False, "url": None, "source": "none", "disabled_by_flag": False}
    return report


class JsonTests(unittest.TestCase):
    def tearDown(self):
        i18n.set_language("ru")

    def test_root_schema_and_keys(self):
        payload = output.report_to_dict(_report())
        self.assertEqual(payload["schema"], SCHEMA_VERSION)
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(
            list(payload),
            [
                "schema",
                "version",
                "os",
                "elapsed_seconds",
                "families",
                "verdict",
                "internet",
                "issues",
                "proxy",
                "ipv4",
                "ipv6",
                "stun",
                "local",
                "dns",
                "http",
                "ping",
                "interface",
                "url_checks",
                "extra_ping",
            ],
        )
        self.assertEqual(payload["stun"]["4"]["external_ip"], "203.0.113.5")
        self.assertTrue(payload["http"]["4"]["ok"])
        self.assertEqual(payload["http"]["6"]["state"], "partial")
        self.assertEqual(payload["http"]["4"]["endpoints"][0]["stages"]["dns_seconds"], 0.01)
        self.assertEqual(payload["ping"]["4"]["state"], "ok")
        self.assertEqual(payload["ping"]["4"]["targets"][0]["host"], "1.1.1.1")
        self.assertEqual(payload["dns"]["system"]["ok"], True)
        self.assertNotIn("dns_servers", payload["local"])
        self.assertEqual(payload["local"]["primary"], "Ethernet")

    def test_disabled_sections_are_present(self):
        payload = output.report_to_dict(_empty_report())
        self.assertEqual(payload["stun"], {})
        self.assertIsNone(payload["local"])
        self.assertIsNone(payload["dns"])
        self.assertEqual(payload["http"], {})
        self.assertEqual(payload["ping"], {})
        self.assertIsNone(payload["ipv4"])
        self.assertIsNone(payload["ipv6"])

    def test_show_geo_false_hides_ip_details(self):
        report = _report()
        payload = output.report_to_dict(report, show_geo=False)
        self.assertIsNone(payload["ipv4"])
        self.assertIsNone(payload["ipv6"])
        self.assertTrue(payload["http"]["4"]["ok"])

    def test_json_is_identical_for_both_languages(self):
        report = _report(proxy_active=True)
        i18n.set_language("ru")
        ru_buffer = io.StringIO()
        output.render_json(report, stream=ru_buffer)
        i18n.set_language("en")
        en_buffer = io.StringIO()
        output.render_json(report, stream=en_buffer)
        self.assertEqual(ru_buffer.getvalue(), en_buffer.getvalue())
        payload = json.loads(ru_buffer.getvalue())
        self.assertNotIn("\u0438\u0441\u0442\u043e\u0447\u043d\u0438\u043a", ru_buffer.getvalue())
        self.assertEqual(payload["ipv4"]["source"], "ipinfo.io")

    def test_proxy_section_in_json(self):
        report = _report(proxy_active=True)
        payload = output.report_to_dict(report)
        self.assertTrue(payload["proxy"]["active"])
        self.assertEqual(payload["proxy"]["url"], "http://proxy.local:3128")
        self.assertEqual(payload["proxy"]["source"], "env")
        self.assertFalse(payload["proxy"]["disabled_by_flag"])
        self.assertTrue(payload["ipv4"]["via_proxy"])
        self.assertTrue(payload["http"]["4"]["via_proxy"])
        self.assertTrue(payload["http"]["4"]["endpoints"][0]["via_proxy"])

    def test_render_json_writes_newline(self):
        buffer = io.StringIO()
        output.render_json(_report(), stream=buffer)
        text = buffer.getvalue()
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(json.loads(text)["verdict"], "online")


class TextTests(unittest.TestCase):
    def tearDown(self):
        i18n.set_language("ru")

    def _render(self, report, language="ru", show_geo=True, verbose=False):
        i18n.set_language(language)
        buffer = io.StringIO()
        output.render_text(report, show_geo=show_geo, verbose=verbose, stream=buffer)
        return buffer.getvalue()

    def test_russian_output_sections(self):
        text = self._render(_report())
        self.assertIn("ZLUKA NetChecker %s" % __version__, text)
        self.assertIn("IPv4: 203.0.113.5", text)
        self.assertIn("ASN: AS12345", text)
        self.assertIn("\u041b\u043e\u043a\u0430\u043b\u044c\u043d\u0430\u044f \u0441\u0435\u0442\u044c:", text)
        self.assertIn("DNS:", text)
        self.assertIn("\u0412\u043d\u0435\u0448\u043d\u0438\u0435 \u0430\u0434\u0440\u0435\u0441\u0430:", text)
        self.assertIn("HTTPS:", text)
        self.assertIn("ICMP:", text)
        self.assertIn("IPv4: \u0434\u043e\u0441\u0442\u0443\u043f\u0435\u043d (4/4)", text)

    def test_english_output_sections(self):
        text = self._render(_report(), language="en")
        self.assertIn("IPv4: 203.0.113.5", text)
        self.assertIn("Local network:", text)
        self.assertIn("DNS:", text)
        self.assertIn("External addresses:", text)
        self.assertIn("HTTPS:", text)
        self.assertIn("ICMP:", text)
        self.assertIn("IPv4: available (4/4)", text)
        self.assertIn("Internet: available", text)
        self.assertNotIn("\u0418\u043d\u0442\u0435\u0440\u043d\u0435\u0442", text)
        self.assertNotIn("\u041b\u043e\u043a\u0430\u043b\u044c\u043d\u0430\u044f", text)

    def test_proxy_line_and_marks(self):
        text = self._render(_report(proxy_active=True))
        self.assertIn("Proxy:", self._render(_report(proxy_active=True), language="en"))
        self.assertIn("\u041f\u0440\u043e\u043a\u0441\u0438: http://proxy.local:3128", text)
        self.assertIn("IPv4: 203.0.113.5 (\u0447\u0435\u0440\u0435\u0437 \u043f\u0440\u043e\u043a\u0441\u0438)", text)
        self.assertIn("IPv4: \u0434\u043e\u0441\u0442\u0443\u043f\u0435\u043d (4/4) (\u0447\u0435\u0440\u0435\u0437 \u043f\u0440\u043e\u043a\u0441\u0438)", text)

    def test_proxy_line_hidden_when_inactive(self):
        text = self._render(_report(proxy_active=False))
        self.assertNotIn("\u041f\u0440\u043e\u043a\u0441\u0438:", text)
        self.assertNotIn("\u0447\u0435\u0440\u0435\u0437 \u043f\u0440\u043e\u043a\u0441\u0438", text)

    def test_source_label_shown_for_fallback(self):
        text = self._render(_report())
        ipv6_block = text.split("IPv6: 2001:db8::1", 1)[1]
        self.assertIn("\u0438\u0441\u0442\u043e\u0447\u043d\u0438\u043a: ipwho.is", ipv6_block)
        ipv4_block = text.split("IPv4: 203.0.113.5", 1)[1].split("IPv6:", 1)[0]
        self.assertNotIn("\u0438\u0441\u0442\u043e\u0447\u043d\u0438\u043a", ipv4_block)

    def test_verbose_shows_source_for_primary(self):
        text = self._render(_report(), verbose=True)
        ipv4_block = text.split("IPv4: 203.0.113.5", 1)[1].split("IPv6:", 1)[0]
        self.assertIn("\u0438\u0441\u0442\u043e\u0447\u043d\u0438\u043a: ipinfo.io", ipv4_block)
        self.assertIn("Wi-Fi:", text)
        self.assertIn("example.invalid/apple", text)
        self.assertIn("TLS error: wrong", text)

    def test_partial_https_lists_failed_service(self):
        text = self._render(_report())
        self.assertIn(
            "\u043d\u0435 \u043e\u0442\u0432\u0435\u0442\u0438\u043b \u0441\u0435\u0440\u0432\u0438\u0441: Apple",
            text,
        )
        self.assertIn("\u043e\u0448\u0438\u0431\u043a\u0430 TLS", text)

    def test_ping_states(self):
        text = self._render(_report())
        self.assertIn("IPv4: 6/6", text)
        self.assertIn("IPv6: 0/6", text)
        self.assertIn("\u043d\u0430 \u0438\u0442\u043e\u0433 \u043d\u0435 \u0432\u043b\u0438\u044f\u0435\u0442", text)

    def test_stun_failed_note(self):
        report = _report()
        for result in report.stun.values():
            result.ok = False
        text = self._render(report)
        self.assertIn("STUN \u043d\u0435 \u043e\u0442\u0432\u0435\u0442\u0438\u043b", text)

    def test_notes_are_rendered_from_issues(self):
        report = _report()
        report.issues = ["http_service_failed", "icmp_unavailable", "ipv6_unavailable"]
        text = self._render(report)
        self.assertIn("\u041f\u0440\u0438\u043c\u0435\u0447\u0430\u043d\u0438\u0435", text)
        self.assertIn("HTTPS-\u0441\u0435\u0440\u0432\u0438\u0441\u043e\u0432", text)

    def test_disabled_sections_are_omitted(self):
        text = self._render(_empty_report())
        self.assertNotIn("Local network", text)
        self.assertNotIn("DNS:", text)
        self.assertNotIn("HTTPS:", text)
        self.assertNotIn("ICMP:", text)
        self.assertIn("\u0418\u043d\u0442\u0435\u0440\u043d\u0435\u0442: \u043d\u0435\u0434\u043e\u0441\u0442\u0443\u043f\u0435\u043d", text)

    def test_restricted_and_offline_texts(self):
        report = _report()
        report.verdict = "restricted"
        report.http[4] = HttpFamilyResult(
            family=4,
            ok=False,
            state="tls_intercepted",
            ok_count=0,
            total=4,
            endpoints=[_endpoint("cloudflare", ok=False, error_kind="tls_error")],
        )
        text = self._render(report, language="en")
        self.assertIn("Internet: restricted", text)
        self.assertIn("TLS is intercepted", text)

    def test_time_unknown_text(self):
        report = _empty_report()
        report.verdict = "unknown"
        report.internet = None
        text = self._render(report, language="en")
        self.assertIn("Internet: not checked", text)

    def test_stun_only_and_no_connection_public_lines(self):
        report = Report(families=(4, 6), elapsed=0.5, verdict="online", internet=True)
        report.proxy = {"active": False, "url": None, "source": "none", "disabled_by_flag": False}
        report.http[4] = HttpFamilyResult(family=4, ok=True, state="ok", ok_count=4, total=4)
        report.http[6] = HttpFamilyResult(
            family=6, ok=False, state="none", ok_count=0, total=4, endpoints=[]
        )
        report.stun = {
            4: StunResult(family=4, ok=True, external_ip="203.0.113.5", external_port=1234),
            6: StunResult(family=6, ok=False, error_kind="timeout"),
        }
        text = self._render(report, language="en")
        self.assertIn("IPv4: 203.0.113.5 (STUN, geo data not received)", text)
        self.assertIn("IPv6: no connection", text)

    def test_local_addresses_are_split_into_aligned_rows(self):
        report = _report()
        report.local.interfaces[0]["ipv6"] = [
            {"address": "fe80::10", "prefix": 64, "link_local": True},
            {"address": "2001:db8::10", "prefix": 64, "link_local": False},
            {"address": "2001:db8::11", "prefix": 128, "link_local": False},
        ]
        report.local.interfaces[0]["gateways"] = ["fe80::1", "192.168.1.1"]
        text = self._render(report)
        local_block = text.split("\u041b\u043e\u043a\u0430\u043b\u044c\u043d\u0430\u044f \u0441\u0435\u0442\u044c:", 1)[1]
        local_block = local_block.split("DNS:", 1)[0]
        self.assertIn("  IPv6 link-local:  fe80::10/64", local_block)
        v6_lines = [line for line in local_block.splitlines() if "2001:db8::" in line]
        self.assertEqual(len(v6_lines), 2)
        self.assertEqual(v6_lines[0].index("2001:db8::10/64"), v6_lines[1].index("2001:db8::11/128"))
        self.assertNotIn(", 2001:db8::11", local_block)
        gateway_lines = [
            line
            for line in local_block.splitlines()
            if line.strip().endswith(("fe80::1", "192.168.1.1"))
        ]
        self.assertEqual(len(gateway_lines), 2)
        self.assertEqual(gateway_lines[0].index("fe80::1"), gateway_lines[1].index("192.168.1.1"))

    def test_dns_servers_and_records_are_split_into_aligned_rows(self):
        report = _report()
        report.dns.servers = [
            {
                "address": "2a11:6c7:1105:f300::1",
                "family": 6,
                "query": {"ok": True, "elapsed_seconds": 0.063, "error_kind": None},
            },
            {
                "address": "192.168.1.1",
                "family": 4,
                "query": {"ok": True, "elapsed_seconds": 0.085, "error_kind": None},
            },
            {
                "address": "fec0:0:0:ffff::1",
                "family": 6,
                "query": {"ok": False, "elapsed_seconds": 2.0, "error_kind": "timeout"},
            },
        ]
        report.dns.checks = [
            {
                "name": "example.com",
                "type": "A",
                "ok": True,
                "addresses": ["8.47.69.0", "8.6.112.0"],
                "elapsed_seconds": 0.725,
                "error_kind": None,
            },
            {
                "name": "example.com",
                "type": "AAAA",
                "ok": True,
                "addresses": ["2a06:98c1:3123:8000::", "2a06:98c1:3122:8000::"],
                "elapsed_seconds": 0.825,
                "error_kind": None,
            },
        ]
        text = self._render(report)
        dns_block = text.split("DNS:", 1)[1].split("\u0412\u043d\u0435\u0448\u043d\u0438\u0435 \u0430\u0434\u0440\u0435\u0441\u0430:", 1)[0]
        server_lines = [
            line
            for line in dns_block.splitlines()
            if any(address in line for address in ("2a11:6c7:1105:f300::1", "192.168.1.1", "fec0:0:0:ffff::1"))
        ]
        self.assertEqual(len(server_lines), 3)
        self.assertIn("\u043e\u0442\u0432\u0435\u0447\u0430\u0435\u0442, 63 ms", server_lines[0])
        self.assertIn("\u043e\u0442\u0432\u0435\u0447\u0430\u0435\u0442, 85 ms", server_lines[1])
        self.assertIn("\u043d\u0435 \u043e\u0442\u0432\u0435\u0447\u0430\u0435\u0442: \u0442\u0430\u0439\u043c\u0430\u0443\u0442", server_lines[2])
        status_positions = [
            line.index("\u043d\u0435 \u043e\u0442\u0432\u0435\u0447\u0430\u0435\u0442")
            if "\u043d\u0435 \u043e\u0442\u0432\u0435\u0447\u0430\u0435\u0442" in line
            else line.index("\u043e\u0442\u0432\u0435\u0447\u0430\u0435\u0442")
            for line in server_lines
        ]
        self.assertEqual(len(set(status_positions)), 1)
        record_lines = [line for line in dns_block.splitlines() if line.strip().startswith("example.com")]
        self.assertEqual(len(record_lines), 2)
        self.assertEqual(
            re.split(r"\s{2,}", record_lines[0].strip()),
            ["example.com", "A", "8.47.69.0, 8.6.112.0", "725 ms"],
        )
        self.assertEqual(
            re.split(r"\s{2,}", record_lines[1].strip()),
            ["example.com", "AAAA", "2a06:98c1:3123:8000::, 2a06:98c1:3122:8000::", "825 ms"],
        )


class MarkdownAndInterfaceTests(unittest.TestCase):
    def tearDown(self):
        i18n.set_language("ru")

    def test_markdown_report(self):
        report = _report()
        report.interface = {"name": "Ethernet", "index": 7}
        report.url_checks = [
            HttpEndpointResult(
                name="custom-url",
                url="https://example.com",
                ok=True,
                family=4,
                status=200,
                elapsed=0.1,
            )
        ]
        report.extra_ping = [
            {
                "host": "1.1.1.1",
                "family": 4,
                "ok": True,
                "elapsed_seconds": 0.05,
                "error_kind": None,
            }
        ]
        stream = io.StringIO()
        output.render_markdown(report, stream=stream)
        text = stream.getvalue()
        self.assertTrue(text.startswith("# ZLUKA NetChecker %s" % __version__))
        self.assertIn("Интерфейс: Ethernet (индекс 7)", text)
        self.assertIn("## HTTPS", text)
        self.assertIn("## Проверка URL", text)
        self.assertIn("https://example.com", text)
        self.assertIn("## Дополнительный ping", text)
        self.assertIn("1.1.1.1", text)
        self.assertIn("**Интернет: доступен", text)

    def test_text_extra_sections(self):
        report = _report()
        report.url_checks = [
            HttpEndpointResult(
                name="custom-url",
                url="https://example.com",
                ok=False,
                family=6,
                error_kind="tls_cert",
                error_detail="certificate verify failed",
                elapsed=0.1,
            )
        ]
        report.extra_ping = [
            {
                "host": "example.com",
                "family": 6,
                "ok": False,
                "elapsed_seconds": 0.0,
                "error_kind": "timeout",
            }
        ]
        stream = io.StringIO()
        output.render_text(report, stream=stream)
        text = stream.getvalue()
        self.assertIn("Проверка URL:", text)
        self.assertIn("ошибка сертификата TLS", text)
        self.assertIn("Дополнительный ping:", text)
        self.assertIn("example.com", text)

    def test_public_families_separated_by_blank_line(self):
        report = _report()
        stream = io.StringIO()
        output.render_text(report, stream=stream)
        text = stream.getvalue()
        self.assertIn("\n\nIPv6:", text)
        ipv4_pos = text.index("IPv4:")
        ipv6_pos = text.index("IPv6:")
        self.assertIn("\n\n", text[ipv4_pos:ipv6_pos])

    def test_dns_custom_servers_rendered(self):
        report = _report()
        report.dns = DnsInfo(
            servers=[],
            checks=[],
            system_ok=True,
            custom_servers=[
                {
                    "address": "1.1.1.1",
                    "family": 4,
                    "query": {"ok": True, "elapsed_seconds": 0.02, "error_kind": None},
                }
            ],
        )
        stream = io.StringIO()
        output.render_text(report, stream=stream)
        text = stream.getvalue()
        self.assertIn("указанные серверы:", text)
        self.assertIn("1.1.1.1", text)

    def test_terminal_width_wrapping(self):
        info = LocalInfo(
            primary="Ethernet",
            interfaces=[
                {
                    "name": "Ethernet",
                    "index": 21,
                    "mtu": 1500,
                    "ipv4": [{"address": "192.168.1.104", "prefix": 24}],
                    "ipv6": [
                        {
                            "address": "2a11:6c7:1105:f300:75a3:b728:930a:ca0f",
                            "prefix": 128,
                            "link_local": False,
                        }
                    ],
                    "gateways": ["192.168.1.1"],
                }
            ],
            dns_servers=[],
        )
        stream = io.StringIO()
        stream.isatty = lambda: True
        with mock.patch.object(
            output.shutil, "get_terminal_size", return_value=os.terminal_size((40, 20))
        ):
            output.render_interfaces_text(info, stream=stream)
        lines = stream.getvalue().splitlines()
        self.assertTrue(lines)
        self.assertLessEqual(max(len(line) for line in lines), 40)
        self.assertIn("930a:ca0f/128", stream.getvalue())

    def test_all_interfaces_table_has_id(self):
        summaries = [
            {
                "name": "Ethernet",
                "index": 7,
                "dns_servers": ["192.0.2.53"],
                "families": {
                    "4": {
                        "local_address": "192.0.2.10",
                        "gateways": ["192.0.2.1"],
                        "dns_servers": ["192.0.2.53"],
                        "public_ip": "203.0.113.1",
                        "http_ok": 4,
                        "http_total": 4,
                        "ping_ok": 6,
                        "ping_total": 6,
                        "status": "online",
                    }
                },
            }
        ]
        stream = io.StringIO()
        output.render_all_interfaces_text(summaries, stream=stream)
        text = stream.getvalue()
        self.assertIn("ID", text)
        self.assertIn("Ethernet", text)
        self.assertIn("7", text)
        self.assertIn("192.0.2.1", text)
        self.assertIn("192.0.2.53", text)
        self.assertIn("доступен", text)

    def test_interfaces_text_and_json(self):
        info = LocalInfo(
            primary="Ethernet",
            interfaces=[
                {
                    "name": "Ethernet",
                    "index": 7,
                    "mtu": 1500,
                    "ipv4": [{"address": "192.0.2.10", "prefix": 24}],
                    "ipv6": [],
                    "gateways": ["192.0.2.1"],
                }
            ],
            dns_servers=[],
        )
        stream = io.StringIO()
        output.render_interfaces_text(info, stream=stream)
        self.assertIn("Ethernet", stream.getvalue())
        self.assertIn("основной", stream.getvalue())
        stream = io.StringIO()
        output.render_interfaces_json(info, stream=stream)
        payload = json.loads(stream.getvalue())
        self.assertEqual(payload["primary"], "Ethernet")
        self.assertEqual(payload["interfaces"][0]["index"], 7)


if __name__ == "__main__":
    unittest.main()
