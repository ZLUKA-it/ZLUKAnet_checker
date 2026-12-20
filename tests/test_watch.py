import copy
import unittest

from netcheck import i18n, watch
from netcheck.models import (
    DnsInfo,
    FamilyPing,
    HttpFamilyResult,
    IpDetails,
    LocalInfo,
    Report,
)


def _local(ip="192.0.2.10", dns=("192.0.2.53",), mtu=1500):
    return LocalInfo(
        primary="eth0",
        interfaces=[
            {
                "name": "eth0",
                "index": 1,
                "up": True,
                "mtu": mtu,
                "ipv4": [{"address": ip, "prefix": 24}],
                "ipv6": [],
                "gateways": ["192.0.2.1"],
            }
        ],
        dns_servers=list(dns),
    )


def _report(verdict="online"):
    report = Report(
        families=(4,),
        verdict=verdict,
        internet=True if verdict == "online" else False,
    )
    report.local = _local()
    return report


class WatchDiffTests(unittest.TestCase):
    def setUp(self):
        i18n.set_language("ru")

    def tearDown(self):
        i18n.set_language("ru")

    def test_no_changes(self):
        report = _report()
        self.assertEqual(watch.diff_reports(report, copy.deepcopy(report)), [])

    def test_internet_appeared_and_lost(self):
        offline = _report("offline")
        online = _report("online")
        appeared = watch.diff_reports(offline, online)
        self.assertIn("Появился интернет.", appeared)
        lost = watch.diff_reports(online, offline)
        self.assertIn("Пропал интернет.", lost)
        restricted = _report("restricted")
        self.assertIn("Интернет ограничен.", watch.diff_reports(online, restricted))

    def test_interface_changed_includes_parameters(self):
        previous = _report()
        current = _report()
        current.local = _local(ip="192.0.2.11", mtu=1400)
        events = watch.diff_reports(previous, current)
        self.assertEqual(len(events), 1)
        text = events[0]
        self.assertIn("Изменились настройки интерфейса eth0", text)
        self.assertIn("192.0.2.11", text)
        self.assertIn("1400", text)
        self.assertIn("192.0.2.53", text)
        self.assertIn("192.0.2.1", text)

    def test_interface_added_removed_and_primary_changed(self):
        previous = _report()
        current = _report()
        current.local.interfaces.append(
            {
                "name": "eth1",
                "index": 2,
                "up": True,
                "mtu": 1500,
                "ipv4": [{"address": "198.51.100.5", "prefix": 24}],
                "ipv6": [],
                "gateways": [],
            }
        )
        current.local.primary = "eth1"
        events = watch.diff_reports(previous, current)
        joined = "\n".join(events)
        self.assertIn("Появился интерфейс eth1", joined)
        self.assertIn("Основной интерфейс изменён: eth0 -> eth1", joined)
        removed = watch.diff_reports(current, previous)
        self.assertIn("Интерфейс eth1 пропал.", "\n".join(removed))

    def test_dns_settings_changed(self):
        previous = _report()
        current = _report()
        current.local = _local(dns=("1.1.1.1",))
        events = watch.diff_reports(previous, current)
        self.assertTrue(any("Изменились настройки DNS" in event for event in events))

    def test_public_ip_changed(self):
        previous = _report()
        previous.ipv4 = IpDetails(family=4, ip="203.0.113.1")
        current = _report()
        current.ipv4 = IpDetails(family=4, ip="203.0.113.2")
        events = watch.diff_reports(previous, current)
        self.assertIn(
            "Изменился публичный IPv4: 203.0.113.1 -> 203.0.113.2",
            events,
        )

    def test_https_and_icmp_changed(self):
        previous = _report()
        previous.http[4] = HttpFamilyResult(
            family=4, ok=True, state="ok", ok_count=4, total=4
        )
        previous.ping[4] = FamilyPing(family=4, ok=6, total=6, state="ok")
        current = _report()
        current.http[4] = HttpFamilyResult(
            family=4, ok=True, state="partial", ok_count=3, total=4
        )
        current.ping[4] = FamilyPing(family=4, ok=0, total=6, state="all_failed")
        joined = "\n".join(watch.diff_reports(previous, current))
        self.assertIn("Изменилось состояние HTTPS (IPv4)", joined)
        self.assertIn("Изменилось состояние ICMP (IPv4)", joined)

    def test_dns_server_availability_changed(self):
        previous = _report()
        previous.dns = DnsInfo(
            servers=[
                {
                    "address": "192.0.2.53",
                    "family": 4,
                    "query": {"ok": True, "elapsed_seconds": 0.01, "error_kind": None},
                }
            ],
            checks=[],
            system_ok=True,
        )
        current = _report()
        current.dns = DnsInfo(
            servers=[
                {
                    "address": "192.0.2.53",
                    "family": 4,
                    "query": {"ok": False, "elapsed_seconds": 2.0, "error_kind": "timeout"},
                }
            ],
            checks=[],
            system_ok=False,
        )
        events = watch.diff_reports(previous, current)
        self.assertIn("DNS перестал работать.", events)
        self.assertTrue(
            any(
                "DNS-сервер 192.0.2.53: отвечает -> не отвечает" == event
                for event in events
            )
        )


if __name__ == "__main__":
    unittest.main()
