import io
import json
import unittest
from unittest import mock

from netcheck import localinfo, platforms


class ParsingHelperTests(unittest.TestCase):
    def test_hex_ipv4(self):
        self.assertEqual(localinfo._hex_ipv4("0101A8C0"), "192.168.1.1")
        self.assertEqual(localinfo._hex_ipv4("00000000"), "0.0.0.0")
        self.assertIsNone(localinfo._hex_ipv4("zzzz"))
        self.assertIsNone(localinfo._hex_ipv4(""))

    def test_parse_ip(self):
        self.assertIsNotNone(localinfo._parse_ip("192.168.1.1"))
        self.assertIsNotNone(localinfo._parse_ip("2001:db8::1"))
        self.assertIsNone(localinfo._parse_ip("not-an-ip"))
        self.assertEqual(str(localinfo._parse_ip("192.168.1.1%eth0")), "192.168.1.1")
        self.assertEqual(str(localinfo._parse_ip("fe80::1%en0")), "fe80::1")

    def test_linux_interfaces_from_ip_json(self):
        payload = [
            {
                "ifname": "lo",
                "flags": ["LOOPBACK", "UP"],
                "mtu": 65536,
                "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}],
            },
            {
                "ifname": "eth0",
                "flags": ["BROADCAST", "UP"],
                "mtu": 1500,
                "addr_info": [
                    {"family": "inet", "local": "192.168.1.10", "prefixlen": 24},
                    {"family": "inet6", "local": "2001:db8::10", "prefixlen": 64},
                    {"family": "inet6", "local": "fe80::10", "prefixlen": 64},
                ],
            },
            {
                "ifname": "wlan0",
                "flags": ["UP"],
                "mtu": 1400,
                "addr_info": [],
            },
        ]
        with mock.patch.object(localinfo, "_run", return_value=json.dumps(payload)):
            interfaces = localinfo._linux_interfaces_ip()
        self.assertEqual([item["name"] for item in interfaces], ["eth0", "wlan0"])
        eth0 = interfaces[0]
        self.assertTrue(eth0["up"])
        self.assertEqual(eth0["mtu"], 1500)
        self.assertEqual(eth0["ipv4"], [{"address": "192.168.1.10", "prefix": 24}])
        self.assertEqual(len(eth0["ipv6"]), 2)
        by_address = {item["address"]: item for item in eth0["ipv6"]}
        self.assertFalse(by_address["2001:db8::10"]["link_local"])
        self.assertTrue(by_address["fe80::10"]["link_local"])

    def test_linux_interfaces_bad_output(self):
        with mock.patch.object(localinfo, "_run", return_value="not json"):
            self.assertIsNone(localinfo._linux_interfaces_ip())
        with mock.patch.object(localinfo, "_run", return_value=None):
            self.assertIsNone(localinfo._linux_interfaces_ip())
        with mock.patch.object(localinfo, "_run", return_value='{"a": 1}'):
            self.assertIsNone(localinfo._linux_interfaces_ip())

    def test_linux_routes_parsed(self):
        route = (
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
            "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n"
            "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n"
        )
        ipv6_route = (
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
            "fe800000000000000000000000000001 00000400 00000000 00000000 00000003 eth0\n"
        )
        interfaces = [{"name": "eth0", "up": True, "mtu": 1500, "ipv4": [], "ipv6": [], "gateways": []}]

        def fake_open(path, *args, **kwargs):
            if path == "/proc/net/route":
                return io.StringIO(route)
            if path == "/proc/net/ipv6_route":
                return io.StringIO(ipv6_route)
            raise OSError(path)

        with mock.patch("builtins.open", side_effect=fake_open):
            primary = localinfo._linux_routes(interfaces)
        self.assertEqual(primary, "eth0")
        self.assertIn("192.168.1.1", interfaces[0]["gateways"])
        self.assertIn("fe80::1", interfaces[0]["gateways"])

    def test_macos_interfaces_fixture(self):
        fixture = (
            "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
            "\tinet 127.0.0.1 netmask 0xff000000\n"
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tether aa:bb:cc:dd:ee:ff\n"
            "\tinet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255\n"
            "\tinet6 2001:db8::10 prefixlen 64 secured scopeid 0x6\n"
            "\tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0x6\n"
            "utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
        )
        with mock.patch.object(localinfo, "_run", return_value=fixture):
            interfaces = localinfo._macos_interfaces()
        self.assertEqual([item["name"] for item in interfaces], ["en0", "utun0"])
        en0 = interfaces[0]
        self.assertEqual(en0["mtu"], 1500)
        self.assertEqual(en0["ipv4"], [{"address": "192.168.1.10", "prefix": 24}])
        by_address = {item["address"]: item for item in en0["ipv6"]}
        self.assertEqual(by_address["2001:db8::10"]["prefix"], 64)
        self.assertFalse(by_address["2001:db8::10"]["link_local"])
        self.assertTrue(by_address["fe80::1"]["link_local"])

    def test_macos_routes_fixture(self):
        fixture = (
            "Routing tables\n"
            "Internet:\n"
            "Destination        Gateway            Flags        Netif Expire\n"
            "default            192.168.1.1        UGSc           en0\n"
            "127                127.0.0.1          UCS            lo0\n"
            "Internet6:\n"
            "default            fe80::1%en0        UGc            en0\n"
        )
        interfaces = [
            {"name": "en0", "up": True, "mtu": 1500, "ipv4": [], "ipv6": [], "gateways": []},
            {"name": "utun0", "up": True, "mtu": 1380, "ipv4": [], "ipv6": [], "gateways": []},
        ]
        with mock.patch.object(localinfo, "_run", return_value=fixture):
            primary = localinfo._macos_routes(interfaces)
        self.assertEqual(primary, "en0")
        self.assertIn("192.168.1.1", interfaces[0]["gateways"])
        self.assertIn("fe80::1", interfaces[0]["gateways"])

    def test_collect_macos_scutil_dns(self):
        def fake_run(args, timeout=3.0):
            if args[0] == "ifconfig":
                return (
                    "en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n"
                    "\tinet 192.168.1.10 netmask 0xffffff00\n"
                )
            if args[0] == "netstat":
                return "default 192.168.1.1 UGSc en0\n"
            if args[0] == "scutil":
                return (
                    "resolver #1\n"
                    "  nameserver[0] : 192.168.1.1\n"
                    "  nameserver[1] : 2001:db8::53\n"
                    "  nameserver[2] : 192.168.1.1\n"
                )
            return None

        with mock.patch.object(localinfo, "_run", side_effect=fake_run):
            info = localinfo._collect_macos()
        self.assertIsNotNone(info)
        self.assertEqual(info.primary, "en0")
        self.assertEqual(info.dns_servers, ["192.168.1.1", "2001:db8::53"])
        self.assertEqual(info.interfaces[0]["gateways"], ["192.168.1.1"])

    def test_collect_linux_reads_resolv_conf(self):
        interfaces = [
            {
                "name": "eth0",
                "up": True,
                "mtu": 1500,
                "ipv4": [{"address": "192.168.1.10", "prefix": 24}],
                "ipv6": [],
                "gateways": [],
            }
        ]
        resolv = "nameserver 192.168.1.1\n# comment\nnameserver 2001:db8::53\nnameserver bad\n"

        def fake_open(path, *args, **kwargs):
            if path == "/etc/resolv.conf":
                return io.StringIO(resolv)
            raise OSError(path)

        with mock.patch.object(localinfo, "_linux_interfaces_ip", return_value=interfaces):
            with mock.patch.object(localinfo, "_linux_routes", return_value="eth0"):
                with mock.patch("builtins.open", side_effect=fake_open):
                    info = localinfo._collect_linux()
        self.assertIsNotNone(info)
        self.assertEqual(info.primary, "eth0")
        self.assertEqual(info.dns_servers, ["192.168.1.1", "2001:db8::53"])


class CollectDispatchTests(unittest.TestCase):
    def test_unknown_system_returns_none(self):
        with mock.patch.object(localinfo, "os_name", return_value="plan9"):
            self.assertIsNone(localinfo.collect_local())

    def test_errors_are_swallowed(self):
        with mock.patch.object(localinfo, "os_name", return_value=platforms.LINUX):
            with mock.patch.object(localinfo, "_collect_linux", side_effect=RuntimeError("boom")):
                self.assertIsNone(localinfo.collect_local())

    def test_dispatch_by_platform(self):
        expected = localinfo.LocalInfo(primary="eth0", interfaces=[])
        with mock.patch.object(localinfo, "os_name", return_value=platforms.TERMUX):
            with mock.patch.object(localinfo, "_collect_linux", return_value=expected) as collect:
                self.assertIs(localinfo.collect_local(), expected)
        collect.assert_called_once()

    def test_match_primary_prefers_gateway(self):
        interfaces = [
            {"name": "a", "up": True, "ipv4": [], "ipv6": [], "gateways": []},
            {
                "name": "b",
                "up": True,
                "ipv4": [{"address": "192.168.1.10", "prefix": 24}],
                "ipv6": [],
                "gateways": ["192.168.1.1"],
            },
        ]
        with mock.patch.object(localinfo, "_primary_from_sockets", return_value=None):
            self.assertEqual(localinfo._match_primary(interfaces), "b")


if __name__ == "__main__":
    unittest.main()
