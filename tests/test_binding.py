import errno
import socket
import struct
import unittest
from unittest import mock

from netcheck import binding, platforms
from netcheck.models import LocalInfo


def _local():
    return LocalInfo(
        primary="Ethernet",
        interfaces=[
            {
                "name": "Ethernet",
                "index": 7,
                "up": True,
                "mtu": 1500,
                "ipv4": [{"address": "192.0.2.10", "prefix": 24}],
                "ipv6": [
                    {"address": "fe80::1", "prefix": 64, "link_local": True},
                    {"address": "2001:db8::10", "prefix": 64, "link_local": False},
                ],
                "gateways": ["192.0.2.1"],
            },
            {
                "name": "Wi-Fi",
                "index": 12,
                "up": True,
                "mtu": 1500,
                "ipv4": [{"address": "198.51.100.20", "prefix": 24}],
                "ipv6": [],
                "gateways": ["198.51.100.1"],
            },
        ],
        dns_servers=["192.0.2.53"],
    )


class _FakeSocket:
    def __init__(self):
        self.options = []
        self.bound = None

    def setsockopt(self, level, option, value):
        self.options.append((level, option, value))

    def bind(self, address):
        self.bound = address


class SelectionTests(unittest.TestCase):
    def test_select_by_name_index_and_address(self):
        local = _local()
        self.assertEqual(binding.select_interface(local, "Ethernet")["name"], "Ethernet")
        self.assertEqual(binding.select_interface(local, "wi-fi")["name"], "Wi-Fi")
        self.assertEqual(binding.select_interface(local, "12")["name"], "Wi-Fi")
        self.assertEqual(binding.select_interface(local, "198.51.100.20")["name"], "Wi-Fi")
        self.assertEqual(binding.select_interface(local, "2001:db8::10")["name"], "Ethernet")
        self.assertIsNone(binding.select_interface(local, "missing"))
        self.assertIsNone(binding.select_interface(None, "Ethernet"))

    def test_make_binding_prefers_global_ipv6(self):
        bind = binding.make_binding(_local().interfaces[0])
        self.assertEqual(bind.name, "Ethernet")
        self.assertEqual(bind.index, 7)
        self.assertEqual(bind.ipv4, "192.0.2.10")
        self.assertEqual(bind.ipv6, "2001:db8::10")
        self.assertEqual(bind.ipv6_scope, 0)

    def test_make_binding_link_local_scope(self):
        iface = {
            "name": "eth1",
            "index": 9,
            "ipv4": [],
            "ipv6": [{"address": "fe80::2", "prefix": 64, "link_local": True}],
        }
        bind = binding.make_binding(iface)
        self.assertEqual(bind.ipv6, "fe80::2")
        self.assertEqual(bind.ipv6_scope, 9)


class BindSocketTests(unittest.TestCase):
    def test_missing_family_raises(self):
        bind = binding.make_binding(_local().interfaces[1])
        sock = _FakeSocket()
        with self.assertRaises(OSError) as ctx:
            binding.bind_socket(sock, 6, bind)
        self.assertEqual(ctx.exception.errno, errno.EADDRNOTAVAIL)

    def test_windows_uses_unicast_interface(self):
        bind = binding.make_binding(_local().interfaces[0])
        with mock.patch.object(platforms, "os_name", return_value=platforms.WINDOWS):
            sock4 = _FakeSocket()
            binding.bind_socket(sock4, 4, bind)
            sock6 = _FakeSocket()
            binding.bind_socket(sock6, 6, bind)
        self.assertEqual(
            sock4.options,
            [(socket.IPPROTO_IP, 31, struct.pack("I", socket.htonl(7)))],
        )
        self.assertEqual(sock6.options, [(socket.IPPROTO_IPV6, 31, struct.pack("I", 7))])
        self.assertIsNone(sock4.bound)

    def test_other_system_binds_source_address(self):
        bind = binding.make_binding(_local().interfaces[0])
        with mock.patch.object(platforms, "os_name", return_value=platforms.MACOS):
            sock4 = _FakeSocket()
            binding.bind_socket(sock4, 4, bind)
            sock6 = _FakeSocket()
            binding.bind_socket(sock6, 6, bind)
        self.assertEqual(sock4.bound, ("192.0.2.10", 0))
        self.assertEqual(sock6.bound, ("2001:db8::10", 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
