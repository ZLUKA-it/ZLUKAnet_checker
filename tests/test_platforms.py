import unittest

from netcheck import platforms


class PingCommandTests(unittest.TestCase):
    def test_windows_ipv4(self):
        self.assertEqual(
            platforms.ping_command("1.1.1.1", 4, 3, system=platforms.WINDOWS),
            ["ping", "-4", "-n", "1", "-w", "3000", "1.1.1.1"],
        )

    def test_windows_ipv6(self):
        self.assertEqual(
            platforms.ping_command("2001:4860:4860::8888", 6, 2.5, system=platforms.WINDOWS),
            ["ping", "-6", "-n", "1", "-w", "2500", "2001:4860:4860::8888"],
        )

    def test_macos_ipv4_has_no_family_flag(self):
        self.assertEqual(
            platforms.ping_command("1.1.1.1", 4, 3, system=platforms.MACOS),
            ["ping", "-c", "1", "1.1.1.1"],
        )

    def test_macos_ipv6_uses_ping6(self):
        self.assertEqual(
            platforms.ping_command("::1", 6, 3, system=platforms.MACOS),
            ["ping6", "-c", "1", "::1"],
        )

    def test_linux_uses_seconds_for_wait(self):
        self.assertEqual(
            platforms.ping_command("1.1.1.1", 4, 3.2, system=platforms.LINUX),
            ["ping", "-4", "-c", "1", "-W", "4", "1.1.1.1"],
        )

    def test_termux_matches_linux(self):
        self.assertEqual(
            platforms.ping_command("1.1.1.1", 4, 3, system=platforms.TERMUX),
            platforms.ping_command("1.1.1.1", 4, 3, system=platforms.LINUX),
        )

    def test_windows_binding_uses_source_or_interface(self):
        self.assertEqual(
            platforms.ping_command(
                "1.1.1.1", 4, 3, system=platforms.WINDOWS, source="192.0.2.10"
            ),
            ["ping", "-4", "-n", "1", "-w", "3000", "-S", "192.0.2.10", "1.1.1.1"],
        )

    def test_linux_binding_uses_interface(self):
        self.assertEqual(
            platforms.ping_command(
                "1.1.1.1", 4, 3, system=platforms.LINUX, interface="eth0"
            ),
            ["ping", "-4", "-c", "1", "-W", "3", "-I", "eth0", "1.1.1.1"],
        )

    def test_macos_binding_uses_interface(self):
        self.assertEqual(
            platforms.ping_command(
                "::1", 6, 3, system=platforms.MACOS, interface="en0"
            ),
            ["ping6", "-c", "1", "-I", "en0", "::1"],
        )

    def test_invalid_family(self):
        with self.assertRaises(ValueError):
            platforms.ping_command("1.1.1.1", 5, 3)


if __name__ == "__main__":
    unittest.main()
