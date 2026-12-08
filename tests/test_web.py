import unittest

from netcheck.web import ip_family, split_org


class SplitOrgTests(unittest.TestCase):
    def test_asn_and_name(self):
        self.assertEqual(split_org("AS30058 FDCservers.net"), ("AS30058", "FDCservers.net"))

    def test_asn_only(self):
        self.assertEqual(split_org("AS210735"), ("AS210735", None))

    def test_name_only(self):
        self.assertEqual(split_org("Some Network"), (None, "Some Network"))

    def test_empty(self):
        self.assertEqual(split_org(""), (None, None))
        self.assertEqual(split_org(None), (None, None))

    def test_lowercase_asn(self):
        self.assertEqual(split_org("as15169 Google LLC"), ("AS15169", "Google LLC"))


class IpFamilyTests(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(ip_family("198.51.100.7"), 4)

    def test_ipv6(self):
        self.assertEqual(ip_family("2a11:6c7:1105:f300::1"), 6)


if __name__ == "__main__":
    unittest.main()
