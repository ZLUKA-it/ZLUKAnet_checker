import unittest
from unittest import mock

from netcheck import proxy


class ResolveProxyTests(unittest.TestCase):
    def _resolve(self, proxies, env=None, bypass=False, scheme="https", host="example.com", use_proxy=True):
        with mock.patch.object(proxy.urllib.request, "getproxies", return_value=proxies):
            with mock.patch.object(
                proxy.urllib.request, "getproxies_environment", return_value=env or {}
            ):
                with mock.patch.object(proxy.urllib.request, "proxy_bypass", return_value=bypass):
                    return proxy.resolve_proxy(scheme, host, use_proxy=use_proxy)

    def test_no_proxy_configured(self):
        self.assertIsNone(self._resolve({}))

    def test_env_proxy(self):
        endpoint = self._resolve({"https": "http://proxy.local:3128"}, {"https": "http://proxy.local:3128"})
        self.assertEqual(endpoint.host, "proxy.local")
        self.assertEqual(endpoint.port, 3128)
        self.assertEqual(endpoint.url, "http://proxy.local:3128")
        self.assertEqual(endpoint.source, "env")

    def test_system_proxy(self):
        endpoint = self._resolve({"https": "http://proxy.local:3128"})
        self.assertEqual(endpoint.source, "system")

    def test_credentials_are_masked(self):
        endpoint = self._resolve(
            {"https": "http://user:secret@proxy.local:8080"},
            {"https": "http://user:secret@proxy.local:8080"},
        )
        self.assertNotIn("secret", endpoint.url)
        self.assertNotIn("user", endpoint.url)
        self.assertEqual(endpoint.url, "http://proxy.local:8080")
        self.assertTrue(endpoint.authorization.startswith("Basic "))
        self.assertIsNotNone(endpoint.authorization)

    def test_percent_encoded_credentials(self):
        endpoint = self._resolve(
            {"https": "http://us%40er:p%3Ass@proxy.local:8080"},
            {"https": "http://us%40er:p%3Ass@proxy.local:8080"},
        )
        self.assertNotIn("p%3Ass", endpoint.url)
        self.assertNotIn("us%40er", endpoint.url)

    def test_scheme_without_prefix(self):
        endpoint = self._resolve({"https": "proxy.local:8888"}, {"https": "proxy.local:8888"})
        self.assertEqual(endpoint.url, "http://proxy.local:8888")
        self.assertEqual(endpoint.port, 8888)

    def test_default_ports(self):
        self.assertEqual(
            self._resolve({"https": "http://a"}, {"https": "http://a"}).port, 80
        )
        self.assertEqual(
            self._resolve({"https": "https://a"}, {"https": "https://a"}).port, 443
        )

    def test_all_key_fallback(self):
        endpoint = self._resolve({"all": "http://proxy.local:9000"}, {"all": "http://proxy.local:9000"})
        self.assertEqual(endpoint.port, 9000)

    def test_no_proxy_bypass(self):
        self.assertIsNone(self._resolve({"https": "http://proxy.local:3128"}, bypass=True))

    def test_disabled_flag_ignores_proxy(self):
        self.assertIsNone(
            self._resolve({"https": "http://proxy.local:3128"}, {"https": "http://proxy.local:3128"}, use_proxy=False)
        )

    def test_invalid_url_is_ignored(self):
        self.assertIsNone(self._resolve({"https": "http://:bad"}, {"https": "http://:bad"}))

    def test_ipv6_proxy_host_is_bracketed(self):
        endpoint = self._resolve({"https": "http://[::1]:3128"}, {"https": "http://[::1]:3128"})
        self.assertEqual(endpoint.url, "http://[::1]:3128")
        self.assertEqual(endpoint.host, "::1")


class DescribeProxyTests(unittest.TestCase):
    def test_active_proxy(self):
        endpoint = proxy.ProxyEndpoint("proxy.local", 3128, None, "http://proxy.local:3128", "env")
        with mock.patch.object(proxy, "resolve_proxy", return_value=endpoint):
            info = proxy.describe_proxy(use_proxy=True)
        self.assertEqual(
            info,
            {
                "active": True,
                "url": "http://proxy.local:3128",
                "source": "env",
                "disabled_by_flag": False,
            },
        )

    def test_inactive_proxy(self):
        with mock.patch.object(proxy, "resolve_proxy", return_value=None):
            info = proxy.describe_proxy(use_proxy=True)
        self.assertEqual(
            info,
            {
                "active": False,
                "url": None,
                "source": "none",
                "disabled_by_flag": False,
            },
        )

    def test_disabled_by_flag(self):
        endpoint = proxy.ProxyEndpoint("proxy.local", 3128, None, "http://proxy.local:3128", "system")
        with mock.patch.object(proxy, "resolve_proxy", return_value=endpoint) as resolve:
            info = proxy.describe_proxy(use_proxy=False)
        resolve.assert_called_once_with("https", "example.com", use_proxy=True)
        self.assertEqual(
            info,
            {
                "active": False,
                "url": "http://proxy.local:3128",
                "source": "system",
                "disabled_by_flag": True,
            },
        )


if __name__ == "__main__":
    unittest.main()
