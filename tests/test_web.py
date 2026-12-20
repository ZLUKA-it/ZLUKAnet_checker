import errno
import socket
import unittest
from unittest import mock

from netcheck import proxy, web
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


class DecodeTests(unittest.TestCase):
    def test_chunked_body(self):
        raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        self.assertEqual(web._decode_chunked(raw), b"hello world")

    def test_chunked_extensions_ignored(self):
        raw = b"4;ext=1\r\ntest\r\n0\r\n\r\n"
        self.assertEqual(web._decode_chunked(raw), b"test")

    def test_content_length_truncates(self):
        raw = b"abc\x00extra"
        self.assertEqual(web._decode_body(raw, "Content-Length: 3"), b"abc")

    def test_chunked_header_takes_priority(self):
        raw = b"3\r\nabc\r\n0\r\n\r\n"
        headers = "Transfer-Encoding: chunked\r\nContent-Length: 100"
        self.assertEqual(web._decode_body(raw, headers), b"abc")

    def test_no_length_returns_raw(self):
        self.assertEqual(web._decode_body(b"abc", "Server: x"), b"abc")


class ClassifyTests(unittest.TestCase):
    def test_timeouts_by_stage(self):
        self.assertEqual(web._classify(socket.timeout(), "connect"), "timeout_connect")
        self.assertEqual(web._classify(socket.timeout(), "tls"), "timeout_tls")
        self.assertEqual(web._classify(TimeoutError(), "http"), "timeout_read")
        self.assertEqual(web._classify(TimeoutError(), "dns"), "timeout_read")

    def test_connection_errors(self):
        self.assertEqual(web._classify(ConnectionRefusedError(), "connect"), "refused")
        self.assertEqual(web._classify(ConnectionResetError(), "http"), "reset")
        self.assertEqual(web._classify(OSError(errno.ENETUNREACH, "net"), "connect"), "unreachable")
        self.assertEqual(web._classify(OSError(1, "x"), "connect"), "network_error")

    def test_dns_errors(self):
        no_name = socket.gaierror(8, "no name")
        self.assertEqual(web._classify(no_name, "dns"), "dns_no_address")
        temp_fail = socket.gaierror(-3, "try again")
        self.assertEqual(web._classify(temp_fail, "dns"), "dns_failed")
        self.assertEqual(web._classify(UnicodeError("bad idna"), "dns"), "dns_failed")

    def test_tls_errors(self):
        self.assertEqual(web._classify(web.ssl.SSLError("handshake"), "tls"), "tls_error")
        self.assertEqual(web._classify(web.ssl.SSLError("handshake"), "http"), "network_error")
        cert_error = web.ssl.SSLCertVerificationError(1, "certificate verify failed")
        self.assertEqual(web._classify(cert_error, "tls"), "tls_cert")

    def test_http_parse_errors(self):
        self.assertEqual(web._classify(ValueError("bad status"), "http"), "invalid_response")
        self.assertEqual(web._classify(ValueError("bad host"), "dns"), "network_error")


class _FakeSocket:
    def __init__(self, connect_error=None, data=b""):
        self.connect_error = connect_error
        self.data = data
        self.sent = []
        self.closed = False
        self.timeout = None

    def settimeout(self, value):
        self.timeout = value

    def connect(self, address):
        if self.connect_error is not None:
            raise self.connect_error

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, size):
        chunk = self.data[:size]
        self.data = self.data[size:]
        return chunk

    def close(self):
        self.closed = True


class FetchTests(unittest.TestCase):
    def test_direct_dns_failure(self):
        error = socket.gaierror(socket.EAI_NONAME, "no name")
        with mock.patch.object(proxy, "resolve_proxy", return_value=None):
            with mock.patch.object(web.socket, "getaddrinfo", side_effect=error):
                result = web.fetch("https://example.invalid/", 4, 2.0)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, "dns_no_address")
        self.assertFalse(result.via_proxy)
        self.assertIsNone(result.dns_seconds)
        self.assertTrue(result.error_detail)

    def test_direct_refused(self):
        sock = _FakeSocket(connect_error=ConnectionRefusedError("refused"))
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with mock.patch.object(proxy, "resolve_proxy", return_value=None):
            with mock.patch.object(web.socket, "getaddrinfo", return_value=infos):
                with mock.patch.object(web.socket, "socket", return_value=sock):
                    result = web.fetch("https://example.invalid/", 4, 2.0)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, "refused")
        self.assertIsNotNone(result.dns_seconds)
        self.assertTrue(sock.closed)

    def test_tls_certificate_failure(self):
        sock = _FakeSocket()
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        context = mock.Mock()
        context.wrap_socket.side_effect = web.ssl.SSLCertVerificationError(
            1, "unable to get local issuer certificate"
        )
        with mock.patch.object(proxy, "resolve_proxy", return_value=None):
            with mock.patch.object(web.socket, "getaddrinfo", return_value=infos):
                with mock.patch.object(web.socket, "socket", return_value=sock):
                    with mock.patch.object(web.ssl, "create_default_context", return_value=context):
                        result = web.fetch("https://1.1.1.1/cdn-cgi/trace", 4, 2.0)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, "tls_cert")
        self.assertEqual(result.tls_seconds, 0.0)
        self.assertTrue(result.error_detail)
        self.assertTrue(sock.closed)

    def test_proxy_resolution_failure_is_proxy_error(self):
        endpoint = proxy.ProxyEndpoint(
            "proxy.invalid", 3128, None, "http://proxy.invalid:3128", "env"
        )
        error = socket.gaierror(socket.EAI_NONAME, "no proxy host")
        with mock.patch.object(proxy, "resolve_proxy", return_value=endpoint):
            with mock.patch.object(web.socket, "getaddrinfo", side_effect=error):
                result = web.fetch("https://example.invalid/", 4, 2.0)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, "proxy_error")
        self.assertTrue(result.via_proxy)

    def test_proxy_connect_failure_is_proxy_error(self):
        endpoint = proxy.ProxyEndpoint(
            "proxy.local", 3128, None, "http://proxy.local:3128", "env"
        )
        sock = _FakeSocket(connect_error=ConnectionRefusedError("refused"))
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 3128))]
        with mock.patch.object(proxy, "resolve_proxy", return_value=endpoint):
            with mock.patch.object(web.socket, "getaddrinfo", return_value=infos):
                with mock.patch.object(web.socket, "socket", return_value=sock):
                    result = web.fetch("https://example.invalid/", 4, 2.0)
        self.assertEqual(result.error_kind, "proxy_error")
        self.assertTrue(result.via_proxy)
        self.assertIsNotNone(result.connect_seconds)

    def test_proxy_tunnel_rejection_is_proxy_error(self):
        endpoint = proxy.ProxyEndpoint(
            "proxy.local", 3128, "Basic dXNlcjpwYXNz", "http://proxy.local:3128", "env"
        )
        sock = _FakeSocket(data=b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 3128))]
        with mock.patch.object(proxy, "resolve_proxy", return_value=endpoint):
            with mock.patch.object(web.socket, "getaddrinfo", return_value=infos):
                with mock.patch.object(web.socket, "socket", return_value=sock):
                    result = web.fetch("https://example.invalid/", 4, 2.0)
        self.assertEqual(result.error_kind, "proxy_error")
        self.assertTrue(result.via_proxy)
        self.assertIn(b"CONNECT example.invalid:443 HTTP/1.1", sock.sent[0])
        self.assertIn(b"Proxy-Authorization: Basic dXNlcjpwYXNz", sock.sent[0])
        self.assertTrue(sock.closed)

    def test_proxy_failed_tunnel_never_reaches_tls(self):
        endpoint = proxy.ProxyEndpoint(
            "proxy.local", 3128, None, "http://proxy.local:3128", "env"
        )
        sock = _FakeSocket(data=b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 3128))]
        with mock.patch.object(proxy, "resolve_proxy", return_value=endpoint):
            with mock.patch.object(web.socket, "getaddrinfo", return_value=infos):
                with mock.patch.object(web.socket, "socket", return_value=sock):
                    result = web.fetch("https://example.invalid/", 4, 2.0)
        self.assertEqual(result.error_kind, "proxy_error")
        self.assertIsNone(result.tls_seconds)

    def test_no_proxy_flag_is_forwarded(self):
        with mock.patch.object(proxy, "resolve_proxy", return_value=None) as resolve:
            with mock.patch.object(
                web.socket, "getaddrinfo", side_effect=socket.gaierror(8, "no name")
            ):
                web.fetch("https://example.invalid/", 4, 2.0, use_proxy=False)
        self.assertFalse(resolve.call_args.kwargs["use_proxy"])

    def test_unsupported_scheme(self):
        with mock.patch.object(proxy, "resolve_proxy", return_value=None):
            result = web.fetch("ftp://example.invalid/", 4, 2.0)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, "network_error")


if __name__ == "__main__":
    unittest.main()
