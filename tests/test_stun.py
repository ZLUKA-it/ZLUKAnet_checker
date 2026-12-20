import socket
import struct
import unittest
from unittest import mock

from netcheck import stun


def _attribute(attr_type, value):
    padding = b"\x00" * ((4 - len(value) % 4) % 4)
    return struct.pack("!HH", attr_type, len(value)) + value + padding


def _response(txid, attributes, message_type=0x0101, cookie=0x2112A442):
    body = b"".join(attributes)
    return struct.pack("!HHI", message_type, len(body), cookie) + txid + body


def _xor_mapped(ip, port, txid, family=4):
    magic = struct.pack("!I", 0x2112A442) + txid
    if family == 4:
        raw = socket.inet_pton(socket.AF_INET, ip)
        masked = bytes(raw[i] ^ magic[i] for i in range(4))
        value = b"\x00\x01" + struct.pack("!H", port ^ 0x2112) + masked
        return _attribute(0x0020, value)
    raw = socket.inet_pton(socket.AF_INET6, ip)
    masked = bytes(raw[i] ^ magic[i] for i in range(16))
    value = b"\x00\x02" + struct.pack("!H", port ^ 0x2112) + masked
    return _attribute(0x0020, value)


def _mapped(ip, port, family=4):
    if family == 4:
        value = b"\x00\x01" + struct.pack("!H", port) + socket.inet_pton(socket.AF_INET, ip)
    else:
        value = b"\x00\x02" + struct.pack("!H", port) + socket.inet_pton(socket.AF_INET6, ip)
    return _attribute(0x0001, value)


class ParseTests(unittest.TestCase):
    def test_ipv4_xor_mapped(self):
        txid = b"\x01" * 12
        data = _response(txid, [_xor_mapped("203.0.113.5", 54321, txid)])
        self.assertEqual(stun.parse_binding_response(data, txid), ("203.0.113.5", 54321))

    def test_ipv6_xor_mapped(self):
        txid = b"\x02" * 12
        data = _response(txid, [_xor_mapped("2001:db8::1", 40000, txid, family=6)])
        self.assertEqual(stun.parse_binding_response(data, txid), ("2001:db8::1", 40000))

    def test_mapped_address_fallback(self):
        txid = b"\x03" * 12
        data = _response(txid, [_mapped("198.51.100.9", 1234)])
        self.assertEqual(stun.parse_binding_response(data, txid), ("198.51.100.9", 1234))

    def test_xor_preferred_over_mapped(self):
        txid = b"\x04" * 12
        data = _response(
            txid,
            [
                _mapped("198.51.100.9", 1234),
                _xor_mapped("203.0.113.5", 54321, txid),
            ],
        )
        self.assertEqual(stun.parse_binding_response(data, txid), ("203.0.113.5", 54321))

    def test_wrong_transaction(self):
        txid = b"\x05" * 12
        data = _response(txid, [_xor_mapped("203.0.113.5", 54321, txid)])
        self.assertIsNone(stun.parse_binding_response(data, b"\x06" * 12))

    def test_bad_cookie(self):
        txid = b"\x07" * 12
        data = _response(txid, [_mapped("198.51.100.9", 1234)], cookie=0x12345678)
        self.assertIsNone(stun.parse_binding_response(data))

    def test_bad_message_type(self):
        txid = b"\x08" * 12
        data = _response(txid, [_mapped("198.51.100.9", 1234)], message_type=0x0001)
        self.assertIsNone(stun.parse_binding_response(data))

    def test_short_and_empty(self):
        self.assertIsNone(stun.parse_binding_response(b""))
        self.assertIsNone(stun.parse_binding_response(b"\x00" * 10))
        txid = b"\x09" * 12
        self.assertIsNone(stun.parse_binding_response(_response(txid, [])))

    def test_unknown_attributes_ignored(self):
        txid = b"\x0a" * 12
        data = _response(
            txid,
            [_attribute(0x8022, b"agent"), _mapped("198.51.100.9", 1234)],
        )
        self.assertEqual(stun.parse_binding_response(data), ("198.51.100.9", 1234))


class CheckStunTests(unittest.TestCase):
    def test_first_server_success(self):
        with mock.patch.object(stun, "_query", return_value=("203.0.113.5", 54321)) as query:
            result = stun.check_stun(4, 3.0)
        self.assertTrue(result.ok)
        self.assertEqual(result.external_ip, "203.0.113.5")
        self.assertEqual(result.external_port, 54321)
        self.assertEqual(result.server, "stun.l.google.com:19302")
        self.assertIsNone(result.error_kind)
        query.assert_called_once()

    def test_fallback_server(self):
        calls = []

        def query(host, port, family, timeout, bind=None):
            calls.append(host)
            if len(calls) == 1:
                raise socket.timeout("timed out")
            return ("203.0.113.5", 54321)

        with mock.patch.object(stun, "_query", side_effect=query):
            result = stun.check_stun(4, 3.0)
        self.assertTrue(result.ok)
        self.assertEqual(result.server, "stun.cloudflare.com:3478")
        self.assertEqual(len(calls), 2)

    def test_all_servers_fail(self):
        with mock.patch.object(stun, "_query", side_effect=socket.gaierror(8, "no name")):
            result = stun.check_stun(6, 3.0)
        self.assertFalse(result.ok)
        self.assertIsNone(result.external_ip)
        self.assertIsNone(result.server)
        self.assertEqual(result.error_kind, "dns_no_address")
        self.assertEqual(result.family, 6)

    def test_timeout_is_reported(self):
        with mock.patch.object(stun, "_query", side_effect=socket.timeout("timed out")):
            result = stun.check_stun(4, 0.01)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind, "timeout")


class QueryTests(unittest.TestCase):
    def test_uses_udp_and_parses_reply(self):
        txid = b"\x0b" * 12
        sent = {}

        class FakeSocket:
            def settimeout(self, value):
                pass

            def connect(self, address):
                sent["address"] = address

            def send(self, payload):
                sent["payload"] = payload

            def recvfrom(self, size):
                request_txid = sent["payload"][8:20]
                return (
                    _response(request_txid, [_xor_mapped("203.0.113.5", 54321, request_txid)]),
                    ("1.1.1.1", 19302),
                )

            def close(self):
                sent["closed"] = True

        infos = [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("1.1.1.1", 19302))]
        with mock.patch.object(stun.socket, "getaddrinfo", return_value=infos):
            with mock.patch.object(stun.os, "urandom", return_value=txid):
                with mock.patch.object(stun.socket, "socket", return_value=FakeSocket()):
                    result = stun._query("stun.example", 19302, 4, 2.0)
        self.assertEqual(result, ("203.0.113.5", 54321))
        self.assertEqual(sent["address"], ("1.1.1.1", 19302))
        self.assertEqual(sent["payload"][:8], struct.pack("!HHI", 1, 0, 0x2112A442))
        self.assertTrue(sent["closed"])


if __name__ == "__main__":
    unittest.main()
