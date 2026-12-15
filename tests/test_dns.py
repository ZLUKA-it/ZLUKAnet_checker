import socket
import struct
import unittest
from unittest import mock

from netcheck import dnscheck


def _question(name="example.com", qtype=1):
    return dnscheck.encode_name(name) + struct.pack("!HH", qtype, 1)


def _response(txid=0x1234, rcode=0, questions=None, answers=None, flags=0x8180):
    qdcount = len(questions) if questions is not None else 1
    if questions is None:
        questions = [_question()]
    if answers is None:
        answers = [
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + socket.inet_aton("93.184.216.34")
        ]
    header = struct.pack(
        "!HHHHHH", txid, flags | rcode, qdcount, len(answers), 0, 0
    )
    return header + b"".join(questions) + b"".join(answers)


class EncodeTests(unittest.TestCase):
    def test_encode_name(self):
        self.assertEqual(
            dnscheck.encode_name("example.com"),
            b"\x07example\x03com\x00",
        )

    def test_encode_query_header(self):
        packet, txid = dnscheck.encode_query("example.com", dnscheck.QTYPE_AAAA, txid=0xABCD)
        self.assertEqual(txid, 0xABCD)
        self.assertEqual(packet[:2], b"\xab\xcd")
        self.assertEqual(packet[2:6], b"\x01\x00\x00\x01")
        self.assertEqual(packet[6:12], b"\x00\x00\x00\x00\x00\x00")
        self.assertEqual(packet[12:], _question(qtype=dnscheck.QTYPE_AAAA))

    def test_label_too_long_rejected(self):
        with self.assertRaises(dnscheck.DnsFormatError):
            dnscheck.encode_name("a" * 64 + ".com")


class ParseResponseTests(unittest.TestCase):
    def test_parses_a_record(self):
        parsed = dnscheck.parse_response(_response(txid=0x1234), txid=0x1234)
        self.assertEqual(parsed["rcode"], 0)
        self.assertEqual(parsed["answers"][0]["address"], "93.184.216.34")
        self.assertEqual(parsed["answers"][0]["type"], 1)
        self.assertEqual(parsed["questions"][0][0], "example.com")

    def test_parses_aaaa_record(self):
        address = socket.inet_pton(socket.AF_INET6, "2606:4700:4700::1111")
        answers = [b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + address]
        parsed = dnscheck.parse_response(_response(answers=answers), txid=0x1234)
        self.assertEqual(parsed["answers"][0]["address"], "2606:4700:4700::1111")

    def test_parses_cname(self):
        target = dnscheck.encode_name("target.example.com")
        answers = [b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(target)) + target]
        parsed = dnscheck.parse_response(_response(answers=answers))
        self.assertEqual(parsed["answers"][0]["cname"], "target.example.com")

    def test_rcode_preserved(self):
        parsed = dnscheck.parse_response(_response(rcode=3, answers=[]))
        self.assertEqual(parsed["rcode"], 3)

    def test_transaction_mismatch(self):
        with self.assertRaises(dnscheck.DnsFormatError):
            dnscheck.parse_response(_response(txid=0x1111), txid=0x2222)

    def test_not_a_response(self):
        payload = _response(flags=0x0100)
        with self.assertRaises(dnscheck.DnsFormatError):
            dnscheck.parse_response(payload)

    def test_short_packet(self):
        with self.assertRaises(dnscheck.DnsFormatError):
            dnscheck.parse_response(b"\x00" * 5)

    def test_truncated_answer(self):
        raw = _response(answers=[])
        broken = raw[:12] + _question() + b"\xc0\x0c\x00\x01\x00\x01"
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        with self.assertRaises(dnscheck.DnsFormatError):
            dnscheck.parse_response(header + broken[12:])

    def test_compression_loop_is_rejected(self):
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0)
        loop = b"\xc0\x0c"
        with self.assertRaises(dnscheck.DnsFormatError):
            dnscheck.parse_response(header + loop)


class _FakeSocket:
    def __init__(self, behavior="ok"):
        self.behavior = behavior
        self.sent = None
        self.timeout = None
        self.closed = False

    def settimeout(self, value):
        self.timeout = value

    def sendto(self, data, address):
        self.sent = (data, address)

    def recvfrom(self, size):
        if self.behavior == "timeout":
            raise socket.timeout("timed out")
        if self.behavior == "refused":
            raise ConnectionRefusedError("refused")
        txid = struct.unpack("!H", self.sent[0][:2])[0]
        rcode = 3 if self.behavior == "nxdomain" else 0
        answers = [] if rcode else None
        return _response(txid=txid, rcode=rcode, answers=answers), ("192.0.2.53", 53)

    def close(self):
        self.closed = True


class ServerQueryTests(unittest.TestCase):
    def _run(self, behavior="ok", address="192.0.2.53"):
        sock = _FakeSocket(behavior)
        with mock.patch.object(dnscheck.socket, "socket", return_value=sock):
            result = dnscheck.check_dns_server(address, timeout=2.0)
        return result, sock

    def test_successful_query(self):
        result, sock = self._run()
        self.assertTrue(result["query"]["ok"])
        self.assertEqual(result["family"], 4)
        self.assertEqual(sock.sent[1], ("192.0.2.53", 53))
        self.assertTrue(sock.closed)

    def test_ipv6_server(self):
        result, _sock = self._run(address="2001:4860:4860::8888")
        self.assertEqual(result["family"], 6)

    def test_timeout(self):
        result, _sock = self._run("timeout")
        self.assertFalse(result["query"]["ok"])
        self.assertEqual(result["query"]["error_kind"], "timeout")

    def test_refused(self):
        result, _sock = self._run("refused")
        self.assertEqual(result["query"]["error_kind"], "refused")

    def test_nxdomain_is_failure(self):
        result, _sock = self._run("nxdomain")
        self.assertFalse(result["query"]["ok"])
        self.assertEqual(result["query"]["error_kind"], "dns_failed")

    def test_invalid_address(self):
        result = dnscheck.check_dns_server("not-an-ip")
        self.assertFalse(result["query"]["ok"])
        self.assertIsNone(result["family"])
        self.assertEqual(result["query"]["error_kind"], "dns_failed")


class SystemCheckTests(unittest.TestCase):
    def test_success(self):
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]
        with mock.patch.object(dnscheck.socket, "getaddrinfo", return_value=infos):
            entry = dnscheck.check_system_name("example.com", "A")
        self.assertTrue(entry["ok"])
        self.assertEqual(entry["addresses"], ["93.184.216.34"])
        self.assertIsNone(entry["error_kind"])

    def test_no_address(self):
        error = socket.gaierror(8, "nodename nor servname provided")
        with mock.patch.object(dnscheck.socket, "getaddrinfo", side_effect=error):
            entry = dnscheck.check_system_name("example.com", "AAAA")
        self.assertFalse(entry["ok"])
        self.assertEqual(entry["error_kind"], "dns_no_address")

    def test_other_gai_error(self):
        error = socket.gaierror(-3, "temporary failure")
        with mock.patch.object(dnscheck.socket, "getaddrinfo", side_effect=error):
            entry = dnscheck.check_system_name("example.com", "A")
        self.assertEqual(entry["error_kind"], "dns_failed")


class DnsAggregateTests(unittest.TestCase):
    def test_aggregates_servers_and_checks(self):
        server_result = {
            "address": "192.0.2.53",
            "family": 4,
            "query": {"ok": True, "elapsed_seconds": 0.01, "error_kind": None},
        }
        check_ok = {
            "name": "example.com",
            "type": "A",
            "ok": True,
            "addresses": ["93.184.216.34"],
            "elapsed_seconds": 0.01,
            "error_kind": None,
        }
        check_fail = {
            "name": "example.com",
            "type": "AAAA",
            "ok": False,
            "addresses": [],
            "elapsed_seconds": 0.01,
            "error_kind": "dns_no_address",
        }
        with mock.patch.object(dnscheck, "check_dns_server", return_value=server_result):
            with mock.patch.object(
                dnscheck, "check_system_name", side_effect=[check_ok, check_fail]
            ):
                info = dnscheck.check_dns(["192.0.2.53", "192.0.2.53"])
        self.assertTrue(info.system_ok)
        self.assertEqual(len(info.servers), 1)
        self.assertEqual(len(info.checks), 2)

    def test_system_not_ok_when_all_failed(self):
        failed = {
            "name": "example.com",
            "type": "A",
            "ok": False,
            "addresses": [],
            "elapsed_seconds": 0.01,
            "error_kind": "dns_failed",
        }
        with mock.patch.object(
            dnscheck, "check_system_name", side_effect=[dict(failed), dict(failed, type="AAAA")]
        ):
            info = dnscheck.check_dns([])
        self.assertFalse(info.system_ok)
        self.assertEqual(info.servers, [])


if __name__ == "__main__":
    unittest.main()
