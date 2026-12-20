import ipaddress
import random
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from . import binding, platforms
from .models import DnsInfo

DNS_PORT = 53
DNS_TIMEOUT = 2.0
SYSTEM_CHECK_NAME = "example.com"
QTYPE_A = 1
QTYPE_AAAA = 28
QCLASS_IN = 1


class DnsFormatError(ValueError):
    pass


def encode_name(name: str) -> bytes:
    parts = [part for part in name.strip(".").split(".") if part]
    encoded = bytearray()
    for part in parts:
        raw = part.encode("idna") if not part.isascii() else part.encode("ascii")
        if len(raw) > 63:
            raise DnsFormatError("label too long")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    return bytes(encoded)


def encode_query(name: str, qtype: int = QTYPE_A, txid: Optional[int] = None) -> Tuple[bytes, int]:
    if txid is None:
        txid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = encode_name(name) + struct.pack("!HH", qtype, QCLASS_IN)
    return header + question, txid


def _read_name(data: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    if depth > 16:
        raise DnsFormatError("compression loop")
    labels: List[str] = []
    consumed: Optional[int] = None
    position = offset
    while True:
        if position >= len(data):
            raise DnsFormatError("truncated name")
        length = data[position]
        if length == 0:
            position += 1
            if consumed is None:
                consumed = position
            break
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                raise DnsFormatError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | data[position + 1]
            if consumed is None:
                consumed = position + 2
            suffix, _ = _read_name(data, pointer, depth + 1)
            if suffix:
                labels.append(suffix)
            break
        position += 1
        end = position + length
        if end > len(data):
            raise DnsFormatError("truncated label")
        labels.append(data[position:end].decode("ascii", "replace"))
        position = end
    return ".".join(labels), consumed if consumed is not None else position


def parse_response(data: bytes, txid: Optional[int] = None) -> Dict[str, Any]:
    if len(data) < 12:
        raise DnsFormatError("short packet")
    ident, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", data, 0)
    if txid is not None and ident != (txid & 0xFFFF):
        raise DnsFormatError("transaction id mismatch")
    if not (flags & 0x8000):
        raise DnsFormatError("not a response")
    rcode = flags & 0x000F
    offset = 12
    questions: List[Tuple[str, int, int]] = []
    for _ in range(qdcount):
        name, offset = _read_name(data, offset)
        if offset + 4 > len(data):
            raise DnsFormatError("truncated question")
        qtype, qclass = struct.unpack_from("!HH", data, offset)
        offset += 4
        questions.append((name, qtype, qclass))
    answers: List[Dict[str, Any]] = []
    for _ in range(ancount):
        name, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            raise DnsFormatError("truncated answer")
        rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", data, offset)
        offset += 10
        rdata_offset = offset
        end = offset + rdlength
        if end > len(data):
            raise DnsFormatError("truncated rdata")
        entry: Dict[str, Any] = {"name": name, "type": rtype, "ttl": ttl, "class": rclass}
        if rtype == QTYPE_A and rdlength == 4:
            entry["address"] = socket.inet_ntop(socket.AF_INET, data[rdata_offset:end])
        elif rtype == QTYPE_AAAA and rdlength == 16:
            entry["address"] = socket.inet_ntop(socket.AF_INET6, data[rdata_offset:end])
        elif rtype == 5:
            try:
                cname, _ = _read_name(data, rdata_offset)
                entry["cname"] = cname
            except DnsFormatError:
                pass
        answers.append(entry)
        offset = end
    return {
        "id": ident,
        "rcode": rcode,
        "truncated": bool(flags & 0x0200),
        "questions": questions,
        "answers": answers,
        "counts": {"questions": qdcount, "answers": ancount, "authority": nscount, "additional": arcount},
    }


def _addresses_from_response(response: Dict[str, Any], qtype: int) -> List[str]:
    values: List[str] = []
    for answer in response.get("answers", []):
        if answer.get("type") == qtype and answer.get("address"):
            if answer["address"] not in values:
                values.append(answer["address"])
    return values


def check_dns_server(
    address: str,
    timeout: float = DNS_TIMEOUT,
    bind: Optional[binding.InterfaceBinding] = None,
) -> Dict[str, Any]:
    started = time.perf_counter()
    parsed_ip = None
    try:
        parsed_ip = ipaddress.ip_address(address)
    except ValueError:
        parsed_ip = None
    family = socket.AF_INET6 if parsed_ip is not None and parsed_ip.version == 6 else socket.AF_INET
    result: Dict[str, Any] = {
        "address": address,
        "family": parsed_ip.version if parsed_ip is not None else None,
        "query": {"ok": False, "elapsed_seconds": 0.0, "error_kind": None},
    }
    if parsed_ip is None:
        result["query"]["error_kind"] = "dns_failed"
        return result

    packet, txid = encode_query(SYSTEM_CHECK_NAME, QTYPE_A)
    sock = None
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        binding.bind_socket(sock, parsed_ip.version, bind)
        sock.sendto(packet, (address, DNS_PORT))
        data, _ = sock.recvfrom(4096)
        response = parse_response(data, txid)
        result["query"]["ok"] = response.get("rcode") == 0
        if not result["query"]["ok"]:
            result["query"]["error_kind"] = "dns_failed"
    except ValueError:
        result["query"]["error_kind"] = "dns_failed"
    except socket.timeout:
        result["query"]["error_kind"] = "timeout"
    except ConnectionRefusedError:
        result["query"]["error_kind"] = "refused"
    except OSError:
        result["query"]["error_kind"] = "network_error"
    finally:
        if sock is not None:
            sock.close()
        result["query"]["elapsed_seconds"] = round(time.perf_counter() - started, 3)
    return result


def check_system_name(name: str, qtype: str, timeout: float = DNS_TIMEOUT) -> Dict[str, Any]:
    family = socket.AF_INET6 if qtype == "AAAA" else socket.AF_INET
    started = time.perf_counter()
    entry: Dict[str, Any] = {
        "name": name,
        "type": qtype,
        "ok": False,
        "addresses": [],
        "elapsed_seconds": 0.0,
        "error_kind": None,
    }
    try:
        infos = socket.getaddrinfo(name, None, family, socket.SOCK_STREAM)
        addresses: List[str] = []
        for info in infos:
            address = info[4][0]
            if address not in addresses:
                addresses.append(address)
        entry["addresses"] = addresses
        entry["ok"] = bool(addresses)
        if not addresses:
            entry["error_kind"] = "dns_no_address"
    except socket.gaierror as exc:
        if platforms.is_no_address_error(exc):
            entry["error_kind"] = "dns_no_address"
        else:
            entry["error_kind"] = "dns_failed"
    except OSError:
        entry["error_kind"] = "dns_failed"
    finally:
        entry["elapsed_seconds"] = round(time.perf_counter() - started, 3)
    return entry


def check_dns(
    servers: Optional[List[str]] = None,
    timeout: float = DNS_TIMEOUT,
    bind: Optional[binding.InterfaceBinding] = None,
    custom_servers: Optional[List[str]] = None,
    check_names: bool = True,
) -> DnsInfo:
    server_list: List[str] = []
    for address in servers or []:
        if address and address not in server_list:
            server_list.append(address)
    custom_list: List[str] = []
    for address in custom_servers or []:
        if address and address not in custom_list:
            custom_list.append(address)

    tasks: List[Tuple[str, str]] = [(SYSTEM_CHECK_NAME, "A"), (SYSTEM_CHECK_NAME, "AAAA")]
    server_results: List[Dict[str, Any]] = []
    custom_results: List[Dict[str, Any]] = []
    check_results: List[Dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=8) as pool:
        server_futures = [
            pool.submit(check_dns_server, address, timeout, bind) for address in server_list
        ]
        custom_futures = [
            pool.submit(check_dns_server, address, timeout, bind) for address in custom_list
        ]
        check_futures = (
            [pool.submit(check_system_name, name, qtype, timeout) for name, qtype in tasks]
            if check_names
            else []
        )
        for future in server_futures:
            try:
                server_results.append(future.result())
            except Exception:
                server_results.append(
                    {"address": "", "family": None, "query": {"ok": False, "elapsed_seconds": 0.0, "error_kind": "network_error"}}
                )
        for future in custom_futures:
            try:
                custom_results.append(future.result())
            except Exception:
                custom_results.append(
                    {"address": "", "family": None, "query": {"ok": False, "elapsed_seconds": 0.0, "error_kind": "network_error"}}
                )
        for future in check_futures:
            try:
                check_results.append(future.result())
            except Exception:
                check_results.append(
                    {
                        "name": SYSTEM_CHECK_NAME,
                        "type": "A",
                        "ok": False,
                        "addresses": [],
                        "elapsed_seconds": 0.0,
                        "error_kind": "dns_failed",
                    }
                )
    system_ok = any(entry.get("ok") for entry in check_results)
    return DnsInfo(
        servers=server_results,
        checks=check_results,
        system_ok=system_ok,
        custom_servers=custom_results,
    )
