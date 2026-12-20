import errno
import os
import socket
import struct
import time
from typing import Optional, Tuple

from . import binding, platforms
from .models import StunResult

STUN_SERVERS: Tuple[Tuple[str, int], ...] = (
    ("stun.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
)

_MAGIC_COOKIE = 0x2112A442
_BINDING_REQUEST = 0x0001
_BINDING_RESPONSE = 0x0101


def _attribute_address(
    attr_type: int, value: bytes, transaction_id: bytes
) -> Optional[Tuple[str, int]]:
    if len(value) < 4:
        return None
    family = value[1]
    port = struct.unpack("!H", value[2:4])[0]
    if attr_type == 0x0020:
        port ^= _MAGIC_COOKIE >> 16
        mask = struct.pack("!I", _MAGIC_COOKIE) + transaction_id
    else:
        mask = b"\x00" * 16

    if family == 0x01:
        if len(value) < 8:
            return None
        raw = bytes(value[4 + i] ^ mask[i] for i in range(4))
        return socket.inet_ntop(socket.AF_INET, raw), port
    if family == 0x02:
        if len(value) < 20:
            return None
        raw = bytes(value[4 + i] ^ mask[i] for i in range(16))
        return socket.inet_ntop(socket.AF_INET6, raw), port
    return None


def parse_binding_response(data: bytes, transaction_id: Optional[bytes] = None) -> Optional[Tuple[str, int]]:
    if len(data) < 20:
        return None
    message_type, length, cookie = struct.unpack("!HHI", data[:8])
    if message_type != _BINDING_RESPONSE or cookie != _MAGIC_COOKIE:
        return None
    response_id = data[8:20]
    if transaction_id is not None and response_id != transaction_id:
        return None

    end = min(len(data), 20 + length)
    index = 20
    mapped: Optional[Tuple[str, int]] = None
    xor_mapped: Optional[Tuple[str, int]] = None
    while index + 4 <= end:
        attr_type, attr_length = struct.unpack("!HH", data[index:index + 4])
        value = data[index + 4:index + 4 + attr_length]
        if len(value) < attr_length:
            break
        if attr_type == 0x0020 and xor_mapped is None:
            xor_mapped = _attribute_address(attr_type, value, response_id)
        elif attr_type == 0x0001 and mapped is None:
            mapped = _attribute_address(attr_type, value, response_id)
        index += 4 + attr_length + ((4 - attr_length % 4) % 4)
    return xor_mapped or mapped


def _classify(exc: BaseException) -> str:
    if isinstance(exc, socket.gaierror):
        return "dns_no_address" if platforms.is_no_address_error(exc) else "dns_failed"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, ValueError):
        return "invalid_response"
    code = getattr(exc, "errno", None)
    if code == errno.ECONNREFUSED:
        return "refused"
    if code in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
        return "unreachable"
    return "network_error"


def _query(
    host: str,
    port: int,
    family: int,
    timeout: float,
    bind: Optional[binding.InterfaceBinding] = None,
) -> Tuple[str, int]:
    sock_family = socket.AF_INET6 if family == 6 else socket.AF_INET
    infos = socket.getaddrinfo(host, port, sock_family, socket.SOCK_DGRAM)
    last_error: Optional[BaseException] = None
    for info in infos:
        addr_family, socktype, proto, _canon, address = info
        sock = socket.socket(addr_family, socktype, proto)
        try:
            sock.settimeout(timeout)
            binding.bind_socket(sock, family, bind)
            sock.connect(address)
            transaction_id = os.urandom(12)
            request = struct.pack("!HHI", _BINDING_REQUEST, 0, _MAGIC_COOKIE) + transaction_id
            sock.send(request)
            deadline = time.perf_counter() + timeout
            while True:
                left = deadline - time.perf_counter()
                if left <= 0:
                    raise socket.timeout("timed out")
                sock.settimeout(left)
                data, _peer = sock.recvfrom(2048)
                parsed = parse_binding_response(data, transaction_id)
                if parsed is not None:
                    return parsed
                raise ValueError("unexpected STUN response")
        except (OSError, ValueError) as exc:
            last_error = exc
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
    if last_error is not None:
        raise last_error
    raise OSError(errno.EHOSTUNREACH, "no address")


def check_stun(
    family: int,
    timeout: float = 3.0,
    servers: Tuple[Tuple[str, int], ...] = STUN_SERVERS,
    bind: Optional[binding.InterfaceBinding] = None,
) -> StunResult:
    started = time.perf_counter()
    deadline = started + timeout
    last_kind = "timeout"
    for host, port in servers:
        left = deadline - time.perf_counter()
        if left <= 0:
            break
        server = "%s:%d" % (host, port)
        try:
            address, ext_port = _query(host, port, family, left, bind)
        except BaseException as exc:
            if isinstance(exc, KeyboardInterrupt):
                raise
            last_kind = _classify(exc)
            continue
        return StunResult(
            family=family,
            ok=True,
            external_ip=address,
            external_port=ext_port,
            server=server,
            elapsed=time.perf_counter() - started,
            error_kind=None,
        )
    return StunResult(
        family=family,
        ok=False,
        server=None,
        elapsed=time.perf_counter() - started,
        error_kind=last_kind,
    )
