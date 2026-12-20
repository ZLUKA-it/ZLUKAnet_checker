import errno
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Optional, Tuple

from . import __version__, binding, platforms, proxy as proxy_module

USER_AGENT = "netcheck/%s (+https://github.com/ZLUKA-it/ZLUKAnet_checker)" % __version__
MAX_BODY = 64 * 1024
MAX_HEADER = 16 * 1024


@dataclass
class FetchResult:
    ok: bool
    status: Optional[int] = None
    body: str = ""
    elapsed: float = 0.0
    dns_seconds: Optional[float] = None
    connect_seconds: Optional[float] = None
    tls_seconds: Optional[float] = None
    http_seconds: Optional[float] = None
    error_kind: Optional[str] = None
    error_detail: Optional[str] = None
    via_proxy: bool = False


def ip_family(address: str) -> int:
    return 6 if ":" in address else 4


def split_org(value: Any) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(value, str):
        return None, None

    text = value.strip()
    if not text:
        return None, None

    head, _, tail = text.partition(" ")
    if head[:2].upper() == "AS" and head[2:].isdigit():
        return head.upper(), tail.strip() or None
    return None, text


def _clean_detail(exc: BaseException) -> str:
    text = "%s: %s" % (exc.__class__.__name__, exc)
    text = " ".join(text.split())
    return text[:300]


def _family_socket(family: int) -> int:
    return socket.AF_INET6 if family == 6 else socket.AF_INET


def _classify(exc: BaseException, stage: str) -> str:
    if isinstance(exc, socket.gaierror):
        if stage == "dns":
            if platforms.is_no_address_error(exc):
                return "dns_no_address"
            return "dns_failed"
        return "dns_failed"

    if isinstance(exc, UnicodeError):
        return "dns_failed" if stage == "dns" else "network_error"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "tls_cert"
    if isinstance(exc, ssl.SSLError):
        return "tls_error" if stage == "tls" else "network_error"

    if isinstance(exc, ValueError):
        return "invalid_response" if stage == "http" else "network_error"

    if isinstance(exc, (socket.timeout, TimeoutError)):
        if stage == "connect":
            return "timeout_connect"
        if stage == "tls":
            return "timeout_tls"
        return "timeout_read"

    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, ConnectionResetError):
        return "reset"

    code = getattr(exc, "errno", None)
    if code == errno.ECONNREFUSED:
        return "refused"
    if code in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
        return "unreachable"
    if code in (errno.ECONNRESET, errno.EPIPE):
        return "reset"
    if code in (errno.ETIMEDOUT,):
        return "timeout_connect" if stage == "connect" else "timeout_read"
    return "network_error"


def _remaining(deadline: float) -> float:
    left = deadline - time.perf_counter()
    if left <= 0:
        raise socket.timeout("timed out")
    return left


def _resolve(host: str, port: int, family: Optional[int], deadline: float) -> Tuple[list, float]:
    started = time.perf_counter()
    try:
        if family is None:
            infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        else:
            infos = socket.getaddrinfo(host, port, _family_socket(family), socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise
    return infos, time.perf_counter() - started


def _connect(
    infos: list,
    deadline: float,
    bind: Optional[binding.InterfaceBinding] = None,
) -> Tuple[socket.socket, float]:
    started = time.perf_counter()
    last_error: Optional[BaseException] = None

    for addr_family, socktype, proto, _canon, address in infos:
        sock = socket.socket(addr_family, socktype, proto)
        try:
            sock.settimeout(_remaining(deadline))
            if bind is not None:
                family = 6 if addr_family == socket.AF_INET6 else 4
                binding.bind_socket(sock, family, bind)
            sock.connect(address)
            return sock, time.perf_counter() - started
        except BaseException as exc:
            last_error = exc
            try:
                sock.close()
            except OSError:
                pass
            if isinstance(exc, (socket.timeout, TimeoutError)):
                break
            if isinstance(exc, OSError):
                continue
            raise

    if last_error is not None:
        raise last_error
    raise OSError(errno.EHOSTUNREACH, "no address")


def _recv_exact_until(sock: socket.socket, marker: bytes, deadline: float, limit: int) -> bytes:
    data = bytearray()
    while marker not in data:
        if len(data) >= limit:
            raise ValueError("header too large")
        sock.settimeout(_remaining(deadline))
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionResetError("connection closed while reading header")
        data.extend(chunk)
    return bytes(data)


def _open_proxy_tunnel(
    sock: socket.socket,
    host: str,
    port: int,
    authorization: Optional[str],
    deadline: float,
) -> None:
    lines = [
        "CONNECT %s:%d HTTP/1.1" % (host, port),
        "Host: %s:%d" % (host, port),
        "User-Agent: %s" % USER_AGENT,
        "Proxy-Connection: keep-alive",
    ]
    if authorization:
        lines.append("Proxy-Authorization: %s" % authorization)
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii", "replace")
    sock.settimeout(_remaining(deadline))
    sock.sendall(request)
    header = _recv_exact_until(sock, b"\r\n\r\n", deadline, MAX_HEADER)
    first = header.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = first.split()
    if len(parts) < 2 or not parts[1].isdigit():
        raise OSError(errno.EPROTO, "invalid proxy response")
    status = int(parts[1])
    if status < 200 or status >= 300:
        raise OSError(errno.EPROTO, "proxy CONNECT status %d" % status)


def _decode_chunked(data: bytes) -> bytes:
    result = bytearray()
    index = 0
    while index < len(data):
        end = data.find(b"\r\n", index)
        if end < 0:
            break
        size_text = data[index:end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            break
        index = end + 2
        if size == 0:
            break
        result.extend(data[index:index + size])
        index += size + 2
    return bytes(result)


def _decode_body(raw: bytes, headers: str) -> bytes:
    lowered = headers.lower()
    if "transfer-encoding: chunked" in lowered:
        return _decode_chunked(raw)
    for line in headers.split("\r\n"):
        if line.lower().startswith("content-length:"):
            try:
                length = int(line.split(":", 1)[1].strip())
            except ValueError:
                break
            return raw[:length]
    return raw


def fetch(
    url: str,
    family: int,
    timeout: float,
    accept: str = "application/json",
    max_body: int = MAX_BODY,
    use_proxy: bool = True,
    bind: Optional[binding.InterfaceBinding] = None,
) -> FetchResult:
    started = time.perf_counter()
    deadline = started + timeout
    result = FetchResult(ok=False, elapsed=0.0)
    proxy_failed = False

    sock: Optional[socket.socket] = None
    stage = "dns"
    try:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise OSError(errno.EPROTO, "unsupported URL scheme")
        host = parsed.hostname
        if not host:
            raise OSError(errno.EINVAL, "URL has no host")
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        proxy = proxy_module.resolve_proxy(scheme, host, use_proxy=use_proxy)
        if proxy is not None:
            result.via_proxy = True
            try:
                infos, dns_seconds = _resolve(proxy.host, proxy.port, None, deadline)
                result.dns_seconds = dns_seconds
                stage = "connect"
                sock, connect_seconds = _connect(infos, deadline, bind)
                _open_proxy_tunnel(sock, host, port, proxy.authorization, deadline)
                result.connect_seconds = time.perf_counter() - (started + dns_seconds)
            except BaseException:
                proxy_failed = True
                if result.connect_seconds is None and result.dns_seconds is not None:
                    result.connect_seconds = max(0.0, time.perf_counter() - started - result.dns_seconds)
                raise
        else:
            stage = "dns"
            infos, dns_seconds = _resolve(host, port, family, deadline)
            if not infos:
                raise socket.gaierror(socket.EAI_NONAME, "no address")
            result.dns_seconds = dns_seconds
            stage = "connect"
            sock, connect_seconds = _connect(infos, deadline, bind)
            result.connect_seconds = connect_seconds

        if scheme == "https":
            stage = "tls"
            tls_started = time.perf_counter()
            sock.settimeout(_remaining(deadline))
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=host)
            result.tls_seconds = time.perf_counter() - tls_started

        stage = "http"
        http_started = time.perf_counter()
        host_header = host if port in (80, 443) else "%s:%d" % (host, port)
        if ":" in host and not host.startswith("["):
            host_header = "[%s]" % host
            if port not in (80, 443):
                host_header += ":%d" % port
        request = (
            "GET %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: %s\r\n"
            "Accept: %s\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n" % (path, host_header, USER_AGENT, accept)
        ).encode("ascii", "replace")
        sock.settimeout(_remaining(deadline))
        sock.sendall(request)

        data = bytearray()
        while len(data) < max_body + MAX_HEADER:
            sock.settimeout(_remaining(deadline))
            chunk = sock.recv(8192)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) >= max_body + MAX_HEADER:
                break

        raw = bytes(data)
        header_end = raw.find(b"\r\n\r\n")
        if header_end < 0:
            raise ValueError("incomplete HTTP response")
        header_lines = raw[:header_end].decode("latin-1", "replace")
        first_line = header_lines.split("\r\n", 1)[0]
        parts = first_line.split()
        if len(parts) < 2 or not parts[1].isdigit():
            raise ValueError("invalid HTTP status line")
        result.status = int(parts[1])
        body_bytes = _decode_body(raw[header_end + 4:], header_lines)
        if len(body_bytes) > max_body:
            body_bytes = body_bytes[:max_body]
        result.body = body_bytes.decode("utf-8", "replace")
        result.http_seconds = time.perf_counter() - http_started
        result.ok = True
    except BaseException as exc:
        if isinstance(exc, KeyboardInterrupt):
            raise
        result.ok = False
        result.error_kind = "proxy_error" if proxy_failed else _classify(exc, stage)
        result.error_detail = _clean_detail(exc)
        if stage == "dns":
            if isinstance(exc, (socket.gaierror, UnicodeError)):
                result.dns_seconds = None
        elif stage == "connect":
            if result.connect_seconds is None and result.dns_seconds is not None:
                result.connect_seconds = max(0.0, time.perf_counter() - started - result.dns_seconds)
        elif stage == "tls":
            if result.tls_seconds is None:
                result.tls_seconds = 0.0
        elif stage == "http":
            if result.http_seconds is None:
                result.http_seconds = 0.0
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    result.elapsed = time.perf_counter() - started
    if result.error_kind is None and not result.ok:
        result.error_kind = "network_error"
    return result
