import http.client
import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Optional, Tuple

from . import __version__
from .models import IpDetails, Probe

IPINFO_URL = {
    4: "https://ipinfo.io/json",
    6: "https://v6.ipinfo.io/json",
}

USER_AGENT = "netcheck/%s (+https://github.com/ZLUKA-it/ZLUKAnet_checker)" % __version__
MAX_BODY = 64 * 1024


def _connect_socket(family: int, host: str, port: int, timeout: float) -> socket.socket:
    last_error: Optional[OSError] = None

    for addr_family, socktype, proto, _canon, address in socket.getaddrinfo(
        host, port, family, socket.SOCK_STREAM
    ):
        sock = socket.socket(addr_family, socktype, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(address)
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()

    if last_error is not None:
        raise last_error
    raise OSError("нет адреса для %s" % host)


class _FamilyHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, family: int = socket.AF_INET, **kwargs: Any) -> None:
        self._family = family
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        self.sock = _connect_socket(self._family, self.host, self.port, self.timeout)
        if self._tunnel_host:
            self._tunnel()


class _FamilyHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, family: int = socket.AF_INET, **kwargs: Any) -> None:
        self._family = family
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        self.sock = _connect_socket(self._family, self.host, self.port, self.timeout)
        if self._tunnel_host:
            self._tunnel()
        server_hostname = self._tunnel_host or self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


class _FamilyHandler(urllib.request.HTTPSHandler):
    def __init__(self, family: int) -> None:
        super().__init__()
        self._family = family

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(
            _FamilyHTTPSConnection,
            req,
            context=self._context,
            family=self._family,
        )


def _describe(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.URLError):
        return str(exc.reason)
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "таймаут"
    if isinstance(exc, json.JSONDecodeError):
        return "некорректный JSON"
    return str(exc) or exc.__class__.__name__


def _get_json(url: str, family: int, timeout: float) -> Any:
    socket_family = socket.AF_INET6 if family == 6 else socket.AF_INET
    opener = urllib.request.build_opener(_FamilyHandler(socket_family))
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    with opener.open(request, timeout=timeout) as response:
        raw = response.read(MAX_BODY)
    return json.loads(raw.decode("utf-8", "replace"))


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


def fetch_details(family: int, timeout: float) -> Tuple[Optional[IpDetails], Probe]:
    started = time.perf_counter()
    url = IPINFO_URL[family]

    try:
        payload = _get_json(url, family, timeout)
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
        return None, Probe(False, time.perf_counter() - started, _describe(exc))
    except Exception as exc:
        return None, Probe(False, time.perf_counter() - started, _describe(exc))

    elapsed = time.perf_counter() - started

    if not isinstance(payload, dict):
        return None, Probe(False, elapsed, "некорректный ответ сервиса")

    address = payload.get("ip")
    if not isinstance(address, str) or not address:
        return None, Probe(False, elapsed, "в ответе нет поля ip")

    if ip_family(address) != family:
        return None, Probe(False, elapsed, "получен адрес другого семейства: %s" % address)

    asn, organization = split_org(payload.get("org"))

    details = IpDetails(
        family=family,
        ip=address,
        asn=asn,
        organization=organization,
        country=payload.get("country"),
        region=payload.get("region"),
        city=payload.get("city"),
        timezone=payload.get("timezone"),
        postal=payload.get("postal"),
        coordinates=payload.get("loc"),
    )
    return details, Probe(True, elapsed, None)
