from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = 1


@dataclass
class Probe:
    ok: bool
    elapsed: float = 0.0
    error: Optional[str] = None


@dataclass
class ProviderAttempt:
    provider: str
    ok: bool
    elapsed: float = 0.0
    error_kind: Optional[str] = None
    via_proxy: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "ok": self.ok,
            "elapsed_seconds": round(self.elapsed, 3),
            "error_kind": self.error_kind,
            "via_proxy": self.via_proxy,
        }


@dataclass
class IpDetails:
    family: int
    ip: str
    asn: Optional[str] = None
    organization: Optional[str] = None
    country: Optional[str] = None
    country_name: Optional[str] = None
    continent: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    timezone: Optional[str] = None
    postal: Optional[str] = None
    coordinates: Optional[str] = None
    isp: Optional[str] = None
    source: Optional[str] = None
    via_proxy: bool = False
    attempts: List[ProviderAttempt] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "family": self.family,
            "ip": self.ip,
            "asn": self.asn,
            "organization": self.organization,
            "country": self.country,
            "country_name": self.country_name,
            "continent": self.continent,
            "region": self.region,
            "city": self.city,
            "timezone": self.timezone,
            "postal": self.postal,
            "coordinates": self.coordinates,
            "isp": self.isp,
            "source": self.source,
            "via_proxy": self.via_proxy,
            "attempts": [attempt.as_dict() for attempt in self.attempts],
        }


@dataclass
class StunResult:
    family: int
    ok: bool
    external_ip: Optional[str] = None
    external_port: Optional[int] = None
    server: Optional[str] = None
    elapsed: float = 0.0
    error_kind: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "external_ip": self.external_ip,
            "external_port": self.external_port,
            "server": self.server,
            "elapsed_seconds": round(self.elapsed, 3),
            "error_kind": self.error_kind,
        }


@dataclass
class FamilyPing:
    family: int
    ok: int
    total: int
    state: str = "ok"
    elapsed: float = 0.0
    targets: List[Dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "total": self.total,
            "state": self.state,
            "elapsed_seconds": round(self.elapsed, 3),
            "targets": self.targets,
        }


@dataclass
class HttpEndpointResult:
    name: str
    url: str
    ok: bool
    family: int = 0
    status: Optional[int] = None
    elapsed: float = 0.0
    dns_seconds: Optional[float] = None
    connect_seconds: Optional[float] = None
    tls_seconds: Optional[float] = None
    http_seconds: Optional[float] = None
    error_kind: Optional[str] = None
    error_detail: Optional[str] = None
    via_proxy: bool = False
    body: Optional[str] = field(default=None, repr=False)

    def as_dict(self) -> Dict[str, Any]:
        def seconds(value: Optional[float]) -> Optional[float]:
            return None if value is None else round(value, 3)

        return {
            "name": self.name,
            "url": self.url,
            "ok": self.ok,
            "family": self.family,
            "status": self.status,
            "elapsed_seconds": round(self.elapsed, 3),
            "stages": {
                "dns_seconds": seconds(self.dns_seconds),
                "connect_seconds": seconds(self.connect_seconds),
                "tls_seconds": seconds(self.tls_seconds),
                "http_seconds": seconds(self.http_seconds),
            },
            "error_kind": self.error_kind,
            "error_detail": self.error_detail,
            "via_proxy": self.via_proxy,
        }


@dataclass
class HttpFamilyResult:
    family: int
    ok: bool
    state: str
    ok_count: int
    total: int
    endpoints: List[HttpEndpointResult] = field(default_factory=list)
    via_proxy: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "state": self.state,
            "ok_count": self.ok_count,
            "total": self.total,
            "via_proxy": self.via_proxy,
            "endpoints": [endpoint.as_dict() for endpoint in self.endpoints],
        }


@dataclass
class LocalInfo:
    primary: Optional[str] = None
    interfaces: List[Dict[str, Any]] = field(default_factory=list)
    dns_servers: List[str] = field(default_factory=list, repr=False)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "primary": self.primary,
            "interfaces": self.interfaces,
        }


@dataclass
class DnsInfo:
    servers: List[Dict[str, Any]] = field(default_factory=list)
    checks: List[Dict[str, Any]] = field(default_factory=list)
    system_ok: bool = False
    custom_servers: List[Dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "servers": self.servers,
            "system": {
                "ok": self.system_ok,
                "checks": self.checks,
            },
            "custom_servers": self.custom_servers,
        }


@dataclass
class Report:
    families: Tuple[int, ...]
    ipv4: Optional[IpDetails] = None
    ipv6: Optional[IpDetails] = None
    stun: Dict[int, StunResult] = field(default_factory=dict)
    local: Optional[LocalInfo] = None
    dns: Optional[DnsInfo] = None
    http: Dict[int, HttpFamilyResult] = field(default_factory=dict)
    ping: Dict[int, FamilyPing] = field(default_factory=dict)
    elapsed: float = 0.0
    verdict: str = "unknown"
    internet: Optional[bool] = None
    issues: List[str] = field(default_factory=list)
    proxy: Dict[str, Any] = field(default_factory=dict)
    interface: Optional[Dict[str, Any]] = None
    url_checks: List[HttpEndpointResult] = field(default_factory=list)
    extra_ping: List[Dict[str, Any]] = field(default_factory=list)

    def details(self, family: int) -> Optional[IpDetails]:
        return self.ipv4 if family == 4 else self.ipv6
