from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple


@dataclass
class Probe:
    ok: bool
    elapsed: float = 0.0
    error: Optional[str] = None


@dataclass
class IpDetails:
    family: int
    ip: str
    asn: Optional[str] = None
    organization: Optional[str] = None
    country: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    timezone: Optional[str] = None
    postal: Optional[str] = None
    coordinates: Optional[str] = None

    def as_dict(self) -> Dict[str, object]:
        return {
            "family": self.family,
            "ip": self.ip,
            "asn": self.asn,
            "organization": self.organization,
            "country": self.country,
            "region": self.region,
            "city": self.city,
            "timezone": self.timezone,
            "postal": self.postal,
            "coordinates": self.coordinates,
        }


@dataclass
class FamilyPing:
    family: int
    ok: int
    total: int
    elapsed: float
    targets: Dict[str, bool] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, object]:
        return {
            "family": self.family,
            "ok": self.ok,
            "total": self.total,
            "elapsed_seconds": round(self.elapsed, 3),
            "targets": dict(self.targets),
        }


@dataclass
class Report:
    families: Tuple[int, ...]
    ipv4: Optional[IpDetails] = None
    ipv6: Optional[IpDetails] = None
    http: Dict[int, Probe] = field(default_factory=dict)
    ping: Dict[int, FamilyPing] = field(default_factory=dict)
    elapsed: float = 0.0
    internet: Optional[bool] = None

    def details(self, family: int) -> Optional[IpDetails]:
        return self.ipv4 if family == 4 else self.ipv6
