import json
from typing import Any, Dict, List, Optional, Tuple

from . import binding
from .models import (
    HttpEndpointResult,
    HttpFamilyResult,
    IpDetails,
    ProviderAttempt,
)
from .web import fetch, ip_family, split_org

CONNECTIVITY_ENDPOINTS: Tuple[str, ...] = ("cloudflare-ip", "cloudflare", "google", "apple")

ENDPOINT_URLS: Dict[str, Dict[int, str]] = {
    "cloudflare-ip": {
        4: "https://1.1.1.1/cdn-cgi/trace",
        6: "https://[2606:4700:4700::1111]/cdn-cgi/trace",
    },
    "cloudflare": {
        4: "https://cp.cloudflare.com/generate_204",
        6: "https://cp.cloudflare.com/generate_204",
    },
    "google": {
        4: "https://connectivitycheck.gstatic.com/generate_204",
        6: "https://connectivitycheck.gstatic.com/generate_204",
    },
    "apple": {
        4: "https://captive.apple.com/hotspot-detect.html",
        6: "https://captive.apple.com/hotspot-detect.html",
    },
}

GEO_PROVIDERS: Tuple[str, ...] = (
    "ipinfo.io",
    "ipwho.is",
    "ipapi.co",
    "api.ip.sb",
    "ipapi.is",
)

PROVIDER_URLS: Dict[str, Dict[int, str]] = {
    "ipinfo.io": {4: "https://ipinfo.io/json", 6: "https://v6.ipinfo.io/json"},
    "ipwho.is": {4: "https://ipwho.is/", 6: "https://ipwho.is/"},
    "ipapi.co": {4: "https://ipapi.co/json/", 6: "https://ipapi.co/json/"},
    "api.ip.sb": {4: "https://api.ip.sb/geoip", 6: "https://api.ip.sb/geoip"},
    "ipapi.is": {4: "https://ipapi.is/json/", 6: "https://ipapi.is/json/"},
}

IPIFY_URLS = {
    4: "https://api.ipify.org?format=json",
    6: "https://api6.ipify.org?format=json",
}

CONTINENT_NAMES = {
    "AF": "Africa",
    "AN": "Antarctica",
    "AS": "Asia",
    "EU": "Europe",
    "NA": "North America",
    "OC": "Oceania",
    "SA": "South America",
}

GEO_FIELDS = (
    "ip",
    "asn",
    "organization",
    "country",
    "country_name",
    "continent",
    "region",
    "city",
    "timezone",
    "postal",
    "coordinates",
    "isp",
)

TRACE_NAME = "cloudflare-trace"


def _text(value: Any) -> Optional[str]:
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    text = str(value).strip()
    return text or None


def _coordinate(latitude: Any, longitude: Any) -> Optional[str]:
    if latitude is None or longitude is None:
        return None
    try:
        return "%.4f,%.4f" % (float(latitude), float(longitude))
    except (TypeError, ValueError):
        return None


def _asn(value: Any) -> Optional[str]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return "AS%d" % value
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        return "AS" + text
    asn, _organization = split_org(text)
    if asn:
        return asn
    upper = text.upper()
    if upper.startswith("AS"):
        return upper.split()[0]
    return None


def _continent(value: Any) -> Optional[str]:
    text = _text(value)
    if not text:
        return None
    return CONTINENT_NAMES.get(text.upper(), text)


def _empty_fields() -> Dict[str, Any]:
    return {field: None for field in GEO_FIELDS}


def _parse_ipinfo(payload: Dict[str, Any]) -> Dict[str, Any]:
    fields = _empty_fields()
    fields["ip"] = _text(payload.get("ip"))
    asn, organization = split_org(payload.get("org"))
    fields["asn"] = asn
    fields["organization"] = organization
    fields["country"] = _text(payload.get("country"))
    fields["region"] = _text(payload.get("region"))
    fields["city"] = _text(payload.get("city"))
    fields["timezone"] = _text(payload.get("timezone"))
    fields["postal"] = _text(payload.get("postal"))
    fields["coordinates"] = _text(payload.get("loc"))
    return fields


def _parse_ipwho(payload: Dict[str, Any]) -> Dict[str, Any]:
    fields = _empty_fields()
    fields["ip"] = _text(payload.get("ip"))
    connection = payload.get("connection") if isinstance(payload.get("connection"), dict) else {}
    fields["asn"] = _asn(connection.get("asn"))
    fields["organization"] = _text(connection.get("org")) or _text(connection.get("domain"))
    fields["isp"] = _text(connection.get("isp"))
    fields["country"] = _text(payload.get("country_code"))
    fields["country_name"] = _text(payload.get("country"))
    fields["continent"] = _continent(payload.get("continent"))
    fields["region"] = _text(payload.get("region"))
    fields["city"] = _text(payload.get("city"))
    fields["postal"] = _text(payload.get("postal"))
    timezone = payload.get("timezone")
    if isinstance(timezone, dict):
        fields["timezone"] = _text(timezone.get("id")) or _text(timezone.get("name"))
    else:
        fields["timezone"] = _text(timezone)
    fields["coordinates"] = _coordinate(payload.get("latitude"), payload.get("longitude"))
    return fields


def _parse_ipapi_co(payload: Dict[str, Any]) -> Dict[str, Any]:
    fields = _empty_fields()
    fields["ip"] = _text(payload.get("ip"))
    asn, organization = split_org(payload.get("asn"))
    if not asn:
        asn = _asn(payload.get("asn"))
    fields["asn"] = asn
    fields["organization"] = organization or _text(payload.get("org"))
    fields["country"] = _text(payload.get("country_code"))
    fields["country_name"] = _text(payload.get("country"))
    fields["continent"] = _continent(payload.get("continent_code"))
    fields["region"] = _text(payload.get("region"))
    fields["city"] = _text(payload.get("city"))
    fields["postal"] = _text(payload.get("postal"))
    fields["timezone"] = _text(payload.get("timezone"))
    fields["coordinates"] = _coordinate(payload.get("latitude"), payload.get("longitude"))
    return fields


def _parse_ip_sb(payload: Dict[str, Any]) -> Dict[str, Any]:
    fields = _empty_fields()
    fields["ip"] = _text(payload.get("ip"))
    fields["asn"] = _asn(payload.get("asn"))
    fields["organization"] = _text(payload.get("organization")) or _text(payload.get("asn_organization"))
    fields["isp"] = _text(payload.get("isp"))
    fields["country"] = _text(payload.get("country_code"))
    fields["country_name"] = _text(payload.get("country"))
    fields["continent"] = _continent(payload.get("continent_code"))
    fields["region"] = _text(payload.get("region"))
    fields["city"] = _text(payload.get("city"))
    fields["postal"] = _text(payload.get("postal_code")) or _text(payload.get("postal"))
    fields["timezone"] = _text(payload.get("timezone"))
    fields["coordinates"] = _coordinate(payload.get("latitude"), payload.get("longitude"))
    return fields


def _parse_ipapi_is(payload: Dict[str, Any]) -> Dict[str, Any]:
    fields = _empty_fields()
    fields["ip"] = _text(payload.get("ip"))
    asn, tail = split_org(payload.get("asn"))
    fields["asn"] = asn or _asn(payload.get("asn"))
    fields["organization"] = _text(payload.get("company")) or tail
    fields["isp"] = _text(payload.get("isp"))
    country = _text(payload.get("country_code"))
    if country:
        fields["country"] = country
        fields["country_name"] = _text(payload.get("country"))
    else:
        fields["country_name"] = _text(payload.get("country"))
    fields["region"] = _text(payload.get("region"))
    fields["city"] = _text(payload.get("city"))
    fields["timezone"] = _text(payload.get("timezone"))
    fields["coordinates"] = _coordinate(payload.get("lat"), payload.get("lon"))
    return fields


def _parse_ipify(payload: Dict[str, Any]) -> Dict[str, Any]:
    fields = _empty_fields()
    fields["ip"] = _text(payload.get("ip"))
    return fields


GEO_PARSERS = {
    "ipinfo.io": _parse_ipinfo,
    "ipwho.is": _parse_ipwho,
    "ipapi.co": _parse_ipapi_co,
    "api.ip.sb": _parse_ip_sb,
    "ipapi.is": _parse_ipapi_is,
    "api.ipify.org": _parse_ipify,
}


def parse_trace(body: str) -> Dict[str, Any]:
    fields = _empty_fields()
    values: Dict[str, str] = {}
    for line in body.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    ip = _text(values.get("ip"))
    if not ip:
        return fields
    fields["ip"] = ip
    location = _text(values.get("loc"))
    if location and len(location) == 2 and location.isalpha():
        fields["country"] = location.upper()
    return fields


def endpoint_url(name: str, family: int) -> str:
    return ENDPOINT_URLS[name][family]


def check_endpoint(
    name: str,
    family: int,
    timeout: float,
    use_proxy: bool = True,
    bind: Optional[binding.InterfaceBinding] = None,
) -> HttpEndpointResult:
    url = endpoint_url(name, family)
    result = fetch(url, family, timeout, accept="*/*", use_proxy=use_proxy, bind=bind)
    endpoint = HttpEndpointResult(
        name=name,
        url=url,
        ok=False,
        family=family,
        status=result.status,
        elapsed=result.elapsed,
        dns_seconds=result.dns_seconds,
        connect_seconds=result.connect_seconds,
        tls_seconds=result.tls_seconds,
        http_seconds=result.http_seconds,
        error_kind=result.error_kind,
        error_detail=result.error_detail,
        via_proxy=result.via_proxy,
        body=result.body if result.ok else None,
    )

    if not result.ok:
        return endpoint

    status = result.status
    if name == "cloudflare-ip":
        if status != 200:
            endpoint.error_kind = "http_status"
            endpoint.error_detail = "HTTP %s" % status
            return endpoint
        if "fl=" not in result.body or "ip=" not in result.body:
            endpoint.error_kind = "invalid_response"
            endpoint.error_detail = "trace response has no ip/fl fields"
            return endpoint
    elif name in ("cloudflare", "google"):
        if status != 204:
            endpoint.error_kind = "http_status"
            endpoint.error_detail = "HTTP %s" % status
            return endpoint
    elif name == "apple":
        if status != 200:
            endpoint.error_kind = "http_status"
            endpoint.error_detail = "HTTP %s" % status
            return endpoint
        if "Success" not in result.body:
            endpoint.error_kind = "invalid_response"
            endpoint.error_detail = "unexpected body"
            return endpoint

    endpoint.ok = True
    return endpoint


def check_url(
    url: str,
    family: int,
    timeout: float,
    use_proxy: bool = True,
    bind: Optional[binding.InterfaceBinding] = None,
) -> HttpEndpointResult:
    result = fetch(url, family, timeout, accept="*/*", use_proxy=use_proxy, bind=bind)
    return HttpEndpointResult(
        name="custom-url",
        url=url,
        ok=result.ok,
        family=family,
        status=result.status,
        elapsed=result.elapsed,
        dns_seconds=result.dns_seconds,
        connect_seconds=result.connect_seconds,
        tls_seconds=result.tls_seconds,
        http_seconds=result.http_seconds,
        error_kind=result.error_kind,
        error_detail=result.error_detail,
        via_proxy=result.via_proxy,
    )


def _parse_json_text(body: str) -> Optional[Any]:
    try:
        return json.loads(body)
    except ValueError:
        return None


def fetch_geo_provider(
    provider: str,
    family: int,
    timeout: float,
    use_proxy: bool = True,
    bind: Optional[binding.InterfaceBinding] = None,
) -> Tuple[Optional[Dict[str, Any]], ProviderAttempt]:
    if provider == "api.ipify.org":
        url = IPIFY_URLS[family]
    else:
        url = PROVIDER_URLS[provider][family]
    result = fetch(url, family, timeout, accept="application/json", use_proxy=use_proxy, bind=bind)
    if not result.ok:
        return None, ProviderAttempt(
            provider=provider,
            ok=False,
            elapsed=result.elapsed,
            error_kind=result.error_kind or "network_error",
            via_proxy=result.via_proxy,
        )
    if result.status != 200:
        return None, ProviderAttempt(
            provider=provider,
            ok=False,
            elapsed=result.elapsed,
            error_kind="http_status",
            via_proxy=result.via_proxy,
        )
    payload = _parse_json_text(result.body)
    if not isinstance(payload, dict):
        return None, ProviderAttempt(
            provider=provider,
            ok=False,
            elapsed=result.elapsed,
            error_kind="invalid_response",
            via_proxy=result.via_proxy,
        )
    if provider == "ipwho.is" and payload.get("success") is False:
        return None, ProviderAttempt(
            provider=provider,
            ok=False,
            elapsed=result.elapsed,
            error_kind="invalid_response",
            via_proxy=result.via_proxy,
        )
    fields = GEO_PARSERS[provider](payload)
    address = fields.get("ip")
    if not address:
        return None, ProviderAttempt(
            provider=provider,
            ok=False,
            elapsed=result.elapsed,
            error_kind="invalid_response",
            via_proxy=result.via_proxy,
        )
    if ip_family(address) != family:
        return None, ProviderAttempt(
            provider=provider,
            ok=False,
            elapsed=result.elapsed,
            error_kind="invalid_response",
            via_proxy=result.via_proxy,
        )
    return fields, ProviderAttempt(
        provider=provider,
        ok=True,
        elapsed=result.elapsed,
        error_kind=None,
        via_proxy=result.via_proxy,
    )


def trace_attempt(endpoint: Optional[HttpEndpointResult]) -> Tuple[Optional[Dict[str, Any]], ProviderAttempt]:
    if endpoint is None:
        return None, ProviderAttempt(provider=TRACE_NAME, ok=False, elapsed=0.0, error_kind="network_error")
    if endpoint.error_kind is not None:
        return None, ProviderAttempt(
            provider=TRACE_NAME,
            ok=False,
            elapsed=endpoint.elapsed,
            error_kind=endpoint.error_kind,
            via_proxy=endpoint.via_proxy,
        )
    fields = parse_trace(endpoint.body or "")
    if not fields.get("ip"):
        return None, ProviderAttempt(
            provider=TRACE_NAME,
            ok=False,
            elapsed=endpoint.elapsed,
            error_kind="invalid_response",
            via_proxy=endpoint.via_proxy,
        )
    return fields, ProviderAttempt(
        provider=TRACE_NAME,
        ok=True,
        elapsed=endpoint.elapsed,
        error_kind=None,
        via_proxy=endpoint.via_proxy,
    )


def assemble_geo(
    family: int,
    geo_results: Dict[str, Tuple[Optional[Dict[str, Any]], ProviderAttempt]],
    ipify_result: Tuple[Optional[Dict[str, Any]], ProviderAttempt],
    trace_result: Tuple[Optional[Dict[str, Any]], ProviderAttempt],
) -> Optional[IpDetails]:
    available: List[Tuple[str, Dict[str, Any]]] = []
    attempts: List[ProviderAttempt] = []

    for provider in GEO_PROVIDERS:
        fields, attempt = geo_results.get(
            provider,
            (None, ProviderAttempt(provider=provider, ok=False, elapsed=0.0, error_kind="network_error")),
        )
        attempts.append(attempt)
        if fields is not None:
            available.append((provider, fields))

    fields, attempt = ipify_result
    attempts.append(attempt)
    if fields is not None:
        available.append(("api.ipify.org", fields))

    fields, attempt = trace_result
    attempts.append(attempt)
    if fields is not None:
        available.append((TRACE_NAME, fields))

    if not available:
        return None

    source, primary = available[0]
    merged = dict(primary)
    via_proxy = any(attempt.via_proxy for attempt in attempts if attempt.provider == source)

    if source in GEO_PROVIDERS:
        for _other_source, other in available[1:]:
            if _other_source not in GEO_PROVIDERS:
                continue
            for field in GEO_FIELDS:
                if field in ("ip", "city", "coordinates", "postal"):
                    continue
                if not merged.get(field) and other.get(field):
                    merged[field] = other.get(field)
            if not merged.get("city") and not merged.get("coordinates"):
                if other.get("city") or other.get("coordinates"):
                    for field in ("city", "coordinates", "postal"):
                        if other.get(field):
                            merged[field] = other.get(field)

    return IpDetails(
        family=family,
        ip=str(merged.get("ip")),
        asn=merged.get("asn"),
        organization=merged.get("organization"),
        country=merged.get("country"),
        country_name=merged.get("country_name"),
        continent=merged.get("continent"),
        region=merged.get("region"),
        city=merged.get("city"),
        timezone=merged.get("timezone"),
        postal=merged.get("postal"),
        coordinates=merged.get("coordinates"),
        isp=merged.get("isp"),
        source=source,
        via_proxy=via_proxy,
        attempts=attempts,
    )


def build_http_family(family: int, endpoints: List[HttpEndpointResult]) -> HttpFamilyResult:
    total = len(endpoints)
    ok_count = sum(1 for endpoint in endpoints if endpoint.ok)
    host_endpoints = [endpoint for endpoint in endpoints if endpoint.name != "cloudflare-ip"]
    ip_endpoint = next((endpoint for endpoint in endpoints if endpoint.name == "cloudflare-ip"), None)

    if total > 0 and ok_count == total:
        state = "ok"
    elif ok_count > 0:
        if (
            ip_endpoint is not None
            and ip_endpoint.ok
            and host_endpoints
            and all(endpoint.error_kind in ("dns_failed", "dns_no_address") for endpoint in host_endpoints)
        ):
            state = "dns_problem"
        else:
            state = "partial"
    else:
        tls_kinds = ("tls_cert", "tls_error", "timeout_tls")
        if endpoints and all(
            endpoint.error_kind in tls_kinds and endpoint.connect_seconds is not None
            for endpoint in endpoints
        ):
            state = "tls_intercepted"
        else:
            state = "none"

    return HttpFamilyResult(
        family=family,
        ok=ok_count > 0,
        state=state,
        ok_count=ok_count,
        total=total,
        endpoints=endpoints,
        via_proxy=any(endpoint.via_proxy for endpoint in endpoints),
    )
