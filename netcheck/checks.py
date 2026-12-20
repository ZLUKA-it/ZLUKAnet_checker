import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import binding, dnscheck, httpcheck, localinfo, platforms, proxy, stun, verdict as verdict_module
from .binding import InterfaceBinding
from .models import DnsInfo, FamilyPing, LocalInfo, Report, StunResult

IPV4_TARGETS: Tuple[str, ...] = (
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
)

IPV6_TARGETS: Tuple[str, ...] = (
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2620:fe::fe",
    "2620:fe::9",
)

MAX_WORKERS = 32
STUN_TIMEOUT = 3.0


def targets_for(family: int, ping_targets: Optional[Sequence[str]] = None) -> List[str]:
    if ping_targets:
        result: List[str] = []
        for value in ping_targets:
            try:
                parsed = ipaddress.ip_address(str(value))
            except ValueError:
                continue
            if parsed.version == family:
                result.append(str(parsed))
        return result
    if family == 4:
        return list(IPV4_TARGETS)
    if family == 6:
        return list(IPV6_TARGETS)
    return []


def _ping_target(
    host: str,
    family: int,
    timeout: float,
    bind: Optional[InterfaceBinding] = None,
) -> Dict[str, Any]:
    if bind is not None and not bind.has_family(family):
        return {
            "host": host,
            "ok": False,
            "elapsed_seconds": 0.0,
            "error_kind": "unreachable",
        }
    outcome = platforms.ping(
        host,
        family,
        timeout,
        interface=bind.name if bind is not None else None,
        source=bind.source_for(family) if bind is not None else None,
    )
    return {
        "host": host,
        "ok": bool(outcome.ok),
        "elapsed_seconds": round(outcome.elapsed, 3),
        "error_kind": outcome.error_kind if not outcome.ok else None,
    }


def _build_ping(family: int, targets: List[Dict[str, Any]]) -> FamilyPing:
    total = len(targets)
    ok_count = sum(1 for target in targets if target.get("ok"))
    errors = [target.get("error_kind") for target in targets if not target.get("ok")]
    if total > 0 and ok_count == total:
        state = "ok"
    elif ok_count > 0:
        state = "mixed"
    elif total > 0 and errors and all(kind in ("tool_missing", "permission") for kind in errors):
        state = "unavailable"
    elif total > 0:
        state = "all_failed"
    else:
        state = "unavailable"
    elapsed = max((float(target.get("elapsed_seconds") or 0.0) for target in targets), default=0.0)
    return FamilyPing(
        family=family,
        ok=ok_count,
        total=total,
        state=state,
        elapsed=round(elapsed, 3),
        targets=targets,
    )


def _local_and_dns(
    use_dns: bool,
    bind: Optional[InterfaceBinding] = None,
    dns_timeout: float = dnscheck.DNS_TIMEOUT,
    custom_servers: Optional[Sequence[str]] = None,
) -> Tuple[Optional[LocalInfo], Optional[DnsInfo]]:
    local = localinfo.collect_local()
    servers = list(local.dns_servers) if local is not None else []
    custom = list(custom_servers or [])
    dns_info: Optional[DnsInfo] = None
    if use_dns or custom:
        dns_info = dnscheck.check_dns(
            servers if use_dns else [],
            timeout=dns_timeout,
            bind=bind,
            custom_servers=custom,
            check_names=use_dns,
        )
    return local, dns_info


def _extra_ping_families(host: str, families: Sequence[int]) -> List[int]:
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return list(families)
    if parsed.version in families:
        return [parsed.version]
    return []


def collect(
    families: Iterable[int],
    http_timeout: float = 8.0,
    ping_timeout: float = 3.0,
    use_http: bool = True,
    use_ping: bool = True,
    use_geo: bool = True,
    use_local: bool = True,
    use_dns: bool = True,
    use_stun: bool = True,
    ping_targets: Optional[Sequence[str]] = None,
    verbose: bool = False,
    use_proxy: bool = True,
    bind: Optional[InterfaceBinding] = None,
    check_urls: Optional[Sequence[str]] = None,
    check_pings: Optional[Sequence[str]] = None,
    dns_timeout: float = dnscheck.DNS_TIMEOUT,
    stun_timeout: float = STUN_TIMEOUT,
    custom_dns_servers: Optional[Sequence[str]] = None,
) -> Report:
    selected = tuple(families)
    geo_enabled = bool(use_geo and use_http)
    started = time.perf_counter()
    report = Report(
        families=selected,
        proxy=proxy.describe_proxy(use_proxy=use_proxy),
        interface=bind.as_dict() if bind is not None else None,
    )

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        endpoint_futures: Dict[Tuple[int, str], Any] = {}
        geo_futures: Dict[Tuple[int, str], Any] = {}
        stun_futures: Dict[int, Any] = {}
        ping_futures: Dict[Tuple[int, str], Any] = {}
        ping_hosts: Dict[int, List[str]] = {}
        url_futures: Dict[Tuple[str, int], Any] = {}
        extra_ping_futures: Dict[Tuple[str, int], Any] = {}
        extra_ping_items: List[Tuple[str, int]] = []
        local_future = (
            pool.submit(
                _local_and_dns, use_dns, bind, dns_timeout, custom_dns_servers
            )
            if (use_local or use_dns or custom_dns_servers)
            else None
        )

        if use_http:
            for family in selected:
                for name in httpcheck.CONNECTIVITY_ENDPOINTS:
                    endpoint_futures[(family, name)] = pool.submit(
                        httpcheck.check_endpoint,
                        name,
                        family,
                        http_timeout,
                        use_proxy,
                        bind,
                    )
                if geo_enabled:
                    for provider in httpcheck.GEO_PROVIDERS:
                        geo_futures[(family, provider)] = pool.submit(
                            httpcheck.fetch_geo_provider,
                            provider,
                            family,
                            http_timeout,
                            use_proxy,
                            bind,
                        )
                    geo_futures[(family, "api.ipify.org")] = pool.submit(
                        httpcheck.fetch_geo_provider,
                        "api.ipify.org",
                        family,
                        http_timeout,
                        use_proxy,
                        bind,
                    )

        for url in check_urls or []:
            for family in selected:
                url_futures[(url, family)] = pool.submit(
                    httpcheck.check_url, url, family, http_timeout, use_proxy, bind
                )

        if use_stun:
            for family in selected:
                stun_futures[family] = pool.submit(
                    stun.check_stun, family, stun_timeout, stun.STUN_SERVERS, bind
                )

        if use_ping:
            for family in selected:
                hosts = targets_for(family, ping_targets)
                ping_hosts[family] = hosts
                for host in hosts:
                    ping_futures[(family, host)] = pool.submit(
                        _ping_target, host, family, ping_timeout, bind
                    )

        for host in check_pings or []:
            for family in _extra_ping_families(host, selected):
                extra_ping_items.append((host, family))
                extra_ping_futures[(host, family)] = pool.submit(
                    _ping_target, host, family, ping_timeout, bind
                )

        if use_http:
            for family in selected:
                endpoints = [
                    endpoint_futures[(family, name)].result()
                    for name in httpcheck.CONNECTIVITY_ENDPOINTS
                ]
                family_result = httpcheck.build_http_family(family, endpoints)
                report.http[family] = family_result

                if geo_enabled:
                    geo_results = {
                        provider: geo_futures[(family, provider)].result()
                        for provider in httpcheck.GEO_PROVIDERS
                    }
                    ipify_result = geo_futures[(family, "api.ipify.org")].result()
                    ip_endpoint = next(
                        (endpoint for endpoint in endpoints if endpoint.name == "cloudflare-ip"), None
                    )
                    trace_result = httpcheck.trace_attempt(ip_endpoint)
                    details = httpcheck.assemble_geo(family, geo_results, ipify_result, trace_result)
                    if family == 4:
                        report.ipv4 = details
                    elif family == 6:
                        report.ipv6 = details

        if use_stun:
            stun_results: Dict[int, StunResult] = {}
            for family, future in stun_futures.items():
                stun_results[family] = future.result()
            report.stun = stun_results

        if use_ping:
            for family in selected:
                targets = [ping_futures[(family, host)].result() for host in ping_hosts[family]]
                report.ping[family] = _build_ping(family, targets)

        for url in check_urls or []:
            for family in selected:
                report.url_checks.append(url_futures[(url, family)].result())
        for host, family in extra_ping_items:
            entry = extra_ping_futures[(host, family)].result()
            entry["family"] = family
            report.extra_ping.append(entry)

        if local_future is not None:
            local, dns_info = local_future.result()
            if use_local:
                report.local = local
            if use_dns or custom_dns_servers:
                report.dns = dns_info

    report.verdict, report.internet, report.issues = verdict_module.evaluate(
        report, use_http=use_http, use_ping=use_ping, use_geo=geo_enabled
    )
    report.elapsed = round(time.perf_counter() - started, 3)
    return report


def collect_interface_summaries(
    local: Optional[LocalInfo],
    http_timeout: float = 8.0,
    ping_timeout: float = 3.0,
    use_http: bool = True,
    use_ping: bool = True,
    use_proxy: bool = True,
) -> List[Dict[str, Any]]:
    if local is None:
        return []
    plans: List[Dict[str, Any]] = []
    tasks: Dict[Tuple[str, int, str], Any] = {}
    ping_tasks: Dict[Tuple[str, int, str], Any] = {}

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for iface in local.interfaces:
            bind = binding.make_binding(iface)
            if not bind.ipv4 and not bind.ipv6:
                continue
            global_v6 = any(
                not entry.get("link_local")
                and not str(entry.get("address") or "").lower().startswith("fe80:")
                for entry in (iface.get("ipv6") or [])
            )
            families: List[int] = []
            if bind.ipv4:
                families.append(4)
            if bind.ipv6 and global_v6:
                families.append(6)
            if not families:
                continue
            for family in families:
                if use_http:
                    for name in httpcheck.CONNECTIVITY_ENDPOINTS:
                        tasks[(bind.name, family, name)] = pool.submit(
                            httpcheck.check_endpoint,
                            name,
                            family,
                            http_timeout,
                            use_proxy,
                            bind,
                        )
                if use_ping:
                    for host in targets_for(family)[:2]:
                        ping_tasks[(bind.name, family, host)] = pool.submit(
                            _ping_target, host, family, ping_timeout, bind
                        )
            plans.append({"interface": iface, "bind": bind, "families": families})

        summaries: List[Dict[str, Any]] = []
        for plan in plans:
            iface = plan["interface"]
            bind = plan["bind"]
            families_report: Dict[str, Any] = {}
            for family in plan["families"]:
                endpoints: List[Any] = []
                if use_http:
                    endpoints = [
                        tasks[(bind.name, family, name)].result()
                        for name in httpcheck.CONNECTIVITY_ENDPOINTS
                    ]
                http_result = (
                    httpcheck.build_http_family(family, endpoints) if use_http else None
                )
                public_ip: Optional[str] = None
                for endpoint in endpoints:
                    if endpoint.name == "cloudflare-ip" and endpoint.ok:
                        fields = httpcheck.parse_trace(endpoint.body or "")
                        if fields.get("ip"):
                            public_ip = str(fields["ip"])
                        break
                ping_ok = 0
                ping_total = 0
                if use_ping:
                    hosts = targets_for(family)[:2]
                    ping_total = len(hosts)
                    for host in hosts:
                        outcome = ping_tasks[(bind.name, family, host)].result()
                        if outcome.get("ok"):
                            ping_ok += 1
                if http_result is not None:
                    if http_result.ok_count > 0:
                        status = "online"
                    elif ping_ok > 0:
                        status = "restricted"
                    else:
                        status = "offline"
                elif use_ping:
                    status = "online" if ping_ok > 0 else "offline"
                else:
                    status = "unknown"
                gateways = [
                    str(gateway)
                    for gateway in (iface.get("gateways") or [])
                    if (":" in str(gateway)) == (family == 6)
                ]
                dns_for_family = [
                    server
                    for server in (local.dns_servers if local is not None else [])
                    if (":" in server) == (family == 6)
                ]
                families_report[str(family)] = {
                    "local_address": bind.source_for(family),
                    "gateways": gateways,
                    "dns_servers": dns_for_family,
                    "public_ip": public_ip,
                    "http_ok": http_result.ok_count if http_result is not None else None,
                    "http_total": http_result.total if http_result is not None else None,
                    "http_state": http_result.state if http_result is not None else None,
                    "ping_ok": ping_ok if use_ping else None,
                    "ping_total": ping_total if use_ping else None,
                    "status": status,
                }
            summaries.append(
                {
                    "name": bind.name,
                    "index": bind.index,
                    "dns_servers": list(local.dns_servers),
                    "families": families_report,
                }
            )
        return summaries
