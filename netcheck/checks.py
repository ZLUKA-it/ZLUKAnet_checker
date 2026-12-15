import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import dnscheck, httpcheck, localinfo, platforms, proxy, stun, verdict as verdict_module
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


def _ping_target(host: str, family: int, timeout: float) -> Dict[str, Any]:
    outcome = platforms.ping(host, family, timeout)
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


def _local_and_dns(use_dns: bool) -> Tuple[Optional[LocalInfo], Optional[DnsInfo]]:
    local = localinfo.collect_local()
    servers = list(local.dns_servers) if local is not None else []
    dns_info = dnscheck.check_dns(servers) if use_dns else None
    return local, dns_info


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
) -> Report:
    selected = tuple(families)
    geo_enabled = bool(use_geo and use_http)
    started = time.perf_counter()
    report = Report(families=selected, proxy=proxy.describe_proxy(use_proxy=use_proxy))

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        endpoint_futures: Dict[Tuple[int, str], Any] = {}
        geo_futures: Dict[Tuple[int, str], Any] = {}
        stun_futures: Dict[int, Any] = {}
        ping_futures: Dict[Tuple[int, str], Any] = {}
        ping_hosts: Dict[int, List[str]] = {}
        local_future = pool.submit(_local_and_dns, use_dns) if (use_local or use_dns) else None

        if use_http:
            for family in selected:
                for name in httpcheck.CONNECTIVITY_ENDPOINTS:
                    endpoint_futures[(family, name)] = pool.submit(
                        httpcheck.check_endpoint, name, family, http_timeout, use_proxy
                    )
                if geo_enabled:
                    for provider in httpcheck.GEO_PROVIDERS:
                        geo_futures[(family, provider)] = pool.submit(
                            httpcheck.fetch_geo_provider, provider, family, http_timeout, use_proxy
                        )
                    geo_futures[(family, "api.ipify.org")] = pool.submit(
                        httpcheck.fetch_geo_provider, "api.ipify.org", family, http_timeout, use_proxy
                    )

        if use_stun:
            for family in selected:
                stun_futures[family] = pool.submit(stun.check_stun, family, STUN_TIMEOUT)

        if use_ping:
            for family in selected:
                hosts = targets_for(family, ping_targets)
                ping_hosts[family] = hosts
                for host in hosts:
                    ping_futures[(family, host)] = pool.submit(_ping_target, host, family, ping_timeout)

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

        if local_future is not None:
            local, dns_info = local_future.result()
            if use_local:
                report.local = local
            if use_dns:
                report.dns = dns_info

    report.verdict, report.internet, report.issues = verdict_module.evaluate(
        report, use_http=use_http, use_ping=use_ping, use_geo=geo_enabled
    )
    report.elapsed = round(time.perf_counter() - started, 3)
    return report
