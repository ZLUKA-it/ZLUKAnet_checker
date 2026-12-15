from typing import Any, List, Optional, Tuple

from .httpcheck import GEO_PROVIDERS

ISSUE_ORDER = (
    "dns_failed",
    "ipv6_unavailable",
    "geo_service_failed",
    "http_service_failed",
    "icmp_unavailable",
    "icmp_no_replies",
    "tls_intercepted",
)


def _http_any_ok(report: Any) -> bool:
    return any(result.ok for result in report.http.values())


def _tls_intercepted(report: Any) -> bool:
    return any(result.state == "tls_intercepted" for result in report.http.values())


def _ping_any_ok(report: Any) -> bool:
    return any(result.ok > 0 for result in report.ping.values())


def _ping_unavailable(report: Any) -> bool:
    values = list(report.ping.values())
    return bool(values) and all(value.state == "unavailable" for value in values)


def _ping_no_replies(report: Any) -> bool:
    values = list(report.ping.values())
    if not values or _ping_unavailable(report):
        return False
    return all(value.ok == 0 and value.total > 0 for value in values)


def evaluate(
    report: Any,
    use_http: bool = True,
    use_ping: bool = True,
    use_geo: bool = True,
) -> Tuple[str, Optional[bool], List[str]]:
    if not use_http and not use_ping:
        return "unknown", None, []

    if use_http:
        if _http_any_ok(report):
            verdict = "online"
            internet: Optional[bool] = True
        elif _tls_intercepted(report):
            verdict = "restricted"
            internet = True
        elif use_ping and _ping_any_ok(report):
            verdict = "restricted"
            internet = True
        else:
            verdict = "offline"
            internet = False
    else:
        if _ping_any_ok(report):
            verdict = "online"
            internet = True
        else:
            verdict = "offline"
            internet = False

    issues = set()

    dns_problem = False
    if report.dns is not None and not report.dns.system_ok:
        dns_problem = True
    if any(result.state == "dns_problem" for result in report.http.values()):
        dns_problem = True
    if dns_problem:
        issues.add("dns_failed")

    if verdict != "offline" and use_http and 6 in report.families:
        ipv6 = report.http.get(6)
        if ipv6 is not None and not ipv6.ok:
            issues.add("ipv6_unavailable")

    if use_http and use_geo and verdict != "offline":
        connected = [family for family, result in report.http.items() if result.ok]
        if connected:
            for family in connected:
                details = report.details(family)
                if details is None or details.source not in GEO_PROVIDERS:
                    issues.add("geo_service_failed")
                    break

    if use_http and any(result.state == "partial" for result in report.http.values()):
        issues.add("http_service_failed")

    if use_ping:
        if _ping_unavailable(report):
            issues.add("icmp_unavailable")
        elif _ping_no_replies(report):
            issues.add("icmp_no_replies")

    if _tls_intercepted(report):
        issues.add("tls_intercepted")

    ordered = [code for code in ISSUE_ORDER if code in issues]
    return verdict, internet, ordered
