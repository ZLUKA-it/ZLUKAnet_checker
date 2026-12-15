import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from . import __version__, i18n, platforms
from .httpcheck import GEO_PROVIDERS
from .models import SCHEMA_VERSION, Report

FAMILY_LABEL = {4: "IPv4", 6: "IPv6"}

GEO_LABEL_ORDER = (
    ("asn", "ASN"),
    ("organization", "организация"),
    ("isp", "ISP"),
    ("country", "страна"),
    ("continent", "континент"),
    ("region", "регион"),
    ("city", "город"),
    ("timezone", "часовой пояс"),
    ("postal", "почтовый индекс"),
    ("coordinates", "координаты"),
)

LABEL_KEYS = {
    "asn": "label.asn",
    "organization": "label.organization",
    "isp": "label.isp",
    "country": "label.country",
    "continent": "label.continent",
    "region": "label.region",
    "city": "label.city",
    "timezone": "label.timezone",
    "postal": "label.postal",
    "coordinates": "label.coordinates",
}

NOTE_KEYS = (
    "http_service_failed",
    "tls_intercepted",
    "dns_failed",
    "geo_service_failed",
    "icmp_unavailable",
    "icmp_no_replies",
    "ipv6_unavailable",
)


def _format_geo_lines(details: Any, verbose: bool) -> List[str]:
    family = FAMILY_LABEL.get(details.family, "IPv%d" % details.family)
    via = i18n.t("proxy.via") if getattr(details, "via_proxy", False) else ""
    source = getattr(details, "source", None)
    if source not in GEO_PROVIDERS:
        line = i18n.t("public.geo_not_received", family=family, ip=details.ip) + via
        lines = [line]
        if source and (source != "ipinfo.io" or verbose):
            lines.append("  %s: %s" % (i18n.t("label.source"), source))
        return lines

    lines = ["%s: %s%s" % (family, details.ip, via)]
    for attribute, _ in GEO_LABEL_ORDER:
        value = getattr(details, attribute, None)
        if value:
            lines.append("  %s: %s" % (i18n.t(LABEL_KEYS[attribute]), value))
    if source != "ipinfo.io" or verbose:
        lines.append("  %s: %s" % (i18n.t("label.source"), source))
    return lines


def _render_public(report: Report, show_geo: bool, verbose: bool) -> List[str]:
    if not show_geo or not report.http:
        return []
    lines: List[str] = []
    for family in report.families:
        family_label = FAMILY_LABEL.get(family, "IPv%d" % family)
        details = report.details(family)
        if details is not None:
            lines.extend(_format_geo_lines(details, verbose))
            continue
        stun_result = report.stun.get(family)
        if stun_result is not None and stun_result.ok and stun_result.external_ip:
            lines.append(
                i18n.t("public.stun_only", family=family_label, ip=stun_result.external_ip)
            )
            continue
        if family == 6:
            lines.append(i18n.t("public.no_connection", family=family_label))
        else:
            lines.append(i18n.t("public.no_data", family=family_label))
    return lines


def _format_address(entry: Dict[str, Any]) -> str:
    address = str(entry.get("address", ""))
    prefix = entry.get("prefix")
    if prefix is None:
        return address
    return "%s/%s" % (address, prefix)


def _render_columns(rows: List[List[str]], indent: str = "", gap: str = "  ") -> List[str]:
    if not rows:
        return []
    widths: List[int] = []
    for row in rows:
        for index in range(len(row) - 1):
            while len(widths) <= index:
                widths.append(0)
            widths[index] = max(widths[index], len(row[index]))
    lines: List[str] = []
    for row in rows:
        cells: List[str] = []
        for index, cell in enumerate(row):
            if index < len(row) - 1:
                cells.append(cell.ljust(widths[index]))
            else:
                cells.append(cell)
        lines.append(indent + gap.join(cells).rstrip())
    return lines


def _append_group(rows: List[List[str]], label: str, values: List[str]) -> None:
    for index, value in enumerate(values):
        rows.append([label if index == 0 else "", value])


def _interface_summary(iface: Dict[str, Any]) -> str:
    parts: List[str] = []
    for entry in iface.get("ipv4") or []:
        parts.append(i18n.t("local.other_ipv4", value=_format_address(entry)))
    for entry in iface.get("ipv6") or []:
        parts.append(i18n.t("local.other_ipv6", value=_format_address(entry)))
    for gateway in iface.get("gateways") or []:
        parts.append(i18n.t("local.other_gateway", value=gateway))
    return ", ".join(parts)


def _render_local(report: Report, verbose: bool) -> List[str]:
    local = report.local
    if local is None:
        return []
    lines = [i18n.t("section.local")]
    if not local.interfaces:
        lines.append(i18n.t("local.no_data"))
        return lines

    primary = None
    if local.primary:
        primary = next((item for item in local.interfaces if item.get("name") == local.primary), None)
    if primary is None:
        primary = local.interfaces[0]

    name = primary.get("name") or ""
    mtu = primary.get("mtu") or 0
    if mtu:
        interface_value = i18n.t("local.interface_value", name=name, mtu=mtu)
    else:
        interface_value = i18n.t("local.interface_value_no_mtu", name=name)

    rows: List[List[str]] = []
    _append_group(rows, i18n.t("local.label.interface"), [interface_value])

    ipv4_entries = primary.get("ipv4") or []
    if ipv4_entries:
        _append_group(
            rows,
            i18n.t("local.label.ipv4"),
            [_format_address(entry) for entry in ipv4_entries],
        )

    ipv6_entries = primary.get("ipv6") or []
    link_local = [
        _format_address(entry)
        for entry in ipv6_entries
        if entry.get("link_local") or str(entry.get("address", "")).lower().startswith("fe80:")
    ]
    if link_local:
        _append_group(rows, i18n.t("local.label.ipv6_link_local"), link_local)
    global_v6 = [
        _format_address(entry)
        for entry in ipv6_entries
        if not (entry.get("link_local") or str(entry.get("address", "")).lower().startswith("fe80:"))
    ]
    if global_v6:
        _append_group(rows, i18n.t("local.label.ipv6"), global_v6)

    gateways = primary.get("gateways") or []
    if gateways:
        _append_group(rows, i18n.t("local.label.gateway"), gateways)

    lines.extend(_render_columns(rows, indent="  "))

    if verbose:
        others = [item for item in local.interfaces if item is not primary]
        if others:
            lines.append(i18n.t("local.other"))
            for iface in others:
                summary = _interface_summary(iface)
                lines.append(i18n.t("local.other_line", name=iface.get("name") or "", summary=summary))
    return lines


def _render_dns(report: Report) -> List[str]:
    dns = report.dns
    if dns is None:
        return []
    lines = [i18n.t("section.dns")]
    lines.append(i18n.t("dns.servers"))
    if dns.servers:
        rows: List[List[str]] = []
        for server in dns.servers:
            query = server.get("query") or {}
            address = server.get("address") or ""
            elapsed = float(query.get("elapsed_seconds") or 0.0)
            if query.get("ok"):
                status = i18n.t("dns.server_ok", ms=int(round(elapsed * 1000)))
            else:
                reason = i18n.error_label(query.get("error_kind"))
                status = i18n.t("dns.server_fail", reason=reason)
            rows.append([address, status])
        lines.extend(_render_columns(rows, indent="    "))
    else:
        lines.append("    " + i18n.t("dns.server_none"))

    checks = dns.checks or []
    if checks:
        lines.append(i18n.t("dns.names"))
        rows = []
        for check in checks:
            name = check.get("name") or ""
            qtype = check.get("type") or ""
            elapsed = float(check.get("elapsed_seconds") or 0.0)
            if check.get("ok"):
                result = ", ".join(check.get("addresses") or [])
            elif check.get("error_kind") == "dns_no_address":
                result = i18n.t("dns.check_no_data")
            else:
                reason = i18n.error_label(check.get("error_kind") or "dns_failed")
                result = i18n.t("dns.check_fail", reason=reason)
            rows.append(
                [name, qtype, result, i18n.t("dns.time", ms=int(round(elapsed * 1000)))]
            )
        lines.extend(_render_columns(rows, indent="    "))
    return lines


def _render_stun(report: Report) -> List[str]:
    if not report.stun:
        return []
    lines = [i18n.t("section.external")]
    for family in report.families:
        result = report.stun.get(family)
        if result is None:
            continue
        family_label = FAMILY_LABEL.get(family, "IPv%d" % family)
        if result.ok and result.external_ip:
            lines.append(
                "  "
                + i18n.t(
                    "stun.ok",
                    family=family_label,
                    ip=result.external_ip,
                    port=result.external_port if result.external_port is not None else 0,
                )
            )
        else:
            lines.append(
                "  "
                + i18n.t(
                    "stun.fail",
                    family=family_label,
                    reason=i18n.error_label(result.error_kind),
                )
            )
    return lines


def _endpoint_name(name: str) -> str:
    key = "endpoint." + name
    translated = i18n.t(key)
    return translated if translated != key else name


def _render_https(report: Report, verbose: bool) -> List[str]:
    if not report.http:
        return []
    lines = [i18n.t("section.https")]
    for family in report.families:
        result = report.http.get(family)
        if result is None:
            continue
        family_label = FAMILY_LABEL.get(family, "IPv%d" % family)
        via = i18n.t("proxy.via") if getattr(result, "via_proxy", False) else ""
        state_key = "https.state." + result.state
        state_text = i18n.t(state_key)
        if state_text == state_key:
            state_text = i18n.t(
                "https.state.none", family=family_label, ok=result.ok_count, total=result.total
            )
        else:
            state_text = i18n.t(
                state_key, family=family_label, ok=result.ok_count, total=result.total
            )
        lines.append("  " + state_text + via)

        if result.state in ("partial", "dns_problem"):
            for endpoint in result.endpoints:
                if endpoint.ok:
                    continue
                lines.append(
                    i18n.t(
                        "https.service_failed",
                        name=_endpoint_name(endpoint.name),
                        reason=i18n.error_label(endpoint.error_kind),
                    )
                )

        if verbose:
            for endpoint in result.endpoints:
                if endpoint.ok:
                    status = i18n.t("https.verbose_ok", ms=int(round(endpoint.elapsed * 1000)))
                else:
                    status = i18n.t(
                        "https.verbose_fail",
                        reason=i18n.error_label(endpoint.error_kind),
                        detail=endpoint.error_detail or "-",
                    )
                lines.append(
                    i18n.t(
                        "https.verbose_line",
                        family=family_label,
                        name=_endpoint_name(endpoint.name),
                        status=status,
                        url=endpoint.url,
                    )
                )
    return lines


def _render_ping(report: Report) -> List[str]:
    if not report.ping:
        return []
    lines = [i18n.t("section.icmp")]
    for family in report.families:
        result = report.ping.get(family)
        if result is None:
            continue
        family_label = FAMILY_LABEL.get(family, "IPv%d" % family)
        if result.total == 0:
            text = i18n.t("ping.no_targets", family=family_label)
        elif result.state == "ok":
            text = i18n.t("ping.ok", family=family_label, ok=result.ok, total=result.total)
        elif result.state == "mixed":
            text = i18n.t("ping.mixed", family=family_label, ok=result.ok, total=result.total)
        elif result.state == "all_failed":
            text = i18n.t("ping.all_failed", family=family_label, total=result.total)
        else:
            text = i18n.t("ping.unavailable", family=family_label)
        lines.append("  " + text)
    return lines


def _verdict_text(report: Report) -> str:
    if report.verdict == "online":
        text = i18n.t("verdict.online")
    elif report.verdict == "restricted":
        tls = any(result.state == "tls_intercepted" for result in report.http.values())
        text = i18n.t("verdict.restricted_tls" if tls else "verdict.restricted_icmp")
    elif report.verdict == "offline":
        text = i18n.t("verdict.offline")
    else:
        text = i18n.t("verdict.unknown")
    return i18n.t("verdict.time", text=text, seconds=report.elapsed)


def render_text(
    report: Report,
    show_geo: bool = True,
    verbose: bool = False,
    stream: Optional[TextIO] = None,
) -> None:
    out = stream or sys.stdout
    header = "ZLUKA NetChecker %s (%s)" % (__version__, platforms.display_name())
    blocks: List[str] = [header]

    proxy_info = report.proxy or {}
    if proxy_info.get("active"):
        source = proxy_info.get("source") or "system"
        source_key = "proxy.source." + source
        source_label = i18n.t(source_key)
        if source_label == source_key:
            source_label = source
        blocks.append(
            i18n.t(
                "proxy.line",
                url=proxy_info.get("url") or "",
                source=source_label,
            )
        )

    sections: List[str] = []
    public_lines = _render_public(report, show_geo, verbose)
    if public_lines:
        sections.append("\n".join(public_lines))
    for builder in (
        lambda: _render_local(report, verbose),
        lambda: _render_dns(report),
        lambda: _render_stun(report),
        lambda: _render_https(report, verbose),
        lambda: _render_ping(report),
    ):
        built = builder()
        if built:
            sections.append("\n".join(built))

    verdict_lines = [_verdict_text(report)]
    for issue in report.issues:
        if issue in NOTE_KEYS:
            key = "note." + issue
            text = i18n.t(key)
            if text != key:
                verdict_lines.append(text)
    if report.stun and all(not result.ok for result in report.stun.values()):
        verdict_lines.append(i18n.t("note.stun_failed"))
    sections.append("\n".join(verdict_lines))

    for section in sections:
        blocks.append(section)

    out.write("\n\n".join(blocks) + "\n")


def report_to_dict(report: Report, show_geo: bool = True) -> Dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "version": __version__,
        "os": platforms.os_name(),
        "elapsed_seconds": round(report.elapsed, 3),
        "families": list(report.families),
        "verdict": report.verdict,
        "internet": report.internet,
        "issues": list(report.issues),
        "proxy": dict(report.proxy or {}),
        "ipv4": report.ipv4.as_dict() if (show_geo and report.ipv4 is not None) else None,
        "ipv6": report.ipv6.as_dict() if (show_geo and report.ipv6 is not None) else None,
        "stun": {str(family): result.as_dict() for family, result in report.stun.items()},
        "local": report.local.as_dict() if report.local is not None else None,
        "dns": report.dns.as_dict() if report.dns is not None else None,
        "http": {str(family): result.as_dict() for family, result in report.http.items()},
        "ping": {str(family): result.as_dict() for family, result in report.ping.items()},
    }


def render_json(report: Report, show_geo: bool = True, stream: Optional[TextIO] = None) -> None:
    out = stream or sys.stdout
    payload = report_to_dict(report, show_geo=show_geo)
    out.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
