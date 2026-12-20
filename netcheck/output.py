import json
import shutil
import sys
import textwrap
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


def _terminal_width(stream: TextIO) -> int:
    isatty = getattr(stream, "isatty", None)
    try:
        interactive = bool(isatty and isatty())
    except (OSError, ValueError):
        interactive = False
    if not interactive:
        return 0
    try:
        columns = shutil.get_terminal_size((0, 0)).columns
    except OSError:
        return 0
    return int(columns) if columns >= 20 else 0


def _wrap_lines(lines: List[str], width: int) -> List[str]:
    if width <= 0:
        return lines
    wrapped: List[str] = []
    for line in lines:
        if len(line) <= width:
            wrapped.append(line)
            continue
        stripped = line.lstrip(" ")
        indent_len = len(line) - len(stripped)
        base_indent = " " * indent_len
        chunks = textwrap.wrap(
            stripped,
            width=max(1, width - indent_len),
            subsequent_indent="  ",
            break_long_words=True,
            break_on_hyphens=False,
        ) or [""]
        for chunk in chunks:
            wrapped.append(base_indent + chunk)
    return wrapped


def _write_lines(lines: List[str], stream: TextIO) -> None:
    prepared = _wrap_lines(lines, _terminal_width(stream))
    if prepared:
        stream.write("\n".join(prepared) + "\n")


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
            block = _format_geo_lines(details, verbose)
        else:
            stun_result = report.stun.get(family)
            if stun_result is not None and stun_result.ok and stun_result.external_ip:
                block = [
                    i18n.t(
                        "public.stun_only", family=family_label, ip=stun_result.external_ip
                    )
                ]
            elif family == 6:
                block = [i18n.t("public.no_connection", family=family_label)]
            else:
                block = [i18n.t("public.no_data", family=family_label)]
        if lines:
            lines.append("")
        lines.extend(block)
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
    if report.interface:
        selected_name = report.interface.get("name")
        if selected_name:
            primary = next(
                (item for item in local.interfaces if item.get("name") == selected_name), None
            )
    if primary is None and local.primary:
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


def _dns_server_rows(servers: List[Dict[str, Any]]) -> List[List[str]]:
    rows: List[List[str]] = []
    for server in servers:
        query = server.get("query") or {}
        address = server.get("address") or ""
        elapsed = float(query.get("elapsed_seconds") or 0.0)
        if query.get("ok"):
            status = i18n.t("dns.server_ok", ms=int(round(elapsed * 1000)))
        else:
            reason = i18n.error_label(query.get("error_kind"))
            status = i18n.t("dns.server_fail", reason=reason)
        rows.append([address, status])
    return rows


def _render_dns(report: Report) -> List[str]:
    dns = report.dns
    if dns is None:
        return []
    lines = [i18n.t("section.dns")]
    lines.append(i18n.t("dns.servers"))
    if dns.servers:
        rows = _dns_server_rows(dns.servers)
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

    custom = dns.custom_servers or []
    if custom:
        lines.append(i18n.t("dns.custom_servers"))
        lines.extend(_render_columns(_dns_server_rows(custom), indent="    "))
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


def https_state_text(result: Any) -> str:
    family_label = FAMILY_LABEL.get(result.family, "IPv%d" % result.family)
    state_key = "https.state." + result.state
    text = i18n.t(state_key)
    if text == state_key:
        return i18n.t(
            "https.state.none",
            family=family_label,
            ok=result.ok_count,
            total=result.total,
        )
    return i18n.t(
        state_key, family=family_label, ok=result.ok_count, total=result.total
    )


def ping_state_text(result: Any) -> str:
    family_label = FAMILY_LABEL.get(result.family, "IPv%d" % result.family)
    if result.total == 0:
        return i18n.t("ping.no_targets", family=family_label)
    if result.state == "ok":
        return i18n.t("ping.ok", family=family_label, ok=result.ok, total=result.total)
    if result.state == "mixed":
        return i18n.t("ping.mixed", family=family_label, ok=result.ok, total=result.total)
    if result.state == "all_failed":
        return i18n.t("ping.all_failed", family=family_label, total=result.total)
    return i18n.t("ping.unavailable", family=family_label)


def all_interface_status_text(status: Optional[str]) -> str:
    if not status:
        return i18n.t("alliface.none")
    key = "alliface.status." + status
    text = i18n.t(key)
    return text if text != key else i18n.t("alliface.none")


def format_interface_block(
    iface: Dict[str, Any],
    dns_servers: Optional[List[str]] = None,
    indent: str = "  ",
) -> List[str]:
    name = iface.get("name") or ""
    index = iface.get("index") or 0
    mtu = iface.get("mtu") or 0
    lines = [
        indent
        + i18n.t("interfaces.line", name=name, index=index, mtu=mtu, primary="")
    ]
    rows: List[List[str]] = []
    if iface.get("ipv4"):
        _append_group(
            rows,
            i18n.t("local.label.ipv4"),
            [_format_address(entry) for entry in iface["ipv4"]],
        )
    ipv6 = iface.get("ipv6") or []
    link_local = [
        _format_address(entry)
        for entry in ipv6
        if entry.get("link_local") or str(entry.get("address", "")).lower().startswith("fe80:")
    ]
    if link_local:
        _append_group(rows, i18n.t("local.label.ipv6_link_local"), link_local)
    global_v6 = [
        _format_address(entry)
        for entry in ipv6
        if not (entry.get("link_local") or str(entry.get("address", "")).lower().startswith("fe80:"))
    ]
    if global_v6:
        _append_group(rows, i18n.t("local.label.ipv6"), global_v6)
    if iface.get("gateways"):
        _append_group(rows, i18n.t("local.label.gateway"), list(iface["gateways"]))
    if dns_servers is not None:
        value = ", ".join(dns_servers) if dns_servers else i18n.t("dns.server_none")
        _append_group(rows, i18n.t("local.label.dns"), [value])
    lines.extend(_render_columns(rows, indent=indent + "  "))
    return lines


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
        state_text = https_state_text(result)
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


def _render_url_checks(report: Report) -> List[str]:
    if not report.url_checks:
        return []
    lines = [i18n.t("section.url_checks")]
    for item in report.url_checks:
        family = FAMILY_LABEL.get(getattr(item, "family", 0), "IPv%d" % getattr(item, "family", 0))
        if item.ok:
            lines.append(
                i18n.t(
                    "url.ok",
                    family=family,
                    url=item.url,
                    status=item.status if item.status is not None else "-",
                    ms=int(round(item.elapsed * 1000)),
                )
            )
        else:
            lines.append(
                i18n.t(
                    "url.fail",
                    family=family,
                    url=item.url,
                    reason=i18n.error_label(item.error_kind),
                    detail=item.error_detail or "-",
                )
            )
    return lines


def _render_extra_ping(report: Report) -> List[str]:
    if not report.extra_ping:
        return []
    lines = [i18n.t("section.extra_ping")]
    for item in report.extra_ping:
        family = FAMILY_LABEL.get(item.get("family"), "IPv%d" % int(item.get("family") or 0))
        host = item.get("host") or ""
        if item.get("ok"):
            lines.append(
                i18n.t(
                    "extra_ping.ok",
                    family=family,
                    host=host,
                    ms=int(round(float(item.get("elapsed_seconds") or 0.0) * 1000)),
                )
            )
        else:
            lines.append(
                i18n.t(
                    "extra_ping.fail",
                    family=family,
                    host=host,
                    reason=i18n.error_label(item.get("error_kind")),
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
        lines.append("  " + ping_state_text(result))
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

    if report.interface:
        index = report.interface.get("index") or 0
        blocks.append(
            i18n.t(
                "interface.line",
                name=report.interface.get("name") or "",
                index=index,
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
        lambda: _render_url_checks(report),
        lambda: _render_extra_ping(report),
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

    output_lines: List[str] = []
    for block in blocks:
        if output_lines:
            output_lines.append("")
        output_lines.extend(block.split("\n"))
    _write_lines(output_lines, out)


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
        "interface": dict(report.interface) if report.interface is not None else None,
        "url_checks": [item.as_dict() for item in report.url_checks],
        "extra_ping": list(report.extra_ping),
    }


def render_json(report: Report, show_geo: bool = True, stream: Optional[TextIO] = None) -> None:
    out = stream or sys.stdout
    payload = report_to_dict(report, show_geo=show_geo)
    out.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _md_cell(value: Any) -> str:
    text = str(value if value is not None else "-")
    return text.replace("|", "\\|").replace("\n", " ")


def _md_heading(title: str) -> str:
    return "## " + title.rstrip(":")


def render_markdown(
    report: Report,
    show_geo: bool = True,
    verbose: bool = False,
    stream: Optional[TextIO] = None,
) -> None:
    out = stream or sys.stdout
    lines: List[str] = [
        "# ZLUKA NetChecker %s (%s)" % (__version__, platforms.display_name())
    ]

    proxy_info = report.proxy or {}
    if proxy_info.get("active"):
        source = proxy_info.get("source") or "system"
        source_key = "proxy.source." + source
        source_label = i18n.t(source_key)
        if source_label == source_key:
            source_label = source
        lines.append("")
        lines.append(
            i18n.t(
                "proxy.line",
                url=proxy_info.get("url") or "",
                source=source_label,
            )
        )
    if report.interface:
        lines.append("")
        lines.append(
            i18n.t(
                "interface.line",
                name=report.interface.get("name") or "",
                index=report.interface.get("index") or 0,
            )
        )

    if show_geo and report.http:
        lines.append("")
        lines.append(_md_heading(i18n.t("section.public")))
        for family in report.families:
            family_label = FAMILY_LABEL.get(family, "IPv%d" % family)
            details = report.details(family)
            if details is None:
                stun_result = report.stun.get(family)
                if stun_result is not None and stun_result.ok and stun_result.external_ip:
                    text = i18n.t(
                        "public.stun_only", family=family_label, ip=stun_result.external_ip
                    )
                elif family == 6:
                    text = i18n.t("public.no_connection", family=family_label)
                else:
                    text = i18n.t("public.no_data", family=family_label)
                lines.append("")
                lines.append("- " + text)
                continue
            source = getattr(details, "source", None)
            via = i18n.t("proxy.via") if getattr(details, "via_proxy", False) else ""
            if source not in GEO_PROVIDERS:
                lines.append("")
                lines.append(
                    "- " + i18n.t("public.geo_not_received", family=family, ip=details.ip) + via
                )
            else:
                lines.append("")
                lines.append(
                    "### %s: %s%s" % (family_label, details.ip, via)
                )
                for attribute, _ in GEO_LABEL_ORDER:
                    value = getattr(details, attribute, None)
                    if value:
                        lines.append(
                            "- %s: %s" % (i18n.t(LABEL_KEYS[attribute]), value)
                        )
            if source and (source != "ipinfo.io" or verbose):
                lines.append("- %s: %s" % (i18n.t("label.source"), source))

    local = report.local
    if local is not None:
        lines.append("")
        lines.append(_md_heading(i18n.t("section.local")))
        if not local.interfaces:
            lines.append("")
            lines.append(i18n.t("local.no_data").strip())
        else:
            primary = None
            if report.interface:
                selected_name = report.interface.get("name")
                if selected_name:
                    primary = next(
                        (item for item in local.interfaces if item.get("name") == selected_name),
                        None,
                    )
            if primary is None and local.primary:
                primary = next(
                    (item for item in local.interfaces if item.get("name") == local.primary), None
                )
            if primary is None:
                primary = local.interfaces[0]
            lines.append("")
            lines.append("### " + str(primary.get("name") or ""))
            for entry in primary.get("ipv4") or []:
                lines.append("- %s %s" % (i18n.t("local.label.ipv4"), _format_address(entry)))
            for entry in primary.get("ipv6") or []:
                is_link = bool(entry.get("link_local")) or str(
                    entry.get("address", "")
                ).lower().startswith("fe80:")
                key = "local.label.ipv6_link_local" if is_link else "local.label.ipv6"
                lines.append("- %s %s" % (i18n.t(key), _format_address(entry)))
            for gateway in primary.get("gateways") or []:
                lines.append("- %s %s" % (i18n.t("local.label.gateway"), gateway))
            if verbose:
                others = [item for item in local.interfaces if item is not primary]
                if others:
                    lines.append("")
                    lines.append(i18n.t("local.other").strip().rstrip(":"))
                    for iface in others:
                        lines.append("- %s: %s" % (iface.get("name") or "", _interface_summary(iface)))

    dns = report.dns
    if dns is not None:
        lines.append("")
        lines.append(_md_heading(i18n.t("section.dns")))
        lines.append("")
        lines.append("### " + i18n.t("dns.servers").strip().rstrip(":"))
        lines.append("")
        lines.append(
            "| %s | %s |" % (i18n.t("dns.col.server"), i18n.t("dns.col.status"))
        )
        lines.append("|---|---|")
        if dns.servers:
            for server in dns.servers:
                query = server.get("query") or {}
                elapsed = float(query.get("elapsed_seconds") or 0.0)
                if query.get("ok"):
                    status = i18n.t("dns.server_ok", ms=int(round(elapsed * 1000)))
                else:
                    status = i18n.t(
                        "dns.server_fail",
                        reason=i18n.error_label(query.get("error_kind")),
                    )
                lines.append("| %s | %s |" % (_md_cell(server.get("address") or ""), _md_cell(status)))
        else:
            lines.append("| %s | %s |" % (i18n.t("dns.server_none"), i18n.t("alliface.none")))
        checks = dns.checks or []
        if checks:
            lines.append("")
            lines.append("### " + i18n.t("dns.names").strip().rstrip(":"))
            lines.append("")
            lines.append(
                "| %s | %s | %s | %s |"
                % (
                    i18n.t("dns.col.name"),
                    i18n.t("dns.col.type"),
                    i18n.t("dns.col.result"),
                    i18n.t("dns.col.time"),
                )
            )
            lines.append("|---|---|---|---|")
            for check in checks:
                elapsed = float(check.get("elapsed_seconds") or 0.0)
                if check.get("ok"):
                    result = ", ".join(check.get("addresses") or [])
                elif check.get("error_kind") == "dns_no_address":
                    result = i18n.t("dns.check_no_data")
                else:
                    result = i18n.t(
                        "dns.check_fail",
                        reason=i18n.error_label(check.get("error_kind") or "dns_failed"),
                    )
                lines.append(
                    "| %s | %s | %s | %s |"
                    % (
                        _md_cell(check.get("name") or ""),
                        _md_cell(check.get("type") or ""),
                        _md_cell(result),
                        _md_cell(i18n.t("dns.time", ms=int(round(elapsed * 1000)))),
                    )
                )
        custom = dns.custom_servers or []
        if custom:
            lines.append("")
            lines.append("### " + i18n.t("dns.custom_servers").strip().rstrip(":"))
            lines.append("")
            lines.append(
                "| %s | %s |" % (i18n.t("dns.col.server"), i18n.t("dns.col.status"))
            )
            lines.append("|---|---|")
            for server in custom:
                query = server.get("query") or {}
                elapsed = float(query.get("elapsed_seconds") or 0.0)
                if query.get("ok"):
                    status = i18n.t("dns.server_ok", ms=int(round(elapsed * 1000)))
                else:
                    status = i18n.t(
                        "dns.server_fail",
                        reason=i18n.error_label(query.get("error_kind")),
                    )
                lines.append(
                    "| %s | %s |" % (_md_cell(server.get("address") or ""), _md_cell(status))
                )

    if report.stun:
        lines.append("")
        lines.append(_md_heading(i18n.t("section.external")))
        lines.append("")
        for family in report.families:
            result = report.stun.get(family)
            if result is None:
                continue
            family_label = FAMILY_LABEL.get(family, "IPv%d" % family)
            if result.ok and result.external_ip:
                text = i18n.t(
                    "stun.ok",
                    family=family_label,
                    ip=result.external_ip,
                    port=result.external_port if result.external_port is not None else 0,
                )
            else:
                text = i18n.t(
                    "stun.fail",
                    family=family_label,
                    reason=i18n.error_label(result.error_kind),
                )
            lines.append("- " + text)

    if report.http:
        lines.append("")
        lines.append(_md_heading(i18n.t("section.https")))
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
                    "https.state.none",
                    family=family_label,
                    ok=result.ok_count,
                    total=result.total,
                )
            else:
                state_text = i18n.t(
                    state_key, family=family_label, ok=result.ok_count, total=result.total
                )
            lines.append("")
            lines.append("### " + family_label)
            lines.append("")
            lines.append("- " + state_text + via)
            if result.state in ("partial", "dns_problem"):
                for endpoint in result.endpoints:
                    if not endpoint.ok:
                        lines.append(
                            "- "
                            + i18n.t(
                                "https.service_failed",
                                name=_endpoint_name(endpoint.name),
                                reason=i18n.error_label(endpoint.error_kind),
                            ).strip()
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
                        "- "
                        + i18n.t(
                            "https.verbose_line",
                            family=family_label,
                            name=_endpoint_name(endpoint.name),
                            status=status,
                            url=endpoint.url,
                        ).strip()
                    )

    if report.ping:
        lines.append("")
        lines.append(_md_heading(i18n.t("section.icmp")))
        lines.append("")
        for line in _render_ping(report):
            lines.append("- " + line.strip())

    for section_key, renderer in (
        ("section.url_checks", _render_url_checks),
        ("section.extra_ping", _render_extra_ping),
    ):
        rendered = renderer(report)
        if not rendered:
            continue
        lines.append("")
        lines.append(_md_heading(i18n.t(section_key)))
        lines.append("")
        for line in rendered[1:]:
            lines.append("- " + line.strip())

    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("**" + _verdict_text(report) + "**")
    for issue in report.issues:
        if issue in NOTE_KEYS:
            key = "note." + issue
            text = i18n.t(key)
            if text != key:
                lines.append("")
                lines.append(text)
    if report.stun and all(not result.ok for result in report.stun.values()):
        lines.append("")
        lines.append(i18n.t("note.stun_failed"))

    out.write("\n".join(lines).rstrip() + "\n")


def interfaces_to_dict(info: Any) -> Dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "version": __version__,
        "os": platforms.os_name(),
        "primary": info.primary if info is not None else None,
        "interfaces": info.interfaces if info is not None else [],
    }


def render_interfaces_text(info: Any, stream: Optional[TextIO] = None) -> None:
    out = stream or sys.stdout
    lines: List[str] = [i18n.t("interfaces.title")]
    interfaces = info.interfaces if info is not None else []
    if not interfaces:
        lines.append("  " + i18n.t("interfaces.none"))
        _write_lines(lines, out)
        return
    for iface in interfaces:
        name = iface.get("name") or ""
        index = iface.get("index") or 0
        mtu = iface.get("mtu") or 0
        primary = (
            i18n.t("interfaces.primary")
            if info is not None and info.primary == iface.get("name")
            else ""
        )
        lines.append(
            "  " + i18n.t("interfaces.line", name=name, index=index, mtu=mtu, primary=primary)
        )
        rows: List[List[str]] = []
        if iface.get("ipv4"):
            _append_group(
                rows,
                i18n.t("local.label.ipv4"),
                [_format_address(entry) for entry in iface["ipv4"]],
            )
        ipv6 = iface.get("ipv6") or []
        link_local = [
            _format_address(entry)
            for entry in ipv6
            if entry.get("link_local") or str(entry.get("address", "")).lower().startswith("fe80:")
        ]
        if link_local:
            _append_group(rows, i18n.t("local.label.ipv6_link_local"), link_local)
        global_v6 = [
            _format_address(entry)
            for entry in ipv6
            if not (entry.get("link_local") or str(entry.get("address", "")).lower().startswith("fe80:"))
        ]
        if global_v6:
            _append_group(rows, i18n.t("local.label.ipv6"), global_v6)
        if iface.get("gateways"):
            _append_group(rows, i18n.t("local.label.gateway"), list(iface["gateways"]))
        lines.extend(_render_columns(rows, indent="    "))
    _write_lines(lines, out)


def render_interfaces_json(info: Any, stream: Optional[TextIO] = None) -> None:
    out = stream or sys.stdout
    out.write(json.dumps(interfaces_to_dict(info), ensure_ascii=False, indent=2) + "\n")


def all_interfaces_to_dict(summaries: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "version": __version__,
        "os": platforms.os_name(),
        "interfaces": summaries,
    }


def render_all_interfaces_text(
    summaries: List[Dict[str, Any]], stream: Optional[TextIO] = None
) -> None:
    out = stream or sys.stdout
    lines: List[str] = [i18n.t("alliface.title")]
    if not summaries:
        lines.append("  " + i18n.t("alliface.empty"))
        out.write("\n".join(lines) + "\n")
        return
    rows: List[List[str]] = [
        [
            i18n.t("alliface.col.interface"),
            i18n.t("alliface.col.id"),
            i18n.t("alliface.col.family"),
            i18n.t("alliface.col.local"),
            i18n.t("alliface.col.gateway"),
            i18n.t("alliface.col.public"),
            i18n.t("alliface.col.dns"),
            i18n.t("alliface.col.https"),
            i18n.t("alliface.col.icmp"),
            i18n.t("alliface.col.status"),
        ]
    ]
    for item in summaries:
        name = item.get("name") or ""
        first = True
        for family_key in ("4", "6"):
            data = (item.get("families") or {}).get(family_key)
            if not data:
                continue
            family_label = FAMILY_LABEL.get(int(family_key), "IPv" + family_key)
            https_text = (
                i18n.t("alliface.none")
                if data.get("http_ok") is None
                else "%s/%s" % (data.get("http_ok"), data.get("http_total"))
            )
            icmp_text = (
                i18n.t("alliface.none")
                if data.get("ping_ok") is None
                else "%s/%s" % (data.get("ping_ok"), data.get("ping_total"))
            )
            index = item.get("index")
            gateways = data.get("gateways")
            if gateways is None:
                gateways = item.get("gateways") or []
            dns_servers = data.get("dns_servers")
            if dns_servers is None:
                dns_servers = item.get("dns_servers") or []
            rows.append(
                [
                    name if first else "",
                    str(index) if index else i18n.t("alliface.none"),
                    family_label,
                    data.get("local_address") or i18n.t("alliface.none"),
                    ", ".join(str(gateway) for gateway in gateways)
                    if gateways
                    else i18n.t("alliface.none"),
                    data.get("public_ip") or i18n.t("alliface.none"),
                    ", ".join(str(server) for server in dns_servers)
                    if dns_servers
                    else i18n.t("alliface.none"),
                    https_text,
                    icmp_text,
                    all_interface_status_text(data.get("status")),
                ]
            )
            first = False
    lines.extend(_render_columns(rows, indent="  "))
    _write_lines(lines, out)


def render_all_interfaces_json(
    summaries: List[Dict[str, Any]], stream: Optional[TextIO] = None
) -> None:
    out = stream or sys.stdout
    out.write(json.dumps(all_interfaces_to_dict(summaries), ensure_ascii=False, indent=2) + "\n")
