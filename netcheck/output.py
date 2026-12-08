import json
import sys
from typing import Any, Dict, Optional, TextIO

from . import __version__, platforms
from .models import IpDetails, Report
from .web import IPINFO_URL

FAMILY_LABEL = {4: "IPv4", 6: "IPv6"}

FIELD_LABELS = (
    ("asn", "ASN"),
    ("organization", "организация"),
    ("country", "страна"),
    ("region", "регион"),
    ("city", "город"),
    ("timezone", "часовой пояс"),
    ("postal", "почтовый индекс"),
    ("coordinates", "координаты"),
)


def _milliseconds(seconds: float) -> str:
    return "%d ms" % int(round(seconds * 1000))


def _format_details(details: IpDetails) -> str:
    lines = ["%s: %s" % (FAMILY_LABEL[details.family], details.ip)]
    for attribute, label in FIELD_LABELS:
        value = getattr(details, attribute)
        if value:
            lines.append("  %s: %s" % (label, value))
    return "\n".join(lines)


def render_text(report: Report, show_geo: bool = True, stream: Optional[TextIO] = None) -> None:
    out = stream or sys.stdout
    write = out.write

    write("ZLUKAnet Checker %s (%s)\n\n" % (__version__, platforms.display_name()))

    if show_geo:
        for family in report.families:
            details = report.details(family)
            if details is not None:
                write(_format_details(details) + "\n\n")
            else:
                write("%s: недоступен\n\n" % FAMILY_LABEL[family])

    if report.http:
        write("HTTPS:\n")
        for family in report.families:
            probe = report.http.get(family)
            if probe is None:
                continue
            host = IPINFO_URL[family].split("//", 1)[1].split("/", 1)[0]
            if probe.ok:
                write("  %s (%s): доступен, %s\n" % (FAMILY_LABEL[family], host, _milliseconds(probe.elapsed)))
            else:
                reason = probe.error or "неизвестная ошибка"
                write("  %s (%s): недоступен, %s\n" % (FAMILY_LABEL[family], host, reason))
        write("\n")

    if report.ping:
        write("ICMP:\n")
        for family in report.families:
            item = report.ping.get(family)
            if item is None:
                continue
            write("  %s: %d/%d\n" % (FAMILY_LABEL[family], item.ok, item.total))
        write("\n")

    if report.internet is None:
        verdict = "не проверялся"
    elif report.internet:
        verdict = "доступен"
    else:
        verdict = "недоступен"

    write("Интернет: %s, %.1f s\n" % (verdict, report.elapsed))


def report_to_dict(report: Report, show_geo: bool = True) -> Dict[str, Any]:
    http: Dict[str, Any] = {}
    for family, probe in sorted(report.http.items()):
        http[str(family)] = {
            "url": IPINFO_URL[family],
            "ok": probe.ok,
            "elapsed_seconds": round(probe.elapsed, 3),
            "error": probe.error,
        }

    ping: Dict[str, Any] = {}
    for family, item in sorted(report.ping.items()):
        ping[str(family)] = item.as_dict()

    return {
        "version": __version__,
        "os": platforms.os_name(),
        "internet": report.internet,
        "elapsed_seconds": round(report.elapsed, 3),
        "families": list(report.families),
        "ipv4": report.ipv4.as_dict() if show_geo and report.ipv4 else None,
        "ipv6": report.ipv6.as_dict() if show_geo and report.ipv6 else None,
        "http": http,
        "ping": ping,
    }


def render_json(report: Report, show_geo: bool = True, stream: Optional[TextIO] = None) -> None:
    out = stream or sys.stdout
    payload = report_to_dict(report, show_geo=show_geo)
    out.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
