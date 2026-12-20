from typing import Any, Dict, List, Optional

from . import i18n
from .models import Report
from .output import (
    FAMILY_LABEL,
    format_interface_block,
    https_state_text,
    ping_state_text,
)

WATCH_INTERVAL = 5.0


def _verdict_label(report: Report) -> str:
    key = "watch.verdict." + report.verdict
    text = i18n.t(key)
    return text if text != key else i18n.t("watch.verdict.unknown")


def _address_key(entry: Any) -> Any:
    if not isinstance(entry, dict):
        return str(entry)
    return (
        str(entry.get("address") or ""),
        entry.get("prefix"),
        bool(entry.get("link_local")),
    )


def _normalize_interface(iface: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": str(iface.get("name") or ""),
        "index": int(iface.get("index") or 0),
        "up": bool(iface.get("up", True)),
        "mtu": int(iface.get("mtu") or 0),
        "ipv4": sorted(
            (entry for entry in (iface.get("ipv4") or [])),
            key=_address_key,
        ),
        "ipv6": sorted(
            (entry for entry in (iface.get("ipv6") or [])),
            key=_address_key,
        ),
        "gateways": sorted(str(gateway) for gateway in (iface.get("gateways") or [])),
    }


def _public_ip(report: Report, family: int) -> Optional[str]:
    details = report.details(family)
    if details is not None and details.ip:
        return str(details.ip)
    stun_result = report.stun.get(family)
    if stun_result is not None and stun_result.ok and stun_result.external_ip:
        return str(stun_result.external_ip)
    return None


def _dns_servers_state(info: Any) -> Dict[str, bool]:
    if info is None:
        return {}
    values: Dict[str, bool] = {}
    for server in info.servers or []:
        address = str(server.get("address") or "")
        if not address:
            continue
        query = server.get("query") or {}
        values[address] = bool(query.get("ok"))
    return values


def diff_reports(previous: Report, current: Report) -> List[str]:
    events: List[str] = []

    if previous.verdict != current.verdict:
        if current.verdict == "online" and previous.verdict != "online":
            events.append(i18n.t("watch.internet.appeared"))
        elif current.verdict == "offline" and previous.verdict != "offline":
            events.append(i18n.t("watch.internet.lost"))
        elif current.verdict == "restricted" and previous.verdict == "online":
            events.append(i18n.t("watch.internet.restricted"))
        else:
            events.append(
                i18n.t(
                    "watch.internet.changed",
                    old=_verdict_label(previous),
                    new=_verdict_label(current),
                )
            )

    previous_local = previous.local
    current_local = current.local
    if current_local is not None and previous_local is not None:
        previous_interfaces = {
            str(iface.get("name") or ""): iface for iface in previous_local.interfaces
        }
        current_interfaces = {
            str(iface.get("name") or ""): iface for iface in current_local.interfaces
        }
        current_dns = list(current_local.dns_servers)
        for name, iface in current_interfaces.items():
            if name not in previous_interfaces:
                block = [i18n.t("watch.interface.added", name=name)]
                block.extend(format_interface_block(iface, current_dns))
                events.append("\n".join(block))
            elif _normalize_interface(previous_interfaces[name]) != _normalize_interface(iface):
                block = [i18n.t("watch.interface.changed", name=name)]
                block.extend(format_interface_block(iface, current_dns))
                events.append("\n".join(block))
        for name in previous_interfaces:
            if name not in current_interfaces:
                events.append(i18n.t("watch.interface.removed", name=name))
        if previous_local.primary != current_local.primary:
            events.append(
                i18n.t(
                    "watch.primary.changed",
                    old=previous_local.primary or "-",
                    new=current_local.primary or "-",
                )
            )
        previous_dns_servers = list(previous_local.dns_servers)
        if sorted(previous_dns_servers) != sorted(current_dns):
            events.append(
                i18n.t(
                    "watch.dns.changed",
                    old=", ".join(previous_dns_servers) or "-",
                    new=", ".join(current_dns) or "-",
                )
            )

    if previous.dns is not None and current.dns is not None:
        if previous.dns.system_ok != current.dns.system_ok:
            events.append(
                i18n.t("watch.dns.working" if current.dns.system_ok else "watch.dns.failed")
            )
        previous_servers = _dns_servers_state(previous.dns)
        current_servers = _dns_servers_state(current.dns)
        for address, is_ok in current_servers.items():
            if address in previous_servers and previous_servers[address] != is_ok:
                events.append(
                    i18n.t(
                        "watch.dns_server.changed",
                        address=address,
                        old=i18n.t(
                            "watch.dns_server.ok"
                            if previous_servers[address]
                            else "watch.dns_server.fail"
                        ),
                        new=i18n.t("watch.dns_server.ok" if is_ok else "watch.dns_server.fail"),
                    )
                )

    for family in current.families:
        family_label = FAMILY_LABEL.get(family, "IPv%d" % family)
        old_ip = _public_ip(previous, family)
        new_ip = _public_ip(current, family)
        if old_ip == new_ip:
            continue
        if old_ip is None and new_ip is not None:
            events.append(
                i18n.t("watch.public.appeared", family=family_label, ip=new_ip)
            )
        elif new_ip is None and old_ip is not None:
            events.append(i18n.t("watch.public.lost", family=family_label, ip=old_ip))
        elif old_ip is not None and new_ip is not None:
            events.append(
                i18n.t(
                    "watch.public.changed",
                    family=family_label,
                    old=old_ip,
                    new=new_ip,
                )
            )

    for family in current.families:
        family_label = FAMILY_LABEL.get(family, "IPv%d" % family)
        old_http = previous.http.get(family)
        new_http = current.http.get(family)
        if old_http is not None or new_http is not None:
            old_text = https_state_text(old_http) if old_http is not None else "-"
            new_text = https_state_text(new_http) if new_http is not None else "-"
            if old_text != new_text:
                events.append(
                    i18n.t(
                        "watch.https.changed",
                        family=family_label,
                        old=old_text,
                        new=new_text,
                    )
                )
        old_ping = previous.ping.get(family)
        new_ping = current.ping.get(family)
        if old_ping is not None or new_ping is not None:
            old_text = ping_state_text(old_ping) if old_ping is not None else "-"
            new_text = ping_state_text(new_ping) if new_ping is not None else "-"
            if old_text != new_text:
                events.append(
                    i18n.t(
                        "watch.icmp.changed",
                        family=family_label,
                        old=old_text,
                        new=new_text,
                    )
                )

    return events
