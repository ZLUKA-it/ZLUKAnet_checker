import errno
import ipaddress
import socket
import struct
from dataclasses import dataclass
from typing import Any, Dict, Optional

from . import platforms

WINDOWS_IP_UNICAST_IF = 31
WINDOWS_IPV6_UNICAST_IF = 31


@dataclass(frozen=True)
class InterfaceBinding:
    name: str
    index: int = 0
    ipv4: Optional[str] = None
    ipv6: Optional[str] = None
    ipv6_scope: int = 0

    def as_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "index": self.index}

    def source_for(self, family: int) -> Optional[str]:
        return self.ipv4 if family == 4 else self.ipv6

    def has_family(self, family: int) -> bool:
        return bool(self.source_for(family))


def _entry_address(entry: Any) -> str:
    if not isinstance(entry, dict):
        return ""
    return str(entry.get("address") or "").strip()


def select_interface(local: Any, value: str) -> Optional[Dict[str, Any]]:
    if local is None:
        return None
    text = str(value or "").strip()
    if not text:
        return None
    interfaces = list(getattr(local, "interfaces", []) or [])
    for iface in interfaces:
        if str(iface.get("name") or "") == text:
            return iface
    folded = text.casefold()
    matches = [
        iface for iface in interfaces if str(iface.get("name") or "").casefold() == folded
    ]
    if len(matches) == 1:
        return matches[0]
    if text.isdigit():
        for iface in interfaces:
            if int(iface.get("index") or 0) == int(text):
                return iface
    address_text = text.split("%", 1)[0].split("/", 1)[0]
    try:
        ipaddress.ip_address(address_text)
    except ValueError:
        return None
    for iface in interfaces:
        for key in ("ipv4", "ipv6"):
            for entry in iface.get(key) or []:
                if _entry_address(entry) == address_text:
                    return iface
    return None


def make_binding(iface: Dict[str, Any]) -> InterfaceBinding:
    ipv4 = None
    for entry in iface.get("ipv4") or []:
        address = _entry_address(entry)
        if address:
            ipv4 = address
            break

    entries = [entry for entry in (iface.get("ipv6") or []) if _entry_address(entry)]
    ordered = [entry for entry in entries if not entry.get("link_local")]
    ordered.extend(entry for entry in entries if entry.get("link_local"))
    ipv6 = None
    ipv6_scope = 0
    if ordered:
        chosen = ordered[0]
        ipv6 = _entry_address(chosen)
        if chosen.get("link_local") or ipv6.lower().startswith("fe80:"):
            ipv6_scope = int(iface.get("index") or 0)
    if ipv6 and ipv6_scope == 0 and ipv6.lower().startswith("fe80:"):
        try:
            ipv6_scope = int(socket.if_nametoindex(str(iface.get("name") or "")))
        except (OSError, AttributeError):
            ipv6_scope = 0

    return InterfaceBinding(
        name=str(iface.get("name") or ""),
        index=int(iface.get("index") or 0),
        ipv4=ipv4,
        ipv6=ipv6,
        ipv6_scope=ipv6_scope,
    )


def _bind_source(sock: socket.socket, family: int, bind: InterfaceBinding) -> None:
    if family == 4:
        sock.bind((bind.ipv4, 0))
        return
    address = bind.ipv6 or ""
    scope = bind.ipv6_scope if address.lower().startswith("fe80:") else 0
    sock.bind((address, 0, 0, scope))


def bind_socket(sock: socket.socket, family: int, bind: Optional[InterfaceBinding]) -> bool:
    if bind is None:
        return False
    source = bind.source_for(family)
    if not source:
        raise OSError(
            errno.EADDRNOTAVAIL,
            "interface %s has no IPv%d address" % (bind.name, 4 if family == 4 else 6),
        )

    system = platforms.os_name()
    if system == platforms.WINDOWS and bind.index:
        try:
            if family == 4:
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    WINDOWS_IP_UNICAST_IF,
                    struct.pack("I", socket.htonl(bind.index)),
                )
            else:
                sock.setsockopt(
                    socket.IPPROTO_IPV6,
                    WINDOWS_IPV6_UNICAST_IF,
                    struct.pack("I", bind.index),
                )
            return True
        except (OSError, AttributeError):
            pass

    if system == platforms.LINUX and hasattr(socket, "SO_BINDTODEVICE"):
        try:
            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_BINDTODEVICE,
                bind.name.encode("utf-8") + b"\0",
            )
        except (OSError, AttributeError):
            pass

    _bind_source(sock, family, bind)
    return True
