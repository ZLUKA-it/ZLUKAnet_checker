import ctypes
import ipaddress
import json
import re
import socket
import struct
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from .models import LocalInfo
from .platforms import LINUX, MACOS, TERMUX, WINDOWS, os_name


def _interface_index(name: str) -> int:
    try:
        return int(socket.if_nametoindex(name))
    except (OSError, AttributeError):
        return 0

AF_INET = 2
AF_INET6 = 23
AF_UNSPEC = 0
ERROR_BUFFER_OVERFLOW = 111
GAA_FLAG_INCLUDE_GATEWAYS = 0x0080
IF_TYPE_SOFTWARE_LOOPBACK = 24
IF_OPER_STATUS_UP = 1


def _run(args: List[str], timeout: float = 3.0) -> Optional[str]:
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace")


def _parse_ip(value: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return None


def _primary_from_sockets() -> Optional[str]:
    for family, target in (
        (socket.AF_INET, ("1.1.1.1", 53)),
        (socket.AF_INET6, ("2606:4700:4700::1111", 53)),
    ):
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.settimeout(0.2)
            sock.connect(target)
            return sock.getsockname()[0]
        except OSError:
            continue
        finally:
            if sock is not None:
                sock.close()
    return None


def _match_primary(interfaces: List[Dict[str, Any]]) -> Optional[str]:
    local_ip = _primary_from_sockets()
    if local_ip:
        for iface in interfaces:
            for entry in iface["ipv4"] + iface["ipv6"]:
                if entry["address"] == local_ip:
                    return iface["name"]
    for iface in interfaces:
        if iface["gateways"]:
            return iface["name"]
    return interfaces[0]["name"] if interfaces else None


# ---- Windows ----


class _SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class _UNICAST_ADDRESS(ctypes.Structure):
    pass


_UNICAST_ADDRESS._fields_ = [
    ("Alignment", ctypes.c_ulonglong),
    ("Next", ctypes.POINTER(_UNICAST_ADDRESS)),
    ("Address", _SOCKET_ADDRESS),
    ("PrefixOrigin", ctypes.c_int),
    ("SuffixOrigin", ctypes.c_int),
    ("DadState", ctypes.c_int),
    ("ValidLifetime", ctypes.c_ulong),
    ("PreferredLifetime", ctypes.c_ulong),
    ("LeaseLifetime", ctypes.c_ulong),
    ("OnLinkPrefixLength", ctypes.c_uint8),
]


class _ADDRESS_NODE(ctypes.Structure):
    pass


_ADDRESS_NODE._fields_ = [
    ("Alignment", ctypes.c_ulonglong),
    ("Next", ctypes.POINTER(_ADDRESS_NODE)),
    ("Address", _SOCKET_ADDRESS),
]


class _ADAPTER_ADDRESSES(ctypes.Structure):
    pass


_ADAPTER_ADDRESSES._fields_ = [
    ("Length", ctypes.c_ulong),
    ("IfIndex", ctypes.c_ulong),
    ("Next", ctypes.POINTER(_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.POINTER(_ADDRESS_NODE)),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", ctypes.c_ulong),
    ("Flags", ctypes.c_ulong),
    ("Mtu", ctypes.c_ulong),
    ("IfType", ctypes.c_int),
    ("OperStatus", ctypes.c_int),
    ("Ipv6IfIndex", ctypes.c_ulong),
    ("ZoneIndices", ctypes.c_ulong * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_ulonglong),
    ("ReceiveLinkSpeed", ctypes.c_ulonglong),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", ctypes.POINTER(_ADDRESS_NODE)),
]


def _sockaddr_address(sockaddr: _SOCKET_ADDRESS) -> Optional[Tuple[int, str]]:
    if not sockaddr.lpSockaddr or sockaddr.iSockaddrLength < 2:
        return None
    raw = ctypes.string_at(sockaddr.lpSockaddr, min(sockaddr.iSockaddrLength, 28))
    family = struct.unpack_from("<H", raw, 0)[0]
    if family == AF_INET and len(raw) >= 8:
        return 4, socket.inet_ntop(socket.AF_INET, raw[4:8])
    if family == AF_INET6 and len(raw) >= 24:
        return 6, socket.inet_ntop(socket.AF_INET6, raw[8:24])
    return None


def _walk_addresses(node: Any) -> List[Tuple[int, str]]:
    values: List[Tuple[int, str]] = []
    current = node
    seen = 0
    while current and seen < 64:
        seen += 1
        decoded = _sockaddr_address(current.contents.Address)
        if decoded is not None:
            values.append(decoded)
        current = current.contents.Next
    return values


def _collect_windows() -> Optional[LocalInfo]:
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi")
        get_adapters = iphlpapi.GetAdaptersAddresses
        get_adapters.restype = ctypes.c_ulong
        get_adapters.argtypes = [
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ulong),
        ]
    except (OSError, AttributeError):
        return None

    size = ctypes.c_ulong(16 * 1024)
    buffer = None
    for _ in range(5):
        buffer = ctypes.create_string_buffer(size.value)
        result = get_adapters(
            AF_UNSPEC,
            GAA_FLAG_INCLUDE_GATEWAYS,
            None,
            buffer,
            ctypes.byref(size),
        )
        if result == ERROR_BUFFER_OVERFLOW:
            continue
        if result != 0:
            return None
        break
    else:
        return None

    interfaces: List[Dict[str, Any]] = []
    dns_servers: List[str] = []
    adapter = ctypes.cast(buffer, ctypes.POINTER(_ADAPTER_ADDRESSES))
    seen = 0
    while adapter and seen < 64:
        seen += 1
        item = adapter.contents
        try:
            name = item.FriendlyName or ""
            if item.OperStatus == IF_OPER_STATUS_UP and item.IfType != IF_TYPE_SOFTWARE_LOOPBACK:
                ipv4: List[Dict[str, Any]] = []
                ipv6: List[Dict[str, Any]] = []
                unicast = item.FirstUnicastAddress
                count = 0
                while unicast and count < 64:
                    count += 1
                    decoded = _sockaddr_address(unicast.contents.Address)
                    if decoded is not None:
                        family, address = decoded
                        prefix = int(unicast.contents.OnLinkPrefixLength)
                        if family == 4:
                            ipv4.append({"address": address, "prefix": prefix})
                        else:
                            parsed = _parse_ip(address)
                            link_local = bool(parsed and parsed.is_link_local)
                            ipv6.append(
                                {"address": address, "prefix": prefix, "link_local": link_local}
                            )
                    unicast = unicast.contents.Next

                gateways: List[str] = []
                for family, address in _walk_addresses(item.FirstGatewayAddress):
                    if family == 4:
                        gateways.append(address)
                    elif not (family == 6 and address == "::"):
                        gateways.append(address)

                for _, address in _walk_addresses(item.FirstDnsServerAddress):
                    if address not in dns_servers:
                        dns_servers.append(address)

                interfaces.append(
                    {
                        "name": name,
                        "index": int(item.IfIndex),
                        "up": True,
                        "mtu": int(item.Mtu),
                        "ipv4": ipv4,
                        "ipv6": ipv6,
                        "gateways": gateways,
                    }
                )
        except (ValueError, OSError, ctypes.ArgumentError):
            pass
        adapter = item.Next

    if not interfaces:
        return None
    return LocalInfo(primary=_match_primary(interfaces), interfaces=interfaces, dns_servers=dns_servers)


# ---- Linux / Termux ----


def _hex_ipv4(value: str) -> Optional[str]:
    try:
        return socket.inet_ntoa(struct.pack("<L", int(value, 16)))
    except (ValueError, struct.error, OSError):
        return None


def _linux_interfaces_ip() -> Optional[List[Dict[str, Any]]]:
    output = _run(["ip", "-j", "addr"])
    if not output:
        return None
    try:
        data = json.loads(output)
    except ValueError:
        return None
    if not isinstance(data, list):
        return None
    interfaces: List[Dict[str, Any]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        name = entry.get("ifname")
        if not name:
            continue
        flags = entry.get("flags") or []
        up_flag = any(flag == "UP" for flag in flags)
        if "LOOPBACK" in flags or str(name) == "lo":
            continue
        ipv4: List[Dict[str, Any]] = []
        ipv6: List[Dict[str, Any]] = []
        for addr in entry.get("addr_info") or []:
            if not isinstance(addr, dict):
                continue
            local = addr.get("local")
            if not local:
                continue
            prefix = int(addr.get("prefixlen") or 0)
            family = addr.get("family")
            if family == "inet":
                ipv4.append({"address": local, "prefix": prefix})
            elif family == "inet6":
                parsed = _parse_ip(local)
                link_local = bool(parsed and parsed.is_link_local) or addr.get("scope") == "link"
                ipv6.append({"address": local, "prefix": prefix, "link_local": link_local})
        interfaces.append(
            {
                "name": name,
                "index": int(entry.get("ifindex") or 0),
                "up": bool(up_flag),
                "mtu": int(entry.get("mtu") or 0),
                "ipv4": ipv4,
                "ipv6": ipv6,
                "gateways": [],
            }
        )
    return interfaces


def _linux_fallback_interfaces() -> List[Dict[str, Any]]:
    by_name: Dict[str, Dict[str, Any]] = {}
    try:
        with open("/proc/net/if_inet6", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 6:
                    continue
                raw_hex, _, prefix_hex, _, _, name = parts[:6]
                try:
                    address = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(raw_hex))
                    prefix = int(prefix_hex, 16)
                except (ValueError, OSError):
                    continue
                entry = by_name.setdefault(
                    name,
                    {
                        "name": name,
                        "index": _interface_index(name),
                        "up": True,
                        "mtu": 0,
                        "ipv4": [],
                        "ipv6": [],
                        "gateways": [],
                    },
                )
                parsed = _parse_ip(address)
                entry["ipv6"].append(
                    {"address": address, "prefix": prefix, "link_local": bool(parsed and parsed.is_link_local)}
                )
    except OSError:
        pass
    return list(by_name.values())


def _linux_routes(interfaces: List[Dict[str, Any]]) -> Optional[str]:
    by_name = {iface["name"]: iface for iface in interfaces}
    primary = None
    best_metric = None
    try:
        with open("/proc/net/route", "r", encoding="utf-8", errors="replace") as handle:
            next(handle, None)
            for line in handle:
                parts = line.split()
                if len(parts) < 8:
                    continue
                name, destination, gateway, _, _, _, metric, mask = parts[:8]
                if destination != "00000000" or mask != "00000000":
                    continue
                iface = by_name.get(name)
                if iface is None:
                    continue
                parsed_gateway = _hex_ipv4(gateway)
                if parsed_gateway and parsed_gateway not in iface["gateways"]:
                    iface["gateways"].append(parsed_gateway)
                try:
                    value = int(metric)
                except ValueError:
                    value = 0
                if best_metric is None or value < best_metric:
                    best_metric = value
                    primary = name
    except OSError:
        pass
    try:
        with open("/proc/net/ipv6_route", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 10:
                    continue
                dest, dest_prefix, _, _, next_hop, metric, _, _, _, name = parts[:10]
                iface = by_name.get(name)
                if iface is None:
                    continue
                if dest == "0" * 32 and dest_prefix == "00":
                    if next_hop != "0" * 32:
                        try:
                            address = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(next_hop))
                            if address != "::" and address not in iface["gateways"]:
                                iface["gateways"].append(address)
                        except (ValueError, OSError):
                            pass
                    if primary is None:
                        primary = name
    except OSError:
        pass
    return primary


def _collect_linux() -> Optional[LocalInfo]:
    interfaces = _linux_interfaces_ip()
    if interfaces is None:
        interfaces = _linux_fallback_interfaces()
    if not interfaces:
        return None
    interface_primary = _linux_routes(interfaces)
    dns_servers: List[str] = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    address = parts[1].split("%", 1)[0]
                    if _parse_ip(address) and address not in dns_servers:
                        dns_servers.append(address)
    except OSError:
        pass
    if not dns_servers:
        for prop in ("net.dns1", "net.dns2"):
            value = _run(["getprop", prop])
            if value:
                address = value.strip().split("%", 1)[0]
                if _parse_ip(address) and address not in dns_servers:
                    dns_servers.append(address)
    primary = interface_primary or _match_primary(interfaces)
    return LocalInfo(primary=primary, interfaces=interfaces, dns_servers=dns_servers)


# ---- macOS ----


def _macos_interfaces() -> List[Dict[str, Any]]:
    output = _run(["ifconfig", "-a"])
    if not output:
        return []
    interfaces: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for line in output.splitlines():
        if line and not line[0].isspace():
            header = re.match(r"^([^\s:]+):\s+flags=\w+(?:<([^>]*)>)?(?:\s+mtu\s+(\d+))?", line)
            if not header:
                current = None
                continue
            name = header.group(1)
            flags = header.group(2) or ""
            if "LOOPBACK" in flags.split(",") or name == "lo0":
                current = None
                continue
            current = {
                "name": name,
                "index": _interface_index(name),
                "up": "UP" in flags.split(","),
                "mtu": int(header.group(3) or 0),
                "ipv4": [],
                "ipv6": [],
                "gateways": [],
            }
            interfaces.append(current)
            continue
        if current is None:
            continue
        stripped = line.strip()
        tokens = stripped.split()
        if not tokens:
            continue
        if tokens[0] == "inet" and len(tokens) >= 4 and tokens[2] == "netmask":
            address = tokens[1]
            netmask = tokens[3]
            try:
                mask_value = int(netmask, 16) if netmask.startswith("0x") else int(ipaddress.IPv4Address(netmask))
                prefix = bin(mask_value & 0xFFFFFFFF).count("1")
            except ValueError:
                prefix = 0
            current["ipv4"].append({"address": address, "prefix": prefix})
        elif tokens[0] == "inet6" and len(tokens) >= 2:
            address = tokens[1].split("%", 1)[0]
            prefix = 0
            if "prefixlen" in tokens:
                index = tokens.index("prefixlen")
                if index + 1 < len(tokens):
                    try:
                        prefix = int(tokens[index + 1])
                    except ValueError:
                        prefix = 0
            parsed = _parse_ip(address)
            current["ipv6"].append(
                {"address": address, "prefix": prefix, "link_local": bool(parsed and parsed.is_link_local)}
            )
    return interfaces


def _macos_routes(interfaces: List[Dict[str, Any]]) -> Optional[str]:
    output = _run(["netstat", "-rn"])
    if not output:
        return None
    by_name = {iface["name"]: iface for iface in interfaces}
    primary = None
    for line in output.splitlines():
        tokens = line.split()
        if len(tokens) < 4 or tokens[0] != "default":
            continue
        gateway = tokens[1]
        iface_name = tokens[3]
        if iface_name not in by_name:
            for token in tokens[2:]:
                if token in by_name:
                    iface_name = token
                    break
        iface = by_name.get(iface_name)
        if iface is None:
            continue
        clean_gateway = gateway.split("%", 1)[0]
        if _parse_ip(clean_gateway) and clean_gateway != "::" and clean_gateway not in iface["gateways"]:
            iface["gateways"].append(clean_gateway)
        if primary is None:
            primary = iface_name
    return primary


def _collect_macos() -> Optional[LocalInfo]:
    interfaces = _macos_interfaces()
    if not interfaces:
        return None
    primary = _macos_routes(interfaces) or _match_primary(interfaces)
    dns_servers: List[str] = []
    output = _run(["scutil", "--dns"]) or ""
    for match in re.finditer(r"nameserver\[\d+\]\s*:\s*(\S+)", output):
        address = match.group(1).split("%", 1)[0]
        if _parse_ip(address) and address not in dns_servers:
            dns_servers.append(address)
    return LocalInfo(primary=primary, interfaces=interfaces, dns_servers=dns_servers)


def collect_local() -> Optional[LocalInfo]:
    system = os_name()
    try:
        if system == WINDOWS:
            return _collect_windows()
        if system in (LINUX, TERMUX):
            return _collect_linux()
        if system == MACOS:
            return _collect_macos()
    except Exception:
        return None
    return None
