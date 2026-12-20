import math
import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import List, Optional

WINDOWS = "windows"
MACOS = "macos"
LINUX = "linux"
TERMUX = "termux"

_DISPLAY = {
    WINDOWS: "Windows",
    MACOS: "macOS",
    LINUX: "Linux",
    TERMUX: "Android/Termux",
}


@dataclass(frozen=True)
class PingOutcome:
    ok: bool
    elapsed: float = 0.0
    tool: str = ""
    error: Optional[str] = None
    error_kind: Optional[str] = None


def os_name() -> str:
    if sys.platform.startswith("win"):
        return WINDOWS
    if sys.platform == "darwin":
        return MACOS
    if "com.termux" in os.environ.get("PREFIX", ""):
        return TERMUX
    return LINUX


def display_name(system: Optional[str] = None) -> str:
    return _DISPLAY.get(system or os_name(), "unknown")


def is_no_address_error(exc: BaseException) -> bool:
    code = getattr(exc, "errno", None)
    if code is None:
        return False
    candidates = {8, 11001, 11004}
    for name in ("EAI_NONAME", "EAI_NODATA", "EAI_ADDRFAMILY"):
        value = getattr(socket, name, None)
        if isinstance(value, int):
            candidates.add(value)
    return code in candidates


def ping_command(
    host: str,
    family: int,
    timeout: float,
    system: Optional[str] = None,
    interface: Optional[str] = None,
    source: Optional[str] = None,
) -> List[str]:
    if family not in (4, 6):
        raise ValueError("family must be 4 or 6")

    system = system or os_name()
    family_flag = "-4" if family == 4 else "-6"

    if system == WINDOWS:
        wait_ms = max(1, int(round(timeout * 1000)))
        command = ["ping", family_flag, "-n", "1", "-w", str(wait_ms)]
        if source:
            command.extend(["-S", source])
        command.append(host)
        return command

    if system == MACOS:
        command = ["ping6" if family == 6 else "ping", "-c", "1"]
        if interface or source:
            command.extend(["-I", interface or source or ""])
        command.append(host)
        return command

    wait_s = max(1, int(math.ceil(timeout)))
    command = ["ping", family_flag, "-c", "1", "-W", str(wait_s)]
    if interface or source:
        command.extend(["-I", interface or source or ""])
    command.append(host)
    return command


def _classify_return(system: str, output: str) -> str:
    text = output.lower()
    if "operation not permitted" in text or "access is denied" in text or "permission denied" in text:
        return "permission"
    if "requires root" in text or "not permitted" in text or "отказано" in text:
        return "permission"
    if (
        "could not find host" in text
        or "name or service not known" in text
        or "unknown host" in text
        or "temporary failure in name resolution" in text
        or "не удается найти узел" in text
    ):
        return "dns_failed"
    if "unreachable" in text or "недоступен" in text or "network is down" in text:
        return "unreachable"
    if "bad" in text and ("option" in text or "parameter" in text):
        return "usage_error"
    return "timeout"


def ping(
    host: str,
    family: int,
    timeout: float,
    system: Optional[str] = None,
    interface: Optional[str] = None,
    source: Optional[str] = None,
) -> PingOutcome:
    system = system or os_name()
    command = ping_command(
        host, family, timeout, system=system, interface=interface, source=source
    )
    started = time.perf_counter()
    env = None
    if system != WINDOWS:
        env = dict(os.environ)
        env["LC_ALL"] = "C"
        env["LANG"] = "C"

    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout + 1.0,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return PingOutcome(False, time.perf_counter() - started, command[0], "timeout", "timeout")
    except PermissionError as exc:
        return PingOutcome(False, time.perf_counter() - started, command[0], str(exc), "permission")
    except FileNotFoundError as exc:
        return PingOutcome(False, time.perf_counter() - started, command[0], str(exc), "tool_missing")
    except OSError as exc:
        return PingOutcome(False, time.perf_counter() - started, command[0], str(exc), "network_error")

    elapsed = time.perf_counter() - started
    raw = completed.stdout or b""
    if isinstance(raw, bytes):
        output = raw.decode("utf-8", "replace")
    else:
        output = str(raw)

    if completed.returncode == 0:
        return PingOutcome(True, elapsed, command[0], None, None)
    kind = _classify_return(system, output)
    detail = "code %d" % completed.returncode
    return PingOutcome(False, elapsed, command[0], detail, kind)
