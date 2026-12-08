import math
import os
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


def ping_command(host: str, family: int, timeout: float, system: Optional[str] = None) -> List[str]:
    if family not in (4, 6):
        raise ValueError("family must be 4 or 6")

    system = system or os_name()
    family_flag = "-4" if family == 4 else "-6"

    if system == WINDOWS:
        wait_ms = max(1, int(round(timeout * 1000)))
        return ["ping", family_flag, "-n", "1", "-w", str(wait_ms), host]

    if system == MACOS:
        if family == 6:
            return ["ping6", "-c", "1", host]
        return ["ping", "-c", "1", host]

    wait_s = max(1, int(math.ceil(timeout)))
    return ["ping", family_flag, "-c", "1", "-W", str(wait_s), host]


def ping(host: str, family: int, timeout: float, system: Optional[str] = None) -> PingOutcome:
    command = ping_command(host, family, timeout, system=system)
    started = time.perf_counter()

    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 1.0,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return PingOutcome(False, time.perf_counter() - started, command[0], "таймаут")
    except (FileNotFoundError, OSError) as exc:
        return PingOutcome(False, time.perf_counter() - started, command[0], str(exc))

    elapsed = time.perf_counter() - started
    if completed.returncode == 0:
        return PingOutcome(True, elapsed, command[0], None)
    return PingOutcome(False, elapsed, command[0], "код %d" % completed.returncode)
