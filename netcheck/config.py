import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from . import platforms

CONFIG_FILE = "config.json"


def config_dir() -> Path:
    override = os.environ.get("NETCHECK_CONFIG")
    if override:
        path = Path(override).expanduser()
        return path if path.suffix.lower() == ".json" else path / CONFIG_FILE

    system = platforms.os_name()
    if system == platforms.WINDOWS:
        base = os.environ.get("APPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Roaming"
        return root / "ZLUKA" / "NetChecker"
    if system == platforms.MACOS:
        return Path.home() / "Library" / "Application Support" / "ZLUKA" / "NetChecker"

    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base).expanduser() if base else Path.home() / ".config"
    return root / "netcheck"


def config_path() -> Path:
    override = os.environ.get("NETCHECK_CONFIG")
    if override:
        path = Path(override).expanduser()
        return path if path.suffix.lower() == ".json" else path / CONFIG_FILE
    return config_dir() / CONFIG_FILE


def load_config() -> Dict[str, Any]:
    path = config_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def save_config(payload: Dict[str, Any]) -> None:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix="config.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def saved_language() -> Optional[str]:
    value = load_config().get("language")
    if isinstance(value, str):
        value = value.strip().lower()
        if value in ("ru", "en"):
            return value
    return None


def save_language(language: str) -> None:
    payload = load_config()
    payload["language"] = language
    save_config(payload)
