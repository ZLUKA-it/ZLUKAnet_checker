import hashlib
import json
import os
import platform as _platform
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import __version__, platforms
from .i18n import t
from .models import SCHEMA_VERSION

DEFAULT_REPOSITORY = "ZLUKA-it/ZLUKAnet_checker"
DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_DOWNLOAD_BASE = "https://github.com"

API_TIMEOUT = 20.0
DOWNLOAD_TIMEOUT = 120.0
CHUNK_SIZE = 64 * 1024
MAX_RELEASES = 100

BINARY = "binary"
WHEEL = "wheel"
SOURCE = "source"

Log = Callable[[str], None]


class UpdateError(Exception):
    pass


class NetworkError(UpdateError):
    pass


class IntegrityError(UpdateError):
    pass


class NotSupported(UpdateError):
    pass


@dataclass(frozen=True)
class Release:
    version: str
    tag: str
    published: Optional[str] = None
    prerelease: bool = False
    assets: tuple = ()

    @property
    def date(self) -> str:
        text = self.published or ""
        return text[:10] if len(text) >= 10 else "-"


@dataclass(frozen=True)
class Target:
    os_tag: str
    arch_tag: str
    asset: str
    kind: str
    member: str = ""


@dataclass
class UpdateResult:
    current: str
    target: str
    status: str
    mode: str = ""
    asset: Optional[str] = None
    leftover: Optional[Path] = None

    def as_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "current": self.current,
            "target": self.target,
            "status": self.status,
            "mode": self.mode,
            "asset": self.asset,
            "repository": repository(),
        }
        if self.leftover is not None:
            payload["leftover"] = str(self.leftover)
        return payload


def repository() -> str:
    return os.environ.get("ZC_REPO") or DEFAULT_REPOSITORY


def api_base() -> str:
    return (os.environ.get("ZC_API_BASE") or DEFAULT_API_BASE).rstrip("/")


def download_base() -> str:
    return (os.environ.get("ZC_DOWNLOAD_BASE") or DEFAULT_DOWNLOAD_BASE).rstrip("/")


def user_agent() -> str:
    return "netcheck/%s (+https://github.com/%s)" % (__version__, repository())


def normalize_version(value: Optional[str]) -> str:
    text = (value or "").strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    return text


def version_key(value: str) -> tuple:
    text = normalize_version(value)
    for separator in ("-", "+"):
        text = text.split(separator, 1)[0]

    parts = []
    for chunk in text.split("."):
        digits = "".join(character for character in chunk if character.isdigit())
        parts.append(int(digits) if digits else 0)

    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def compare_versions(left: str, right: str) -> int:
    left_key = version_key(left)
    right_key = version_key(right)
    width = max(len(left_key), len(right_key))
    left_key = left_key + (0,) * (width - len(left_key))
    right_key = right_key + (0,) * (width - len(right_key))

    if left_key < right_key:
        return -1
    if left_key > right_key:
        return 1
    return 0


def is_newer(candidate: str, current: str) -> bool:
    return compare_versions(candidate, current) > 0


def host_of(url: str) -> str:
    return urllib.parse.urlsplit(url).netloc or url


def describe_http_error(url: str, exc: urllib.error.HTTPError) -> str:
    if exc.code == 404:
        return t("upd.not_found", url=url)

    if exc.code in (403, 429):
        headers = exc.headers or {}
        remaining = headers.get("X-RateLimit-Remaining")
        reset = headers.get("X-RateLimit-Reset")
        if remaining == "0" and reset:
            try:
                moment = time.strftime("%H:%M", time.localtime(int(reset)))
            except (TypeError, ValueError):
                moment = ""
            if moment:
                return t("upd.rate_limit", moment=moment)
        return t("upd.github_rejected", code=exc.code, url=url)

    return t("upd.http_status", code=exc.code, url=url)


def open_url(url: str, timeout: float, use_proxy: bool = True) -> Any:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": user_agent(),
            "Accept": "application/vnd.github+json",
        },
    )

    try:
        if use_proxy:
            return urllib.request.urlopen(request, timeout=timeout)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        raise NetworkError(describe_http_error(url, exc)) from exc
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise NetworkError(t("upd.timeout", host=host_of(url))) from exc
        raise NetworkError(t("upd.no_connection", host=host_of(url), reason=reason)) from exc
    except (socket.timeout, TimeoutError) as exc:
        raise NetworkError(t("upd.timeout", host=host_of(url))) from exc


def fetch_text(url: str, timeout: float = API_TIMEOUT, use_proxy: bool = True) -> str:
    with open_url(url, timeout, use_proxy=use_proxy) as response:
        return response.read().decode("utf-8", "replace")


def fetch_json(url: str, timeout: float = API_TIMEOUT, use_proxy: bool = True) -> Any:
    raw = fetch_text(url, timeout, use_proxy=use_proxy)
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise NetworkError(t("upd.invalid_json", host=host_of(url))) from exc


def releases_url(limit: int) -> str:
    per_page = max(1, min(int(limit), MAX_RELEASES))
    return "%s/repos/%s/releases?per_page=%d" % (api_base(), repository(), per_page)


def release_url(release: Release, name: str) -> str:
    tag = release.tag or ("v" + release.version)
    return "%s/%s/releases/download/%s/%s" % (
        download_base(),
        repository(),
        urllib.parse.quote(tag, safe=""),
        urllib.parse.quote(name, safe=""),
    )


def list_releases(
    include_prerelease: bool = False, limit: int = 30, use_proxy: bool = True
) -> List[Release]:
    payload = fetch_json(releases_url(limit), use_proxy=use_proxy)

    if not isinstance(payload, list):
        raise NetworkError(t("upd.unexpected_releases"))

    releases = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        if item.get("draft"):
            continue
        if item.get("prerelease") and not include_prerelease:
            continue

        tag = str(item.get("tag_name") or "")
        version = normalize_version(tag)
        if not version:
            continue

        assets = item.get("assets")
        names = tuple(
            str(asset.get("name") or "")
            for asset in assets
            if isinstance(asset, dict)
        ) if isinstance(assets, list) else ()

        releases.append(
            Release(
                version=version,
                tag=tag,
                published=item.get("published_at"),
                prerelease=bool(item.get("prerelease")),
                assets=names,
            )
        )

    releases.sort(key=lambda release: version_key(release.version), reverse=True)
    return releases


def latest_version_from_release(use_proxy: bool = True) -> str:
    text = fetch_text(
        "%s/%s/releases/latest/download/version.txt" % (download_base(), repository()),
        use_proxy=use_proxy,
    )
    version = normalize_version(text)
    if not version:
        raise NetworkError(t("upd.version_unknown"))
    return version


def resolve_release(
    requested: Optional[str] = None,
    include_prerelease: bool = False,
    use_proxy: bool = True,
) -> Release:
    if requested is not None:
        version = normalize_version(requested)
        if not version:
            raise UpdateError(t("upd.empty_version"))

        try:
            for release in list_releases(include_prerelease=True, limit=MAX_RELEASES, use_proxy=use_proxy):
                if compare_versions(release.version, version) == 0:
                    return release
        except NetworkError:
            pass

        return Release(version=version, tag="v" + version)

    try:
        releases = list_releases(include_prerelease=include_prerelease, limit=30, use_proxy=use_proxy)
    except NetworkError as error:
        try:
            version = latest_version_from_release(use_proxy=use_proxy)
        except NetworkError:
            raise UpdateError(t("upd.release_info_failed", error=error)) from error
        return Release(version=version, tag="v" + version)

    if not releases:
        raise UpdateError(t("upd.no_releases"))

    return releases[0]


def parse_sums(text: str) -> Dict[str, str]:
    result: Dict[str, str] = {}

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        parts = line.split(None, 1)
        if len(parts) != 2:
            continue

        digest = parts[0].strip().lower()
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            continue

        name = parts[1].strip().lstrip("*")
        if name.startswith("./"):
            name = name[2:]
        if name:
            result[name] = digest

    return result


def release_checksums(release: Release, use_proxy: bool = True) -> Dict[str, str]:
    return parse_sums(fetch_text(release_url(release, "SHA256SUMS"), use_proxy=use_proxy))


def download(
    url: str, destination: Path, expected_sha: Optional[str] = None, use_proxy: bool = True
) -> str:
    digest = hashlib.sha256()
    destination.parent.mkdir(parents=True, exist_ok=True)

    try:
        with open_url(url, DOWNLOAD_TIMEOUT, use_proxy=use_proxy) as response, open(destination, "wb") as handle:
            while True:
                chunk = response.read(CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                handle.write(chunk)
    except NetworkError:
        raise
    except OSError as exc:
        raise UpdateError(t("upd.save_failed", name=destination.name, error=exc)) from exc

    actual = digest.hexdigest()
    if expected_sha is not None and actual.lower() != expected_sha.lower():
        try:
            destination.unlink()
        except OSError:
            pass
        raise IntegrityError(t("upd.sha_mismatch", name=destination.name))

    return actual


def extract_member(archive: Path, member: str, destination: Path) -> Path:
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as bundle:
            for name in bundle.namelist():
                if Path(name).name != member:
                    continue
                with bundle.open(name) as source, open(destination, "wb") as handle:
                    shutil.copyfileobj(source, handle, CHUNK_SIZE)
                return destination
    else:
        with tarfile.open(archive, "r:gz") as bundle:
            for entry in bundle.getmembers():
                if not entry.isfile() or Path(entry.name).name != member:
                    continue
                source = bundle.extractfile(entry)
                if source is None:
                    continue
                with source, open(destination, "wb") as handle:
                    shutil.copyfileobj(source, handle, CHUNK_SIZE)
                return destination

    raise UpdateError(t("upd.member_missing", archive=archive.name, member=member))


def install_mode() -> str:
    if getattr(sys, "frozen", False):
        return BINARY

    package = Path(__file__).resolve().parent
    parts = {part.lower() for part in package.parts}
    if "site-packages" in parts or "dist-packages" in parts:
        return WHEEL

    return SOURCE


def current_binary() -> Path:
    executable = Path(sys.executable)
    try:
        return executable.resolve()
    except OSError:
        return executable


_ARCHES = {
    "x86_64": "x64",
    "amd64": "x64",
    "x64": "x64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "i386": "x86",
    "i486": "x86",
    "i586": "x86",
    "i686": "x86",
    "x86": "x86",
}


def arch_tag(machine: Optional[str] = None) -> Optional[str]:
    return _ARCHES.get((machine or _platform.machine()).lower())


def wheel_asset(version: str) -> str:
    return "zlukanet_checker-%s-py3-none-any.whl" % normalize_version(version)


def target_for(
    version: str,
    mode: str,
    system: Optional[str] = None,
    machine: Optional[str] = None,
) -> Target:
    version = normalize_version(version)

    if mode == WHEEL:
        return Target("any", "any", wheel_asset(version), WHEEL)

    system = system or platforms.os_name()
    arch = arch_tag(machine)

    if system == platforms.WINDOWS:
        if arch is None:
            raise NotSupported(t("upd.unknown_arch", machine=machine or _platform.machine()))
        if arch == "arm64":
            arch = "x64"
        return Target(
            "windows",
            arch,
            "netcheck-%s-windows-%s.zip" % (version, arch),
            BINARY,
            "netcheck.exe",
        )

    if system in (platforms.MACOS, platforms.LINUX):
        if arch not in ("x64", "arm64"):
            raise NotSupported(
                t(
                    "upd.no_package_pip",
                    system=platforms.display_name(system),
                    machine=machine or _platform.machine(),
                )
            )
        return Target(
            system,
            arch,
            "netcheck-%s-%s-%s.tar.gz" % (version, system, arch),
            BINARY,
            "netcheck",
        )

    raise NotSupported(t("upd.no_package_os", system=platforms.display_name(system)))


def _replace_posix(source: Path, destination: Path) -> None:
    staged = destination.with_name(destination.name + ".new")
    shutil.copy2(source, staged)
    os.chmod(staged, 0o755)
    os.replace(staged, destination)


def _replace_windows(source: Path, destination: Path) -> Optional[Path]:
    backup = destination.with_name("%s.old-%d" % (destination.name, os.getpid()))
    counter = 1
    while backup.exists():
        backup = destination.with_name(
            "%s.old-%d-%d" % (destination.name, os.getpid(), counter)
        )
        counter += 1

    had_previous = destination.exists()
    if had_previous:
        os.replace(destination, backup)

    try:
        shutil.copy2(source, destination)
    except BaseException:
        if had_previous:
            try:
                os.replace(backup, destination)
            except OSError:
                pass
        raise

    if not had_previous:
        return None

    try:
        backup.unlink()
    except OSError:
        return backup
    return None


def replace_binary(source: Path, destination: Path) -> Optional[Path]:
    destination.parent.mkdir(parents=True, exist_ok=True)

    try:
        if os.name == "nt":
            return _replace_windows(source, destination)
        _replace_posix(source, destination)
        return None
    except PermissionError as exc:
        raise UpdateError(t("upd.permission", path=destination)) from exc
    except OSError as exc:
        raise UpdateError(t("upd.replace_failed", path=destination, error=exc)) from exc


def stale_backups(executable: Optional[Path] = None) -> List[Path]:
    target = executable or current_binary()
    try:
        return sorted(target.parent.glob(target.name + ".old-*"))
    except OSError:
        return []


def cleanup_stale(executable: Optional[Path] = None) -> List[Path]:
    if install_mode() != BINARY:
        return []

    removed = []
    for path in stale_backups(executable):
        try:
            path.unlink()
        except OSError:
            break
        removed.append(path)
    return removed


def cleanup_quietly() -> None:
    try:
        cleanup_stale()
    except Exception:
        pass


def install_binary_release(
    release: Release,
    target: Target,
    workdir: Path,
    log: Log,
    use_proxy: bool = True,
) -> Optional[Path]:
    checksums = release_checksums(release, use_proxy=use_proxy)
    expected = checksums.get(target.asset)
    if expected is None:
        raise IntegrityError(t("upd.no_sums_entry", asset=target.asset))

    archive = workdir / target.asset
    log(t("upd.downloading", name=target.asset))
    download(release_url(release, target.asset), archive, expected, use_proxy=use_proxy)

    staged = workdir / target.member
    extract_member(archive, target.member, staged)
    if staged.stat().st_size == 0:
        raise IntegrityError(t("upd.empty_file", member=target.member))

    destination = current_binary()
    log(t("upd.installing", path=destination))
    return replace_binary(staged, destination)


def install_wheel_release(
    release: Release, target: Target, workdir: Path, log: Log, use_proxy: bool = True
) -> None:
    checksums = release_checksums(release, use_proxy=use_proxy)
    expected = checksums.get(target.asset)
    if expected is None:
        raise IntegrityError(t("upd.no_sums_entry", asset=target.asset))

    wheel = workdir / target.asset
    log(t("upd.downloading", name=target.asset))
    download(release_url(release, target.asset), wheel, expected, use_proxy=use_proxy)

    log(t("upd.installing_pip"))
    command = [
        sys.executable,
        "-m",
        "pip",
        "install",
        "--upgrade",
        "--force-reinstall",
        "--no-deps",
        str(wheel),
    ]

    try:
        completed = subprocess.run(command, capture_output=True, text=True)
    except OSError as exc:
        raise UpdateError(t("upd.pip_start_failed", error=exc)) from exc

    if completed.returncode != 0:
        lines = (completed.stderr or completed.stdout or "").strip().splitlines()
        detail = lines[-1] if lines else t("upd.pip_exit_code", code=completed.returncode)
        raise UpdateError(t("upd.pip_failed", detail=detail))


def perform_update(
    requested: Optional[str] = None,
    check: bool = False,
    force: bool = False,
    include_prerelease: bool = False,
    log: Optional[Log] = None,
    system: Optional[str] = None,
    machine: Optional[str] = None,
    use_proxy: bool = True,
) -> UpdateResult:
    notify: Log = log or (lambda message: None)
    mode = install_mode()
    current = __version__

    if mode == SOURCE and not check:
        raise NotSupported(t("upd.source_mode"))

    release = resolve_release(requested, include_prerelease=include_prerelease, use_proxy=use_proxy)
    target = target_for(release.version, mode, system=system, machine=machine)

    result = UpdateResult(
        current=current,
        target=release.version,
        status="current",
        mode=mode,
        asset=target.asset,
    )

    if check:
        result.status = "available" if is_newer(release.version, current) else "current"
        return result

    comparison = compare_versions(release.version, current)
    if comparison == 0 and not force:
        result.status = "current"
        return result
    if comparison < 0 and not force:
        raise UpdateError(
            t("upd.older_needs_force", target=release.version, current=current)
        )

    workdir = Path(tempfile.mkdtemp(prefix="netcheck-update-"))
    try:
        if target.kind == WHEEL:
            install_wheel_release(release, target, workdir, notify, use_proxy=use_proxy)
            leftover = None
        else:
            leftover = install_binary_release(release, target, workdir, notify, use_proxy=use_proxy)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    result.status = "updated"
    result.leftover = leftover
    return result
