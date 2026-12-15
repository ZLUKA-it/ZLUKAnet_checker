import hashlib
import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from netcheck import __version__, update

NEWER = "99.0.0"
OLDER = "0.0.1"


class VersionTests(unittest.TestCase):
    def test_prefix_is_stripped(self):
        self.assertEqual(update.normalize_version("v1.2.3"), "1.2.3")
        self.assertEqual(update.normalize_version("  V1.2.3 "), "1.2.3")

    def test_trailing_zeros_are_equal(self):
        self.assertEqual(update.compare_versions("0.1", "0.1.0"), 0)

    def test_numeric_comparison(self):
        self.assertGreater(update.compare_versions("0.10.0", "0.9.0"), 0)
        self.assertLess(update.compare_versions("1.0.0", "1.0.1"), 0)

    def test_prerelease_suffix_is_ignored(self):
        self.assertEqual(update.compare_versions("1.0.0-rc1", "1.0.0"), 0)

    def test_is_newer(self):
        self.assertTrue(update.is_newer(NEWER, __version__))
        self.assertFalse(update.is_newer(OLDER, __version__))
        self.assertFalse(update.is_newer(__version__, __version__))


class SumsTests(unittest.TestCase):
    def test_parses_standard_output(self):
        digest = "a" * 64
        sums = update.parse_sums("%s  netcheck-0.1.0-linux-x64.tar.gz\n" % digest)
        self.assertEqual(sums["netcheck-0.1.0-linux-x64.tar.gz"], digest)

    def test_parses_binary_marker_and_relative_path(self):
        first = "b" * 64
        second = "c" * 64
        text = "%s *archive.zip\n%s  ./archive.zip\n" % (first, second)
        sums = update.parse_sums(text)
        self.assertEqual(sums["archive.zip"], second)

    def test_ignores_broken_lines(self):
        sums = update.parse_sums("not-a-hash  file\n\n# comment\n")
        self.assertEqual(sums, {})

    def test_uppercase_hash_is_normalized(self):
        digest = "D" * 64
        sums = update.parse_sums("%s  file.zip" % digest)
        self.assertEqual(sums["file.zip"], digest.lower())


class TargetTests(unittest.TestCase):
    def test_windows_x64(self):
        target = update.target_for("1.0.0", update.BINARY, system="windows", machine="AMD64")
        self.assertEqual(target.asset, "netcheck-1.0.0-windows-x64.zip")
        self.assertEqual(target.member, "netcheck.exe")
        self.assertEqual(target.arch_tag, "x64")

    def test_windows_x86(self):
        target = update.target_for("1.0.0", update.BINARY, system="windows", machine="x86")
        self.assertEqual(target.asset, "netcheck-1.0.0-windows-x86.zip")

    def test_windows_arm64_uses_emulation_build(self):
        target = update.target_for("1.0.0", update.BINARY, system="windows", machine="ARM64")
        self.assertEqual(target.arch_tag, "x64")

    def test_linux_arm64(self):
        target = update.target_for("1.0.0", update.BINARY, system="linux", machine="aarch64")
        self.assertEqual(target.asset, "netcheck-1.0.0-linux-arm64.tar.gz")
        self.assertEqual(target.member, "netcheck")

    def test_macos_arm64(self):
        target = update.target_for("1.0.0", update.BINARY, system="macos", machine="arm64")
        self.assertEqual(target.asset, "netcheck-1.0.0-macos-arm64.tar.gz")

    def test_unsupported_linux_arch_asks_for_pip(self):
        with self.assertRaises(update.NotSupported):
            update.target_for("1.0.0", update.BINARY, system="linux", machine="mips")

    def test_termux_binary_is_refused(self):
        with self.assertRaises(update.NotSupported):
            update.target_for("1.0.0", update.BINARY, system="termux", machine="aarch64")

    def test_wheel_mode_uses_platform_independent_asset(self):
        target = update.target_for("1.2.3", update.WHEEL, system="linux", machine="mips")
        self.assertEqual(target.asset, "zlukanet_checker-1.2.3-py3-none-any.whl")
        self.assertEqual(target.kind, update.WHEEL)


class ReleaseParsingTests(unittest.TestCase):
    def test_filters_drafts_and_prereleases(self):
        payload = [
            {"tag_name": "v99.0.0", "prerelease": True, "assets": []},
            {"tag_name": "v1.0.0", "prerelease": False, "assets": []},
            {"tag_name": "v2.0.0", "draft": True, "assets": []},
        ]
        with mock.patch.object(update, "fetch_json", return_value=payload):
            releases = update.list_releases()
        self.assertEqual([release.version for release in releases], ["1.0.0"])

    def test_sorted_by_version(self):
        payload = [
            {"tag_name": "v0.9.0", "assets": []},
            {"tag_name": "v0.10.0", "assets": []},
            {"tag_name": "v0.2.0", "assets": []},
        ]
        with mock.patch.object(update, "fetch_json", return_value=payload):
            releases = update.list_releases()
        self.assertEqual([release.version for release in releases], ["0.10.0", "0.9.0", "0.2.0"])

    def test_assets_are_collected(self):
        payload = [{"tag_name": "v1.0.0", "assets": [{"name": "a.zip"}, {"name": "b.whl"}]}]
        with mock.patch.object(update, "fetch_json", return_value=payload):
            releases = update.list_releases()
        self.assertEqual(releases[0].assets, ("a.zip", "b.whl"))

    def test_date_is_trimmed(self):
        release = update.Release("1.0.0", "v1.0.0", published="2026-01-02T10:00:00Z")
        self.assertEqual(release.date, "2026-01-02")
        self.assertEqual(update.Release("1.0.0", "v1.0.0").date, "-")

    def test_non_list_payload_is_rejected(self):
        with mock.patch.object(update, "fetch_json", return_value={"message": "bad"}):
            with self.assertRaises(update.NetworkError):
                update.list_releases()

    def test_empty_repository(self):
        with mock.patch.object(update, "fetch_json", return_value=[]):
            with self.assertRaises(update.UpdateError):
                update.resolve_release()


class ResolveTests(unittest.TestCase):
    def test_exact_version_from_api(self):
        releases = [update.Release("2.0.0", "v2.0.0"), update.Release("1.5.0", "release-1.5.0")]
        with mock.patch.object(update, "list_releases", return_value=releases):
            release = update.resolve_release("1.5.0")
        self.assertEqual(release.tag, "release-1.5.0")

    def test_exact_version_without_api(self):
        with mock.patch.object(update, "list_releases", side_effect=update.NetworkError("down")):
            release = update.resolve_release("v1.5.0")
        self.assertEqual(release.version, "1.5.0")
        self.assertEqual(release.tag, "v1.5.0")

    def test_latest_from_api(self):
        releases = [update.Release("2.0.0", "v2.0.0"), update.Release("1.0.0", "v1.0.0")]
        with mock.patch.object(update, "list_releases", return_value=releases):
            release = update.resolve_release()
        self.assertEqual(release.version, "2.0.0")

    def test_latest_falls_back_to_version_file(self):
        with mock.patch.object(update, "list_releases", side_effect=update.NetworkError("403")):
            with mock.patch.object(update, "latest_version_from_release", return_value="3.1.0"):
                release = update.resolve_release()
        self.assertEqual(release.version, "3.1.0")

    def test_latest_reports_network_failure(self):
        with mock.patch.object(update, "list_releases", side_effect=update.NetworkError("403")):
            with mock.patch.object(
                update, "latest_version_from_release", side_effect=update.NetworkError("404")
            ):
                with self.assertRaises(update.UpdateError):
                    update.resolve_release()


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload
        self._offset = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._payload)
        chunk = self._payload[self._offset:self._offset + size]
        self._offset += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.workdir = Path(tempfile.mkdtemp(prefix="netcheck-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.workdir, ignore_errors=True))

    def test_download_returns_matching_hash(self):
        payload = b"netcheck binary"
        destination = self.workdir / "asset.bin"
        with mock.patch.object(update, "open_url", return_value=_FakeResponse(payload)):
            digest = update.download("https://example.invalid/asset.bin", destination)
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
        self.assertEqual(destination.read_bytes(), payload)

    def test_mismatched_hash_removes_file(self):
        payload = b"netcheck binary"
        destination = self.workdir / "asset.bin"
        with mock.patch.object(update, "open_url", return_value=_FakeResponse(payload)):
            with self.assertRaises(update.IntegrityError):
                update.download("https://example.invalid/asset.bin", destination, "0" * 64)
        self.assertFalse(destination.exists())

    def test_expected_hash_is_accepted(self):
        payload = b"data"
        destination = self.workdir / "asset.bin"
        digest = hashlib.sha256(payload).hexdigest()
        with mock.patch.object(update, "open_url", return_value=_FakeResponse(payload)):
            self.assertEqual(
                update.download("https://example.invalid/asset.bin", destination, digest.upper()),
                digest,
            )


class ExtractTests(unittest.TestCase):
    def setUp(self):
        self.workdir = Path(tempfile.mkdtemp(prefix="netcheck-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.workdir, ignore_errors=True))

    def test_zip_member(self):
        archive = self.workdir / "bundle.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("netcheck.exe", b"MZ")
        destination = self.workdir / "out.exe"
        update.extract_member(archive, "netcheck.exe", destination)
        self.assertEqual(destination.read_bytes(), b"MZ")

    def test_tar_member(self):
        archive = self.workdir / "bundle.tar.gz"
        payload = b"\x7fELF"
        with tarfile.open(archive, "w:gz") as bundle:
            info = tarfile.TarInfo("netcheck")
            info.size = len(payload)
            bundle.addfile(info, io.BytesIO(payload))
        destination = self.workdir / "out"
        update.extract_member(archive, "netcheck", destination)
        self.assertEqual(destination.read_bytes(), payload)

    def test_missing_member(self):
        archive = self.workdir / "bundle.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("other", b"x")
        with self.assertRaises(update.UpdateError):
            update.extract_member(archive, "netcheck.exe", self.workdir / "out")

    def test_nested_member_is_found_by_basename(self):
        archive = self.workdir / "bundle.tar.gz"
        payload = b"bin"
        with tarfile.open(archive, "w:gz") as bundle:
            info = tarfile.TarInfo("some/dir/netcheck")
            info.size = len(payload)
            bundle.addfile(info, io.BytesIO(payload))
        destination = self.workdir / "out"
        update.extract_member(archive, "netcheck", destination)
        self.assertEqual(destination.read_bytes(), payload)


class ReplaceTests(unittest.TestCase):
    def setUp(self):
        self.workdir = Path(tempfile.mkdtemp(prefix="netcheck-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.workdir, ignore_errors=True))
        self.source = self.workdir / "new.bin"
        self.source.write_bytes(b"new")
        self.destination = self.workdir / "netcheck.bin"
        self.destination.write_bytes(b"old")

    def test_posix_replacement(self):
        update._replace_posix(self.source, self.destination)
        self.assertEqual(self.destination.read_bytes(), b"new")
        self.assertFalse((self.workdir / "netcheck.bin.new").exists())

    def test_windows_replacement_replaces_content(self):
        leftover = update._replace_windows(self.source, self.destination)
        self.assertEqual(self.destination.read_bytes(), b"new")
        if leftover is not None:
            self.assertEqual(leftover.read_bytes(), b"old")

    def test_windows_replacement_of_missing_file(self):
        self.destination.unlink()
        leftover = update._replace_windows(self.source, self.destination)
        self.assertIsNone(leftover)
        self.assertEqual(self.destination.read_bytes(), b"new")

    def test_windows_rollback(self):
        with mock.patch.object(update.shutil, "copy2", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                update._replace_windows(self.source, self.destination)
        self.assertEqual(self.destination.read_bytes(), b"old")
        self.assertEqual(list(self.workdir.glob("*.old-*")), [])

    def test_permission_error_is_reported(self):
        with mock.patch.object(update.shutil, "copy2", side_effect=PermissionError("denied")):
            with self.assertRaises(update.UpdateError):
                update.replace_binary(self.source, self.destination)


class InstallModeTests(unittest.TestCase):
    def test_frozen_is_binary(self):
        with mock.patch.object(update.sys, "frozen", True, create=True):
            self.assertEqual(update.install_mode(), update.BINARY)

    def test_site_packages_is_wheel(self):
        fake = "/usr/lib/python3/site-packages/netcheck/update.py"
        with mock.patch.object(update, "__file__", fake):
            self.assertEqual(update.install_mode(), update.WHEEL)

    def test_source_tree(self):
        with mock.patch.object(update, "__file__", "/home/user/project/netcheck/update.py"):
            self.assertEqual(update.install_mode(), update.SOURCE)


class PerformUpdateTests(unittest.TestCase):
    def test_newer_binary_is_installed(self):
        release = update.Release(NEWER, "v" + NEWER)
        with mock.patch.object(update, "install_mode", return_value=update.BINARY):
            with mock.patch.object(update, "resolve_release", return_value=release):
                with mock.patch.object(update, "install_binary_release", return_value=None) as install:
                    result = update.perform_update(system="linux", machine="x86_64")
        self.assertEqual(result.status, "updated")
        self.assertEqual(result.target, NEWER)
        install.assert_called_once()

    def test_wheel_mode_installs_wheel(self):
        release = update.Release(NEWER, "v" + NEWER)
        with mock.patch.object(update, "install_mode", return_value=update.WHEEL):
            with mock.patch.object(update, "resolve_release", return_value=release):
                with mock.patch.object(update, "install_wheel_release") as install:
                    result = update.perform_update()
        self.assertEqual(result.asset, "zlukanet_checker-%s-py3-none-any.whl" % NEWER)
        install.assert_called_once()

    def test_same_version_is_noop(self):
        release = update.Release(__version__, "v" + __version__)
        with mock.patch.object(update, "install_mode", return_value=update.BINARY):
            with mock.patch.object(update, "resolve_release", return_value=release):
                with mock.patch.object(update, "install_binary_release") as install:
                    result = update.perform_update(system="linux", machine="x86_64")
        self.assertEqual(result.status, "current")
        install.assert_not_called()

    def test_force_reinstalls_same_version(self):
        release = update.Release(__version__, "v" + __version__)
        with mock.patch.object(update, "install_mode", return_value=update.BINARY):
            with mock.patch.object(update, "resolve_release", return_value=release):
                with mock.patch.object(update, "install_binary_release", return_value=None) as install:
                    result = update.perform_update(force=True, system="linux", machine="x86_64")
        self.assertEqual(result.status, "updated")
        install.assert_called_once()

    def test_downgrade_requires_force(self):
        release = update.Release(OLDER, "v" + OLDER)
        with mock.patch.object(update, "install_mode", return_value=update.BINARY):
            with mock.patch.object(update, "resolve_release", return_value=release):
                with self.assertRaises(update.UpdateError):
                    update.perform_update(system="linux", machine="x86_64")

    def test_check_reports_available(self):
        release = update.Release(NEWER, "v" + NEWER)
        with mock.patch.object(update, "install_mode", return_value=update.BINARY):
            with mock.patch.object(update, "resolve_release", return_value=release):
                with mock.patch.object(update, "install_binary_release") as install:
                    result = update.perform_update(check=True, system="linux", machine="x86_64")
        self.assertEqual(result.status, "available")
        install.assert_not_called()

    def test_check_reports_current(self):
        release = update.Release(__version__, "v" + __version__)
        with mock.patch.object(update, "install_mode", return_value=update.BINARY):
            with mock.patch.object(update, "resolve_release", return_value=release):
                result = update.perform_update(check=True, system="linux", machine="x86_64")
        self.assertEqual(result.status, "current")

    def test_source_installation_refuses_update(self):
        with mock.patch.object(update, "install_mode", return_value=update.SOURCE):
            with self.assertRaises(update.NotSupported):
                update.perform_update()

    def test_source_installation_allows_check(self):
        release = update.Release(NEWER, "v" + NEWER)
        with mock.patch.object(update, "install_mode", return_value=update.SOURCE):
            with mock.patch.object(update, "resolve_release", return_value=release):
                result = update.perform_update(check=True)
        self.assertEqual(result.status, "available")

    def test_leftover_backup_is_reported(self):
        release = update.Release(NEWER, "v" + NEWER)
        leftover = Path("netcheck.exe.old-42")
        with mock.patch.object(update, "install_mode", return_value=update.BINARY):
            with mock.patch.object(update, "resolve_release", return_value=release):
                with mock.patch.object(update, "install_binary_release", return_value=leftover):
                    result = update.perform_update(system="windows", machine="AMD64")
        self.assertEqual(result.leftover, leftover)
        self.assertEqual(result.as_dict()["leftover"], str(leftover))


class CleanupTests(unittest.TestCase):
    def test_stale_backups_are_removed(self):
        workdir = Path(tempfile.mkdtemp(prefix="netcheck-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(workdir, ignore_errors=True))
        executable = workdir / "netcheck.exe"
        executable.write_bytes(b"bin")
        stale = workdir / "netcheck.exe.old-123"
        stale.write_bytes(b"old")

        with mock.patch.object(update, "install_mode", return_value=update.BINARY):
            removed = update.cleanup_stale(executable)

        self.assertEqual(removed, [stale])
        self.assertFalse(stale.exists())
        self.assertTrue(executable.exists())

    def test_cleanup_is_skipped_outside_binary_mode(self):
        with mock.patch.object(update, "install_mode", return_value=update.SOURCE):
            self.assertEqual(update.cleanup_stale(), [])

    def test_cleanup_quietly_swallows_errors(self):
        with mock.patch.object(update, "cleanup_stale", side_effect=RuntimeError("boom")):
            update.cleanup_quietly()


class ProxyBypassTests(unittest.TestCase):
    def setUp(self):
        from netcheck import i18n

        i18n.set_language("ru")
        self.addCleanup(i18n.set_language, "ru")

    def test_open_url_default_uses_urlopen(self):
        response = _FakeResponse(b"{}")
        with mock.patch.object(update.urllib.request, "urlopen", return_value=response) as urlopen:
            with mock.patch.object(update.urllib.request, "build_opener") as build:
                result = update.open_url("https://example.invalid/x", 5.0)
        self.assertIs(result, response)
        urlopen.assert_called_once()
        build.assert_not_called()

    def test_open_url_no_proxy_uses_empty_proxy_handler(self):
        response = _FakeResponse(b"{}")
        opener = mock.MagicMock()
        opener.open.return_value = response
        with mock.patch.object(update.urllib.request, "urlopen") as urlopen:
            with mock.patch.object(update.urllib.request, "build_opener", return_value=opener) as build:
                result = update.open_url("https://example.invalid/x", 5.0, use_proxy=False)
        self.assertIs(result, response)
        urlopen.assert_not_called()
        handler = build.call_args.args[0]
        self.assertIsInstance(handler, update.urllib.request.ProxyHandler)
        self.assertEqual(handler.proxies, {})
        self.assertEqual(opener.open.call_args.kwargs["timeout"], 5.0)

    def test_list_releases_forwards_use_proxy(self):
        with mock.patch.object(update, "fetch_json", return_value=[]) as fetch:
            update.list_releases(use_proxy=False)
        self.assertFalse(fetch.call_args.kwargs["use_proxy"])

    def test_download_forwards_use_proxy(self):
        workdir = Path(tempfile.mkdtemp(prefix="netcheck-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(workdir, ignore_errors=True))
        payload = b"data"
        with mock.patch.object(update, "open_url", return_value=_FakeResponse(payload)) as open_url:
            update.download("https://example.invalid/a", workdir / "a", use_proxy=False)
        self.assertFalse(open_url.call_args.kwargs["use_proxy"])

    def test_update_result_has_schema(self):
        result = update.UpdateResult(
            current=__version__, target=NEWER, status="updated", mode="binary", asset="a.zip"
        )
        payload = result.as_dict()
        self.assertEqual(payload["schema"], 1)

    def test_messages_follow_language(self):
        from netcheck import i18n

        i18n.set_language("en")
        with mock.patch.object(update, "install_mode", return_value=update.SOURCE):
            with self.assertRaises(update.NotSupported) as ctx:
                update.perform_update()
        self.assertIn("update is unavailable", str(ctx.exception))

        i18n.set_language("ru")
        with mock.patch.object(update, "install_mode", return_value=update.SOURCE):
            with self.assertRaises(update.NotSupported) as ctx:
                update.perform_update()
        self.assertIn("\u043e\u0431\u043d\u043e\u0432\u043b\u0435\u043d\u0438\u0435 \u043d\u0435\u0434\u043e\u0441\u0442\u0443\u043f\u043d\u043e", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
