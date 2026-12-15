import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netcheck import config, i18n, platforms


class _TempConfig(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="netcheck-config-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.file = self.dir / "config.json"
        patcher = mock.patch.dict(os.environ, {"NETCHECK_CONFIG": str(self.file)})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("NETCHECK_LANG", None)
        i18n.set_language("ru")

    def tearDown(self):
        i18n.set_language("ru")


class ConfigPathTests(unittest.TestCase):
    def test_file_override(self):
        with mock.patch.dict(os.environ, {"NETCHECK_CONFIG": "/tmp/x/custom.json"}):
            self.assertEqual(str(config.config_path()), str(Path("/tmp/x/custom.json")))

    def test_directory_override(self):
        with mock.patch.dict(os.environ, {"NETCHECK_CONFIG": "/tmp/x/dir"}):
            self.assertEqual(config.config_path().name, "config.json")
            self.assertEqual(config.config_path().parent.name, "dir")

    def test_windows_default_path(self):
        with mock.patch.dict(os.environ, {"APPDATA": "C:/Users/u/AppData/Roaming"}, clear=False):
            os.environ.pop("NETCHECK_CONFIG", None)
            with mock.patch.object(platforms, "os_name", return_value=platforms.WINDOWS):
                path = config.config_path()
        self.assertTrue(path.as_posix().endswith("ZLUKA/NetChecker/config.json"))
        self.assertIn("Roaming", path.as_posix())

    def test_macos_default_path(self):
        with mock.patch.dict(os.environ, {"HOME": "/Users/u"}, clear=False):
            os.environ.pop("NETCHECK_CONFIG", None)
            with mock.patch.object(config.Path, "home", return_value=Path("/Users/u")):
                with mock.patch.object(platforms, "os_name", return_value=platforms.MACOS):
                    path = config.config_path()
        self.assertIn("Library", path.parts)
        self.assertEqual(path.parts[-3:], ("ZLUKA", "NetChecker", "config.json"))

    def test_linux_xdg_path(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "/home/u/.xdg"}, clear=False):
            os.environ.pop("NETCHECK_CONFIG", None)
            with mock.patch.object(platforms, "os_name", return_value=platforms.LINUX):
                path = config.config_path()
        self.assertEqual(path, Path("/home/u/.xdg/netcheck/config.json"))

    def test_linux_default_path(self):
        with mock.patch.dict(os.environ, {"HOME": "/home/u"}, clear=False):
            os.environ.pop("NETCHECK_CONFIG", None)
            os.environ.pop("XDG_CONFIG_HOME", None)
            with mock.patch.object(config.Path, "home", return_value=Path("/home/u")):
                with mock.patch.object(platforms, "os_name", return_value=platforms.LINUX):
                    path = config.config_path()
        self.assertEqual(path.as_posix(), "/home/u/.config/netcheck/config.json")


class ConfigStorageTests(_TempConfig):
    def test_save_and_load(self):
        config.save_language("en")
        self.assertEqual(config.saved_language(), "en")
        payload = json.loads(self.file.read_text(encoding="utf-8"))
        self.assertEqual(payload, {"language": "en"})

    def test_foreign_keys_preserved(self):
        self.file.write_text(json.dumps({"language": "ru", "custom": [1, 2]}), encoding="utf-8")
        config.save_language("en")
        payload = json.loads(self.file.read_text(encoding="utf-8"))
        self.assertEqual(payload["language"], "en")
        self.assertEqual(payload["custom"], [1, 2])

    def test_creates_parent_directories(self):
        nested = self.dir / "a" / "b" / "config.json"
        with mock.patch.dict(os.environ, {"NETCHECK_CONFIG": str(nested)}):
            config.save_language("ru")
        self.assertTrue(nested.exists())

    def test_corrupt_file_returns_empty(self):
        self.file.write_text("{not json", encoding="utf-8")
        self.assertEqual(config.load_config(), {})
        self.assertIsNone(config.saved_language())

    def test_non_object_or_bad_language(self):
        self.file.write_text('["ru"]', encoding="utf-8")
        self.assertEqual(config.load_config(), {})
        self.file.write_text('{"language": "de"}', encoding="utf-8")
        self.assertIsNone(config.saved_language())

    def test_json_encoded_utf8(self):
        config.save_language("ru")
        raw = self.file.read_bytes()
        self.assertNotIn(b"\\u", raw)
        self.assertNotIn(b"\r\n", raw)

    def test_no_temporary_files_left(self):
        config.save_language("en")
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["config.json"])


class StringsTests(unittest.TestCase):
    def setUp(self):
        i18n.set_language("ru")

    def tearDown(self):
        i18n.set_language("ru")

    def test_every_key_has_ru_and_en(self):
        for key, variants in i18n.STRINGS.items():
            self.assertEqual(set(variants), {"ru", "en"}, key)
            for language in ("ru", "en"):
                self.assertTrue(variants[language].strip(), "%s/%s" % (key, language))

    def test_translation_switch(self):
        self.assertEqual(i18n.t("verdict.online"), "Интернет: доступен")
        i18n.set_language("en")
        self.assertEqual(i18n.t("verdict.online"), "Internet: available")

    def test_unknown_key_returns_key(self):
        self.assertEqual(i18n.t("missing.key"), "missing.key")

    def test_invalid_language_rejected(self):
        with self.assertRaises(ValueError):
            i18n.set_language("de")

    def test_error_label(self):
        self.assertEqual(i18n.error_label(None), "нет ответа")
        self.assertEqual(i18n.error_label("timeout"), "таймаут")
        i18n.set_language("en")
        self.assertEqual(i18n.error_label("tls_cert"), "TLS certificate error")

    def test_known_error_kinds_have_labels(self):
        kinds = (
            "dns_failed",
            "dns_no_address",
            "timeout_connect",
            "timeout_tls",
            "timeout_read",
            "refused",
            "unreachable",
            "reset",
            "tls_cert",
            "tls_error",
            "proxy_error",
            "http_status",
            "invalid_response",
            "network_error",
            "timeout",
            "permission",
            "tool_missing",
            "usage_error",
        )
        for kind in kinds:
            self.assertEqual(set(i18n.STRINGS["err." + kind]), {"ru", "en"}, kind)


class LanguageTests(_TempConfig):
    def test_locale_mapping(self):
        self.assertEqual(i18n._locale_language("ru_RU.UTF-8"), "ru")
        self.assertEqual(i18n._locale_language("en-US"), "en")
        self.assertIsNone(i18n._locale_language("C"))
        self.assertIsNone(i18n._locale_language("POSIX"))
        self.assertIsNone(i18n._locale_language("de_DE"))
        self.assertIsNone(i18n._locale_language(None))

    def test_detect_uses_env_priority(self):
        with mock.patch.dict(
            os.environ, {"LC_ALL": "en_US.UTF-8", "LANG": "ru_RU.UTF-8"}, clear=False
        ):
            self.assertEqual(i18n.detect_language(), "en")

    def test_detect_falls_back_to_english(self):
        env = {"LC_ALL": "C", "LC_MESSAGES": "C", "LANG": "C"}
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch.object(i18n, "_windows_language", return_value=None):
                with mock.patch.object(i18n, "_macos_language", return_value=None):
                    with mock.patch.object(i18n.locale, "getlocale", return_value=(None, None)):
                        self.assertEqual(i18n.detect_language(), "en")

    def test_first_run_detects_and_saves(self):
        warnings = []
        with mock.patch.object(i18n, "detect_language", return_value="en"):
            chosen = i18n.init_language(None, warn=warnings.append)
        self.assertEqual(chosen, "en")
        self.assertEqual(i18n.current(), "en")
        self.assertEqual(config.saved_language(), "en")
        self.assertEqual(warnings, [])

    def test_saved_language_used_without_write(self):
        config.save_language("en")
        before = self.file.read_bytes()
        with mock.patch.object(i18n, "detect_language", side_effect=AssertionError("must not detect")):
            chosen = i18n.init_language(None)
        self.assertEqual(chosen, "en")
        self.assertEqual(self.file.read_bytes(), before)

    def test_env_override_is_one_shot(self):
        config.save_language("ru")
        with mock.patch.dict(os.environ, {"NETCHECK_LANG": "en"}):
            self.assertEqual(i18n.init_language(None), "en")
        self.assertEqual(config.saved_language(), "ru")
        self.assertEqual(i18n.init_language(None), "ru")

    def test_invalid_env_is_ignored(self):
        config.save_language("ru")
        with mock.patch.dict(os.environ, {"NETCHECK_LANG": "de"}):
            self.assertEqual(i18n.init_language(None), "ru")

    def test_select_without_save_keeps_config_absent(self):
        self.assertFalse(self.file.exists())
        with mock.patch.object(i18n, "detect_language", return_value="en"):
            chosen = i18n.select_language_without_save()
        self.assertEqual(chosen, "en")
        self.assertEqual(i18n.current(), "en")
        self.assertFalse(self.file.exists())

    def test_cli_language_overrides_env_and_saves(self):
        config.save_language("ru")
        with mock.patch.dict(os.environ, {"NETCHECK_LANG": "ru"}):
            chosen = i18n.init_language("en")
        self.assertEqual(chosen, "en")
        self.assertEqual(config.saved_language(), "en")

    def test_auto_redetects_and_saves(self):
        config.save_language("ru")
        with mock.patch.object(i18n, "detect_language", return_value="en"):
            chosen = i18n.init_language("auto")
        self.assertEqual(chosen, "en")
        self.assertEqual(config.saved_language(), "en")

    def test_corrupt_config_is_overwritten(self):
        self.file.write_text("broken", encoding="utf-8")
        warnings = []
        with mock.patch.object(i18n, "detect_language", return_value="ru"):
            chosen = i18n.init_language(None, warn=warnings.append)
        self.assertEqual(chosen, "ru")
        self.assertEqual(config.saved_language(), "ru")
        self.assertEqual(warnings, [])

    def test_save_failure_still_applies_language_and_warns(self):
        warnings = []
        with mock.patch.object(config, "save_language", side_effect=OSError("read-only")):
            chosen = i18n.init_language("en", warn=warnings.append)
        self.assertEqual(chosen, "en")
        self.assertEqual(i18n.current(), "en")
        self.assertEqual(len(warnings), 1)
        self.assertIn("read-only", warnings[0])
        self.assertIn("could not save", warnings[0])

        warnings.clear()
        with mock.patch.object(config, "save_language", side_effect=OSError("denied")):
            with mock.patch.object(i18n, "detect_language", return_value="ru"):
                chosen = i18n.init_language(None, warn=warnings.append)
        self.assertEqual(chosen, "ru")
        self.assertEqual(i18n.current(), "ru")
        self.assertEqual(len(warnings), 1)
        self.assertIn("denied", warnings[0])


if __name__ == "__main__":
    unittest.main()
