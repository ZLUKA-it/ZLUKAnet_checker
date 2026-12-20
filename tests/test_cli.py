import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from netcheck import cli, i18n
from netcheck.models import HttpFamilyResult, IpDetails, LocalInfo, Report


def _report(online=True, verdict=None):
    report = Report(
        families=(4,),
        elapsed=0.42,
        verdict=verdict or ("online" if online else "offline"),
        internet=online,
    )
    report.proxy = {"active": False, "url": None, "source": "none", "disabled_by_flag": False}
    if online:
        report.ipv4 = IpDetails(family=4, ip="192.0.2.1", asn="AS64500", organization="Test")
        report.http[4] = HttpFamilyResult(family=4, ok=True, state="ok", ok_count=4, total=4)
    else:
        report.http[4] = HttpFamilyResult(family=4, ok=False, state="none", ok_count=0, total=4)
    return report


class _IsolatedConfig(unittest.TestCase):
    def setUp(self):
        self.tempdir = Path(tempfile.mkdtemp(prefix="netcheck-cli-"))
        self.config = self.tempdir / "config.json"
        self.config.write_text(json.dumps({"language": "ru"}), encoding="utf-8")
        self._env = mock.patch.dict(
            os.environ,
            {"NETCHECK_CONFIG": str(self.config)},
            clear=False,
        )
        self._env.start()
        os.environ.pop("NETCHECK_LANG", None)
        self.addCleanup(self._env.stop)
        self.addCleanup(shutil.rmtree, self.tempdir, True)
        i18n.set_language("ru")


class CliTests(_IsolatedConfig):
    def test_version_exits_zero(self):
        with redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("netcheck", out.getvalue())

    def test_conflicting_flags(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--no-http", "--no-ping"])
        self.assertEqual(ctx.exception.code, 2)

    def test_invalid_timeout(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--http-timeout", "0"])
        self.assertEqual(ctx.exception.code, 2)

    def test_exit_zero_when_internet_available(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main([])
        self.assertEqual(code, 0)
        self.assertIn("Интернет: доступен", out.getvalue())

    def test_exit_one_when_no_internet(self):
        with mock.patch.object(cli, "collect", return_value=_report(False)):
            with redirect_stdout(io.StringIO()):
                code = cli.main([])
        self.assertEqual(code, 1)

    def test_exit_one_when_restricted(self):
        report = _report(online=True, verdict="restricted")
        with mock.patch.object(cli, "collect", return_value=report):
            with redirect_stdout(io.StringIO()):
                code = cli.main([])
        self.assertEqual(code, 1)

    def test_json_output_is_valid(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["schema"], 1)
        self.assertTrue(payload["internet"])
        self.assertEqual(payload["ipv4"]["ip"], "192.0.2.1")
        self.assertEqual(payload["families"], [4])

    def test_ipv6_only_selection(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                cli.main(["--ipv6"])
        self.assertEqual(collect.call_args.args[0], [6])

    def test_internal_error_returns_three(self):
        with mock.patch.object(cli, "collect", side_effect=RuntimeError("boom")):
            with redirect_stderr(io.StringIO()):
                code = cli.main([])
        self.assertEqual(code, 3)

    def test_single_dash_long_option(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                code = cli.main(["-ipv4", "-no-ping"])
        self.assertEqual(code, 0)
        self.assertEqual(collect.call_args.args[0], [4])
        self.assertFalse(collect.call_args.kwargs["use_ping"])

    def test_short_family_flags(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                cli.main(["-6"])
        self.assertEqual(collect.call_args.args[0], [6])

    def test_short_json_flag(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)):
            with redirect_stdout(io.StringIO()) as out:
                cli.main(["-j"])
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["schema"], 1)
        self.assertTrue(payload["internet"])

    def test_unknown_option_gets_suggestion(self):
        with redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--ip4"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--ipv4", err.getvalue())

    def test_new_skip_flags_and_verbose(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                cli.main(["--no-local", "--no-dns", "--no-stun", "--verbose"])
        kwargs = collect.call_args.kwargs
        self.assertFalse(kwargs["use_local"])
        self.assertFalse(kwargs["use_dns"])
        self.assertFalse(kwargs["use_stun"])
        self.assertTrue(kwargs["verbose"])

    def test_no_proxy_flag(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                cli.main(["--no-proxy"])
        self.assertFalse(collect.call_args.kwargs["use_proxy"])

    def test_no_geo_flag(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                cli.main(["--no-geo"])
        self.assertFalse(collect.call_args.kwargs["use_geo"])

    def test_ping_target_repeatable(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                cli.main(["--ping-target", "1.1.1.1", "--ping-target", "2606:4700:4700::1111"])
        self.assertEqual(
            collect.call_args.kwargs["ping_targets"],
            ["1.1.1.1", "2606:4700:4700::1111"],
        )

    def test_invalid_ping_target_exits_two(self):
        with redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--ping-target", "example.com"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("example.com", err.getvalue())
        self.assertIn("--ping-target", err.getvalue())


class LanguageTests(_IsolatedConfig):
    def test_lang_saved_and_used_next_run(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["--lang", "en"])
        self.assertEqual(code, 0)
        self.assertIn("Internet: available", out.getvalue())
        saved = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(saved["language"], "en")

        with mock.patch.object(cli, "collect", return_value=_report(True)):
            with redirect_stdout(io.StringIO()) as out:
                cli.main([])
        self.assertIn("Internet: available", out.getvalue())

    def test_env_override_is_not_saved(self):
        with mock.patch.dict(os.environ, {"NETCHECK_LANG": "en"}):
            with mock.patch.object(cli, "collect", return_value=_report(True)):
                with redirect_stdout(io.StringIO()) as out:
                    cli.main([])
        self.assertIn("Internet: available", out.getvalue())
        saved = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(saved["language"], "ru")

    def test_lang_auto_detects_and_saves(self):
        with mock.patch.dict(os.environ, {"LANG": "en_US.UTF-8"}):
            with mock.patch.object(cli, "collect", return_value=_report(True)):
                with redirect_stdout(io.StringIO()) as out:
                    cli.main(["--lang", "auto"])
        self.assertIn("Internet: available", out.getvalue())
        saved = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(saved["language"], "en")

    def test_lang_single_dash_form(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["-lang=en"])
        self.assertEqual(code, 0)
        self.assertIn("Internet: available", out.getvalue())

    def test_invalid_lang_exits_two(self):
        with redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--lang", "de"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("de", err.getvalue())
        saved = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(saved["language"], "ru")

    def test_help_is_localized(self):
        with redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("--no-proxy", out.getvalue())
        self.assertIn("примеры", out.getvalue())

        with redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit):
                cli.main(["--lang", "en", "--help"])
        text = out.getvalue()
        self.assertIn("examples", text)
        self.assertNotIn("\u043f\u0440\u0438\u043c\u0435\u0440\u044b", text)


class UpdateCommandTests(_IsolatedConfig):
    def _result(self, status, target="99.0.0"):
        return cli.updater.UpdateResult(
            current=cli.__version__, target=target, status=status, mode="binary", asset="a.zip"
        )

    def test_versions_json(self):
        releases = [cli.updater.Release("99.0.0", "v99.0.0", "2026-01-02T00:00:00Z")]
        with mock.patch.object(cli.updater, "list_releases", return_value=releases) as listing:
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["versions", "--json"])
        payload = json.loads(out.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["versions"][0]["version"], "99.0.0")
        self.assertTrue(payload["versions"][0]["latest"])
        self.assertTrue(listing.call_args.kwargs["use_proxy"])

    def test_versions_no_proxy(self):
        with mock.patch.object(cli.updater, "list_releases", return_value=[]) as listing:
            with redirect_stdout(io.StringIO()):
                code = cli.main(["versions", "--no-proxy", "--json"])
        self.assertEqual(code, 0)
        self.assertFalse(listing.call_args.kwargs["use_proxy"])

    def test_versions_text_marks_installed(self):
        releases = [cli.updater.Release(cli.__version__, "v" + cli.__version__)]
        with mock.patch.object(cli.updater, "list_releases", return_value=releases):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["versions"])
        self.assertEqual(code, 0)
        self.assertIn("установлена", out.getvalue())

    def test_versions_text_english(self):
        releases = [cli.updater.Release(cli.__version__, "v" + cli.__version__)]
        with mock.patch.object(cli.updater, "list_releases", return_value=releases):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["versions", "--lang", "en"])
        self.assertEqual(code, 0)
        self.assertIn("installed", out.getvalue())
        self.assertIn("available versions", out.getvalue())

    def test_versions_without_releases(self):
        with mock.patch.object(cli.updater, "list_releases", return_value=[]):
            with redirect_stdout(io.StringIO()):
                code = cli.main(["versions"])
        self.assertEqual(code, 1)

    def test_versions_rejects_negative_limit(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["versions", "--limit", "0"])
        self.assertEqual(ctx.exception.code, 2)

    def test_update_check_reports_available(self):
        with mock.patch.object(cli.updater, "perform_update", return_value=self._result("available")):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["update", "--check"])
        self.assertEqual(code, 0)
        self.assertIn("доступна версия", out.getvalue())

    def test_update_check_reports_current(self):
        with mock.patch.object(cli.updater, "perform_update", return_value=self._result("current")):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["update", "--check"])
        self.assertEqual(code, 1)
        self.assertIn("обновлений нет", out.getvalue())

    def test_update_installs_version(self):
        with mock.patch.object(
            cli.updater, "perform_update", return_value=self._result("updated")
        ) as perform:
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["update", "0.2.0"])
        self.assertEqual(code, 0)
        self.assertEqual(perform.call_args.kwargs["requested"], "0.2.0")
        self.assertTrue(perform.call_args.kwargs["use_proxy"])
        self.assertIn("обновлено", out.getvalue())

    def test_update_no_proxy(self):
        with mock.patch.object(
            cli.updater, "perform_update", return_value=self._result("current")
        ) as perform:
            with redirect_stdout(io.StringIO()):
                cli.main(["update", "--no-proxy"])
        self.assertFalse(perform.call_args.kwargs["use_proxy"])

    def test_update_json_output(self):
        with mock.patch.object(cli.updater, "perform_update", return_value=self._result("updated")):
            with redirect_stdout(io.StringIO()) as out:
                cli.main(["update", "--json"])
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["status"], "updated")
        self.assertEqual(payload["target"], "99.0.0")

    def test_update_network_error_returns_four(self):
        with mock.patch.object(
            cli.updater, "perform_update", side_effect=cli.updater.NetworkError("нет сети")
        ):
            with redirect_stderr(io.StringIO()):
                code = cli.main(["update"])
        self.assertEqual(code, 4)

    def test_update_integrity_error_returns_four(self):
        with mock.patch.object(
            cli.updater, "perform_update", side_effect=cli.updater.IntegrityError("хэш")
        ):
            with redirect_stderr(io.StringIO()):
                code = cli.main(["update"])
        self.assertEqual(code, 4)

    def test_update_unsupported_returns_one(self):
        with mock.patch.object(
            cli.updater, "perform_update", side_effect=cli.updater.NotSupported("нельзя")
        ):
            with redirect_stderr(io.StringIO()):
                code = cli.main(["update"])
        self.assertEqual(code, 1)

    def test_update_flag_alias(self):
        with mock.patch.object(
            cli.updater, "perform_update", return_value=self._result("current")
        ) as perform:
            with redirect_stdout(io.StringIO()):
                code = cli.main(["--update"])
        self.assertEqual(code, 0)
        perform.assert_called_once()

    def test_versions_single_dash_alias(self):
        with mock.patch.object(cli.updater, "list_releases", return_value=[]):
            with redirect_stdout(io.StringIO()):
                code = cli.main(["-versions"])
        self.assertEqual(code, 1)


class InterfaceAndExtraTests(_IsolatedConfig):
    def _local(self):
        return LocalInfo(
            primary="Ethernet",
            interfaces=[
                {
                    "name": "Ethernet",
                    "index": 7,
                    "up": True,
                    "mtu": 1500,
                    "ipv4": [{"address": "192.0.2.10", "prefix": 24}],
                    "ipv6": [],
                    "gateways": ["192.0.2.1"],
                }
            ],
            dns_servers=["192.0.2.53"],
        )

    def test_list_interfaces_text(self):
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["--list-interfaces"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("Ethernet", text)
        self.assertIn("индекс 7", text)
        self.assertIn("192.0.2.10/24", text)

    def test_list_interfaces_json(self):
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["--list-interfaces", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["primary"], "Ethernet")
        self.assertEqual(payload["interfaces"][0]["index"], 7)

    def test_interfaces_list_command_text_and_json(self):
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["interfaces", "list"])
        self.assertEqual(code, 0)
        self.assertIn("Ethernet", out.getvalue())
        self.assertIn("192.0.2.10/24", out.getvalue())
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["interfaces", "list", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["primary"], "Ethernet")
        self.assertEqual(payload["interfaces"], self._local().interfaces)

    def test_interfaces_command_single_dash_alias(self):
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["-interfaces", "list"])
        self.assertEqual(code, 0)
        self.assertIn("Ethernet", out.getvalue())

    def test_interfaces_command_requires_valid_action(self):
        for argv in (["interfaces"], ["interfaces", "other"]):
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    cli.main(argv)
            self.assertEqual(ctx.exception.code, 2)

    def test_interface_list_alias_text(self):
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["-interface", "list"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("Ethernet", text)
        self.assertIn("индекс 7", text)

    def test_interface_list_alias_json(self):
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["--interface", "list", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["primary"], "Ethernet")
        self.assertEqual(payload["interfaces"][0]["index"], 7)

    def test_interface_binding_is_forwarded(self):
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
                with redirect_stdout(io.StringIO()):
                    code = cli.main(["--interface", "Ethernet"])
        self.assertEqual(code, 0)
        bind = collect.call_args.kwargs["bind"]
        self.assertEqual(bind.name, "Ethernet")
        self.assertEqual(bind.ipv4, "192.0.2.10")

    def test_unknown_interface_is_usage_error(self):
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    cli.main(["--interface", "missing"])
        self.assertEqual(ctx.exception.code, 2)

    def test_interface_and_all_interfaces_conflict(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--interface", "Ethernet", "--all-interfaces"])
        self.assertEqual(ctx.exception.code, 2)

    def test_all_interfaces_text_and_json(self):
        summaries = [
            {
                "name": "Ethernet",
                "index": 7,
                "families": {
                    "4": {
                        "local_address": "192.0.2.10",
                        "public_ip": "203.0.113.1",
                        "http_ok": 4,
                        "http_total": 4,
                        "ping_ok": 2,
                        "ping_total": 2,
                    }
                },
            }
        ]
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with mock.patch.object(
                cli, "collect_interface_summaries", return_value=summaries
            ):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["--all-interfaces"])
        self.assertEqual(code, 0)
        self.assertIn("Ethernet", out.getvalue())
        self.assertIn("4/4", out.getvalue())
        with mock.patch.object(cli.localinfo, "collect_local", return_value=self._local()):
            with mock.patch.object(
                cli, "collect_interface_summaries", return_value=summaries
            ):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["--all-interfaces", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["interfaces"][0]["name"], "Ethernet")

    def test_check_url_and_check_ping_are_forwarded(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                code = cli.main(
                    [
                        "--check-url",
                        "https://example.com",
                        "--check-url",
                        "https://example.com",
                        "--check-ping",
                        "1.1.1.1",
                    ]
                )
        self.assertEqual(code, 0)
        self.assertEqual(collect.call_args.kwargs["check_urls"], ["https://example.com"])
        self.assertEqual(collect.call_args.kwargs["check_pings"], ["1.1.1.1"])

    def test_check_url_and_check_ping_multiple_values(self):
        path = self.tempdir / "report.txt"
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                code = cli.main(
                    [
                        "-check-ping",
                        "1.1.1.1",
                        "8.8.8.8,9.9.9.9",
                        "--check-url",
                        "https://example.com",
                        "https://example.org",
                        "--check-url",
                        "https://example.net,https://example.edu",
                        "--save",
                        str(path),
                    ]
                )
        self.assertEqual(code, 0)
        self.assertEqual(
            collect.call_args.kwargs["check_pings"],
            ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
        )
        self.assertEqual(
            collect.call_args.kwargs["check_urls"],
            [
                "https://example.com",
                "https://example.org",
                "https://example.net",
                "https://example.edu",
            ],
        )
        self.assertTrue(path.exists())

    def test_invalid_check_url(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--check-url", "example.com"])
        self.assertEqual(ctx.exception.code, 2)

    def test_empty_check_ping(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--check-ping", "  "])
        self.assertEqual(ctx.exception.code, 2)

    def test_save_formats(self):
        for extension in (".txt", ".json", ".md"):
            path = self.tempdir / ("report" + extension)
            with mock.patch.object(cli, "collect", return_value=_report(True)):
                with redirect_stdout(io.StringIO()):
                    code = cli.main(["--save", str(path)])
            self.assertEqual(code, 0)
            self.assertTrue(path.exists())
            content = path.read_text(encoding="utf-8")
            if extension == ".json":
                self.assertEqual(json.loads(content)["schema"], 1)
            elif extension == ".md":
                self.assertTrue(content.startswith("# ZLUKA NetChecker"))
            else:
                self.assertIn("ZLUKA NetChecker", content)

    def test_save_unknown_format(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--save", str(self.tempdir / "report.xml")])
        self.assertEqual(ctx.exception.code, 2)

    def test_save_failure_returns_five(self):
        path = self.tempdir / "missing" / "report.txt"
        with mock.patch.object(cli, "collect", return_value=_report(True)):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                code = cli.main(["--save", str(path)])
        self.assertEqual(code, 5)
        self.assertIn("не удалось сохранить", err.getvalue())

    def test_dns_server_and_timeouts_forwarded(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)) as collect:
            with redirect_stdout(io.StringIO()):
                code = cli.main(
                    [
                        "--dns-server",
                        "1.1.1.1",
                        "8.8.8.8,9.9.9.9",
                        "--dns-timeout",
                        "1.5",
                        "--stun-timeout",
                        "2.5",
                    ]
                )
        self.assertEqual(code, 0)
        kwargs = collect.call_args.kwargs
        self.assertEqual(kwargs["custom_dns_servers"], ["1.1.1.1", "8.8.8.8", "9.9.9.9"])
        self.assertEqual(kwargs["dns_timeout"], 1.5)
        self.assertEqual(kwargs["stun_timeout"], 2.5)

    def test_invalid_dns_server(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--dns-server", "not-an-ip"])
        self.assertEqual(ctx.exception.code, 2)

    def test_invalid_dns_and_stun_timeouts(self):
        for flag in ("--dns-timeout", "--stun-timeout"):
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    cli.main([flag, "0"])
            self.assertEqual(ctx.exception.code, 2)

    def test_completion_scripts(self):
        for shell in ("bash", "zsh", "fish", "powershell"):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["--completion", shell])
            self.assertEqual(code, 0)
            self.assertTrue(out.getvalue().strip())

    def test_invalid_completion_shell(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--completion", "cmd"])
        self.assertEqual(ctx.exception.code, 2)

    def test_watch_conflict_with_json(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--watch", "--json"])
        self.assertEqual(ctx.exception.code, 2)

    def test_watch_prints_events_and_stops_on_interrupt(self):
        first = _report(True)
        second = _report(False)
        with mock.patch.object(cli, "collect", side_effect=[first, second, KeyboardInterrupt()]):
            with mock.patch.object(cli.time, "sleep", return_value=None):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["--watch"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("Наблюдение запущено", text)
        self.assertIn("Пропал интернет.", text)
        self.assertIn("Наблюдение остановлено", text)

    def test_save_not_supported_for_list_interfaces(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--list-interfaces", "--save", "report.txt"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
