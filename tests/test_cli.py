import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from netcheck import cli
from netcheck.models import IpDetails, Probe, Report


def _report(internet=True):
    report = Report(families=(4,), elapsed=0.42, internet=internet)
    report.ipv4 = IpDetails(family=4, ip="192.0.2.1", asn="AS64500", organization="Test")
    report.http[4] = Probe(True, 0.1)
    return report


class CliTests(unittest.TestCase):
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

    def test_json_output_is_valid(self):
        with mock.patch.object(cli, "collect", return_value=_report(True)):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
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
        self.assertTrue(json.loads(out.getvalue())["internet"])

    def test_unknown_option_gets_suggestion(self):
        with redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--ip4"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--ipv4", err.getvalue())


class UpdateCommandTests(unittest.TestCase):
    def _result(self, status, target="99.0.0"):
        return cli.updater.UpdateResult(
            current=cli.__version__, target=target, status=status, mode="binary", asset="a.zip"
        )

    def test_versions_json(self):
        releases = [cli.updater.Release("99.0.0", "v99.0.0", "2026-01-02T00:00:00Z")]
        with mock.patch.object(cli.updater, "list_releases", return_value=releases):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["versions", "--json"])
        payload = json.loads(out.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["versions"][0]["version"], "99.0.0")
        self.assertTrue(payload["versions"][0]["latest"])

    def test_versions_text_marks_installed(self):
        releases = [cli.updater.Release(cli.__version__, "v" + cli.__version__)]
        with mock.patch.object(cli.updater, "list_releases", return_value=releases):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["versions"])
        self.assertEqual(code, 0)
        self.assertIn("установлена", out.getvalue())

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
        self.assertIn("обновлено", out.getvalue())

    def test_update_json_output(self):
        with mock.patch.object(cli.updater, "perform_update", return_value=self._result("updated")):
            with redirect_stdout(io.StringIO()) as out:
                cli.main(["update", "--json"])
        payload = json.loads(out.getvalue())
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


if __name__ == "__main__":
    unittest.main()
