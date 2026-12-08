import argparse
import difflib
import json
import sys
import traceback
from typing import List, Optional, Sequence

from . import __version__
from . import update as updater
from .checks import collect
from .output import render_json, render_text

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_NO_INTERNET = EXIT_FAILED
EXIT_USAGE = 2
EXIT_INTERNAL = 3
EXIT_NETWORK = 4
EXIT_INTERRUPTED = 130

COMMANDS = ("update", "versions")

EPILOG = """\
примеры:
  netcheck                     полная проверка
  netcheck --ipv4              только IPv4
  netcheck --json              результат в JSON
  netcheck --no-ping           без ICMP
  netcheck --no-http           без HTTPS

  netcheck update              обновить до последней версии
  netcheck update 0.1.0        установить указанную версию
  netcheck update --check      только проверить наличие обновления
  netcheck versions            список доступных версий

коды возврата:
  0  интернет доступен, операция выполнена
  1  интернет недоступен, операция не выполнена
  2  ошибка аргументов
  3  внутренняя ошибка
  4  ошибка сети или проверки целостности
"""

UPDATE_EPILOG = """\
примеры:
  netcheck update                 обновить до последней версии
  netcheck update 0.1.0           установить версию 0.1.0
  netcheck update --check         узнать, есть ли обновление
  netcheck update --force         переустановить текущую версию
  netcheck update --pre           учитывать пререлизы

коды возврата:
  0  обновление установлено или доступно (--check)
  1  обновление не требуется (--check) или операция не выполнена
  2  ошибка аргументов
  3  внутренняя ошибка
  4  ошибка сети или несовпадение SHA-256
"""

VERSIONS_EPILOG = """\
примеры:
  netcheck versions               последние 30 версий
  netcheck versions --all         включая пререлизы
  netcheck versions --limit 5     только пять версий
  netcheck versions --json        машинный формат

коды возврата:
  0  список получен
  1  релизов нет
  4  ошибка сети
"""


LONG_OPTIONS = (
    "ipv4",
    "ipv6",
    "no-http",
    "no-ping",
    "no-geo",
    "json",
    "debug",
    "version",
    "help",
    "http-timeout",
    "ping-timeout",
    "update",
    "versions",
)


def _normalize_tokens(argv: Optional[Sequence[str]]) -> List[str]:
    tokens = list(sys.argv[1:] if argv is None else argv)
    normalized = []

    for token in tokens:
        if token.startswith("-") and not token.startswith("--") and len(token) > 2:
            name = token[1:]
            if name in LONG_OPTIONS:
                normalized.append("--" + name)
                continue
        normalized.append(token)

    return normalized


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        suggestion = self._suggest(message)
        if suggestion:
            message = "%s\nвозможно, вы имели в виду: %s" % (message, suggestion)
        super().error(message)

    def _suggest(self, message: str) -> Optional[str]:
        prefix = "unrecognized arguments: "
        if not message.startswith(prefix):
            return None

        choices = [option for action in self._actions for option in action.option_strings]
        matches = []

        for token in message[len(prefix):].split():
            close = difflib.get_close_matches(token, choices, n=1, cutoff=0.6)
            if close:
                matches.append(close[0])

        return ", ".join(matches) if matches else None


def _configure_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            if stream.isatty():
                reconfigure(errors="replace")
            else:
                reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="netcheck",
        description="Проверка публичных IP-адресов и доступности интернета.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-4", "--ipv4", action="store_true", help="проверять только IPv4")
    parser.add_argument("-6", "--ipv6", action="store_true", help="проверять только IPv6")
    parser.add_argument("--no-http", action="store_true", help="не выполнять HTTPS-запросы")
    parser.add_argument("--no-ping", action="store_true", help="не выполнять ICMP-проверки")
    parser.add_argument(
        "--no-geo",
        action="store_true",
        help="не показывать геоданные, HTTPS-проверка остаётся",
    )
    parser.add_argument("-j", "--json", action="store_true", help="вывести результат в JSON")
    parser.add_argument(
        "--http-timeout",
        type=float,
        default=8.0,
        metavar="SEC",
        help="таймаут HTTPS-запроса в секундах (по умолчанию 8)",
    )
    parser.add_argument(
        "--ping-timeout",
        type=float,
        default=3.0,
        metavar="SEC",
        help="таймаут одной ICMP-проверки в секундах (по умолчанию 3)",
    )
    parser.add_argument("--debug", action="store_true", help="показывать трассировку при ошибках")
    parser.add_argument("--update", action="store_true", help="обновить до последней версии")
    parser.add_argument("--versions", action="store_true", help="показать доступные версии")
    parser.add_argument("--version", action="version", version="netcheck %s" % __version__)
    return parser


def build_command_parser(name: str) -> argparse.ArgumentParser:
    if name == "update":
        parser = _ArgumentParser(
            prog="netcheck update",
            description="Обновление netcheck из GitHub Releases.",
            epilog=UPDATE_EPILOG,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        parser.add_argument("version", nargs="?", help="установить указанную версию, например 0.1.0")
        parser.add_argument("--check", action="store_true", help="только проверить наличие обновления")
        parser.add_argument("--force", action="store_true", help="переустановить, даже если версия совпадает")
        parser.add_argument("--pre", action="store_true", help="учитывать пререлизы")
        parser.add_argument("-j", "--json", action="store_true", help="вывести результат в JSON")
    else:
        parser = _ArgumentParser(
            prog="netcheck versions",
            description="Список доступных версий в GitHub Releases.",
            epilog=VERSIONS_EPILOG,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        parser.add_argument("--all", action="store_true", help="включая пререлизы")
        parser.add_argument("--limit", type=int, default=30, metavar="N", help="сколько версий показать")
        parser.add_argument("-j", "--json", action="store_true", help="вывести результат в JSON")

    parser.add_argument("--debug", action="store_true", help="показывать трассировку при ошибках")
    return parser


def _run_versions(args: argparse.Namespace) -> int:
    releases = updater.list_releases(include_prerelease=args.all, limit=args.limit)
    current = __version__

    if args.json:
        payload = {
            "current": current,
            "repository": updater.repository(),
            "versions": [
                {
                    "version": release.version,
                    "date": release.date,
                    "prerelease": release.prerelease,
                    "latest": index == 0,
                    "installed": updater.compare_versions(release.version, current) == 0,
                }
                for index, release in enumerate(releases)
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return EXIT_OK

    if not releases:
        print("в репозитории пока нет опубликованных релизов")
        return EXIT_FAILED

    print("доступные версии (%s):" % updater.repository())
    for index, release in enumerate(releases):
        marks = []
        if index == 0:
            marks.append("последняя")
        if updater.compare_versions(release.version, current) == 0:
            marks.append("установлена")
        suffix = "  " + ", ".join(marks) if marks else ""
        print("  %-10s %s%s" % (release.version, release.date, suffix))

    if not any(updater.compare_versions(release.version, current) == 0 for release in releases):
        print("\nустановленной версии %s в списке нет" % current)

    return EXIT_OK


def _run_update(args: argparse.Namespace) -> int:
    def progress(message: str) -> None:
        print(message, file=sys.stderr)

    result = updater.perform_update(
        requested=args.version,
        check=args.check,
        force=args.force,
        include_prerelease=args.pre,
        log=progress,
    )

    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    elif result.status == "updated":
        print("обновлено: %s -> %s" % (result.current, result.target))
        if result.leftover is not None:
            print("старый файл удалится при следующем запуске: %s" % result.leftover.name)
    elif result.status == "available":
        print("доступна версия %s, установлена %s" % (result.target, result.current))
    elif args.check:
        print("обновлений нет: установлена версия %s" % result.current)
    else:
        print("уже установлена версия %s" % result.current)

    if result.status == "current" and args.check:
        return EXIT_FAILED
    return EXIT_OK


def _run_command(name: str, argv: Sequence[str]) -> int:
    parser = build_command_parser(name)
    args = parser.parse_args(list(argv))

    if name == "versions" and args.limit <= 0:
        parser.error("--limit должен быть положительным")

    try:
        if name == "versions":
            return _run_versions(args)
        return _run_update(args)
    except updater.IntegrityError as exc:
        print("netcheck: %s" % exc, file=sys.stderr)
        return EXIT_NETWORK
    except updater.NetworkError as exc:
        print("netcheck: %s" % exc, file=sys.stderr)
        return EXIT_NETWORK
    except updater.UpdateError as exc:
        print("netcheck: %s" % exc, file=sys.stderr)
        return EXIT_FAILED
    except KeyboardInterrupt:
        print("netcheck: прервано", file=sys.stderr)
        return EXIT_INTERRUPTED
    except Exception as exc:
        if getattr(args, "debug", False):
            traceback.print_exc()
        print("netcheck: внутренняя ошибка: %s" % exc, file=sys.stderr)
        return EXIT_INTERNAL


def _families(args: argparse.Namespace) -> List[int]:
    if args.ipv4 and not args.ipv6:
        return [4]
    if args.ipv6 and not args.ipv4:
        return [6]
    return [4, 6]


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_streams()
    updater.cleanup_quietly()

    tokens = _normalize_tokens(argv)

    if tokens and tokens[0] in COMMANDS:
        return _run_command(tokens[0], tokens[1:])

    parser = build_parser()
    args = parser.parse_args(tokens)

    if args.update:
        return _run_command("update", [])
    if args.versions:
        return _run_command("versions", [])

    if args.no_http and args.no_ping:
        parser.error("--no-http и --no-ping нельзя использовать вместе")
    if args.http_timeout <= 0 or args.ping_timeout <= 0:
        parser.error("таймауты должны быть положительными")

    families = _families(args)

    try:
        report = collect(
            families,
            http_timeout=args.http_timeout,
            ping_timeout=args.ping_timeout,
            use_http=not args.no_http,
            use_ping=not args.no_ping,
            use_geo=not args.no_geo,
        )
    except KeyboardInterrupt:
        print("netcheck: прервано", file=sys.stderr)
        return EXIT_INTERRUPTED
    except Exception as exc:
        if args.debug:
            traceback.print_exc()
        print("netcheck: внутренняя ошибка: %s" % exc, file=sys.stderr)
        return EXIT_INTERNAL

    show_geo = not args.no_geo and not args.no_http

    if args.json:
        render_json(report, show_geo=show_geo)
    else:
        render_text(report, show_geo=show_geo)

    if report.internet is None:
        return EXIT_USAGE
    return EXIT_OK if report.internet else EXIT_NO_INTERNET
