import argparse
import difflib
import ipaddress
import json
import os
import sys
import time
import traceback
import urllib.parse
from typing import List, Optional, Sequence, Tuple

from . import __version__, binding, completion, i18n, localinfo, watch
from . import update as updater
from .checks import collect, collect_interface_summaries
from .models import SCHEMA_VERSION
from .output import (
    render_all_interfaces_json,
    render_all_interfaces_text,
    render_interfaces_json,
    render_interfaces_text,
    render_json,
    render_markdown,
    render_text,
)

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_NO_INTERNET = EXIT_FAILED
EXIT_USAGE = 2
EXIT_INTERNAL = 3
EXIT_NETWORK = 4
EXIT_SAVE = 5
EXIT_INTERRUPTED = 130

COMMANDS = ("update", "versions", "interfaces")
LANGUAGES = ("ru", "en", "auto")


LONG_OPTIONS = (
    "ipv4",
    "ipv6",
    "no-http",
    "no-ping",
    "no-geo",
    "no-local",
    "no-dns",
    "no-stun",
    "no-proxy",
    "ping-target",
    "list-interfaces",
    "interface",
    "all-interfaces",
    "check-url",
    "check-ping",
    "dns-server",
    "dns-timeout",
    "stun-timeout",
    "save",
    "watch",
    "completion",
    "verbose",
    "json",
    "debug",
    "version",
    "help",
    "lang",
    "http-timeout",
    "ping-timeout",
    "update",
    "versions",
    "check",
    "force",
    "pre",
    "all",
    "limit",
)


def _warn_config(message: str) -> None:
    print(message, file=sys.stderr)


def _normalize_tokens(argv: Optional[Sequence[str]]) -> List[str]:
    tokens = list(sys.argv[1:] if argv is None else argv)
    normalized = []

    for token in tokens:
        if token.startswith("-") and not token.startswith("--") and len(token) > 2:
            name = token[1:]
            base = name.split("=", 1)[0]
            if base in LONG_OPTIONS:
                normalized.append("--" + name)
                continue
        normalized.append(token)

    return normalized


def _extract_lang(tokens: Sequence[str]) -> Tuple[List[str], Optional[str]]:
    result: List[str] = []
    preset: Optional[str] = None
    index = 0
    items = list(tokens)

    while index < len(items):
        token = items[index]
        if token == "--lang":
            if index + 1 < len(items):
                preset = items[index + 1]
                index += 2
                continue
            result.append(token)
            index += 1
            continue
        if token.startswith("--lang="):
            preset = token[len("--lang="):]
            index += 1
            continue
        result.append(token)
        index += 1

    return result, preset


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        suggestion = self._suggest(message)
        if suggestion:
            message = message + i18n.t("cli.suggestion", options=suggestion)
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


def _base_parser(
    prog: str, description: str, epilog: str
) -> _ArgumentParser:
    parser = _ArgumentParser(
        prog=prog,
        description=description,
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=False,
    )
    parser.add_argument("-h", "--help", action="help", help=i18n.t("cli.help"))
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = _base_parser("netcheck", i18n.t("cli.description"), i18n.t("cli.epilog"))
    parser.add_argument("-4", "--ipv4", action="store_true", help=i18n.t("cli.ipv4"))
    parser.add_argument("-6", "--ipv6", action="store_true", help=i18n.t("cli.ipv6"))
    parser.add_argument("--lang", metavar="LANG", help=i18n.t("cli.lang"))
    parser.add_argument("--no-http", action="store_true", help=i18n.t("cli.no_http"))
    parser.add_argument("--no-ping", action="store_true", help=i18n.t("cli.no_ping"))
    parser.add_argument("--no-geo", action="store_true", help=i18n.t("cli.no_geo"))
    parser.add_argument("--no-local", action="store_true", help=i18n.t("cli.no_local"))
    parser.add_argument("--no-dns", action="store_true", help=i18n.t("cli.no_dns"))
    parser.add_argument("--no-stun", action="store_true", help=i18n.t("cli.no_stun"))
    parser.add_argument("--no-proxy", action="store_true", help=i18n.t("cli.no_proxy"))
    parser.add_argument(
        "--ping-target",
        action="append",
        default=[],
        metavar="IP",
        help=i18n.t("cli.ping_target"),
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help=i18n.t("cli.list_interfaces"),
    )
    parser.add_argument(
        "--interface",
        metavar="NAME|INDEX|IP",
        help=i18n.t("cli.interface"),
    )
    parser.add_argument(
        "--all-interfaces",
        action="store_true",
        help=i18n.t("cli.all_interfaces"),
    )
    parser.add_argument(
        "--check-url",
        action="append",
        nargs="+",
        default=[],
        metavar="URL",
        help=i18n.t("cli.check_url"),
    )
    parser.add_argument(
        "--check-ping",
        action="append",
        nargs="+",
        default=[],
        metavar="HOST",
        help=i18n.t("cli.check_ping"),
    )
    parser.add_argument(
        "--dns-server",
        action="append",
        nargs="+",
        default=[],
        metavar="IP",
        help=i18n.t("cli.dns_server"),
    )
    parser.add_argument(
        "--dns-timeout",
        type=float,
        default=2.0,
        metavar="SEC",
        help=i18n.t("cli.dns_timeout"),
    )
    parser.add_argument(
        "--stun-timeout",
        type=float,
        default=3.0,
        metavar="SEC",
        help=i18n.t("cli.stun_timeout"),
    )
    parser.add_argument(
        "--save",
        metavar="FILE",
        help=i18n.t("cli.save"),
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help=i18n.t("cli.watch"),
    )
    parser.add_argument(
        "--completion",
        metavar="SHELL",
        help=i18n.t("cli.completion"),
    )
    parser.add_argument("-v", "--verbose", action="store_true", help=i18n.t("cli.verbose"))
    parser.add_argument("-j", "--json", action="store_true", help=i18n.t("cli.json"))
    parser.add_argument(
        "--http-timeout",
        type=float,
        default=8.0,
        metavar="SEC",
        help=i18n.t("cli.http_timeout"),
    )
    parser.add_argument(
        "--ping-timeout",
        type=float,
        default=3.0,
        metavar="SEC",
        help=i18n.t("cli.ping_timeout"),
    )
    parser.add_argument("--debug", action="store_true", help=i18n.t("cli.debug"))
    parser.add_argument("--update", action="store_true", help=i18n.t("cli.update"))
    parser.add_argument("--versions", action="store_true", help=i18n.t("cli.versions"))
    parser.add_argument("--version", action="version", version="netcheck %s" % __version__)
    return parser


def build_command_parser(name: str) -> argparse.ArgumentParser:
    if name == "interfaces":
        parser = _base_parser(
            "netcheck interfaces",
            i18n.t("cmd.interfaces.description"),
            i18n.t("cli.interfaces_epilog"),
        )
        parser.add_argument(
            "action",
            choices=("list",),
            help=i18n.t("cmd.interfaces.action"),
        )
        parser.add_argument("-j", "--json", action="store_true", help=i18n.t("cli.json"))
    elif name == "update":
        parser = _base_parser(
            "netcheck update",
            i18n.t("cmd.update.description"),
            i18n.t("cli.update_epilog"),
        )
        parser.add_argument(
            "version", nargs="?", help=i18n.t("cmd.update.version")
        )
        parser.add_argument("--check", action="store_true", help=i18n.t("cmd.update.check"))
        parser.add_argument("--force", action="store_true", help=i18n.t("cmd.update.force"))
        parser.add_argument("--pre", action="store_true", help=i18n.t("cmd.update.pre"))
        parser.add_argument("-j", "--json", action="store_true", help=i18n.t("cli.json"))
    else:
        parser = _base_parser(
            "netcheck versions",
            i18n.t("cmd.versions.description"),
            i18n.t("cli.versions_epilog"),
        )
        parser.add_argument("--all", action="store_true", help=i18n.t("cmd.versions.all"))
        parser.add_argument(
            "--limit",
            type=int,
            default=30,
            metavar="N",
            help=i18n.t("cmd.versions.limit"),
        )
        parser.add_argument("-j", "--json", action="store_true", help=i18n.t("cli.json"))

    parser.add_argument("--lang", metavar="LANG", help=i18n.t("cli.lang"))
    parser.add_argument("--no-proxy", action="store_true", help=i18n.t("cli.no_proxy"))
    parser.add_argument("--debug", action="store_true", help=i18n.t("cli.debug"))
    return parser


def _run_interfaces(args: argparse.Namespace) -> int:
    info = localinfo.collect_local()
    if args.json:
        render_interfaces_json(info)
    else:
        render_interfaces_text(info)
    return EXIT_OK


def _run_versions(args: argparse.Namespace) -> int:
    releases = updater.list_releases(
        include_prerelease=args.all, limit=args.limit, use_proxy=not args.no_proxy
    )
    current = __version__

    if args.json:
        payload = {
            "schema": SCHEMA_VERSION,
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
        print(i18n.t("versions.none"))
        return EXIT_FAILED

    print(i18n.t("versions.header", repo=updater.repository()))
    for index, release in enumerate(releases):
        marks = []
        if index == 0:
            marks.append(i18n.t("versions.latest"))
        if updater.compare_versions(release.version, current) == 0:
            marks.append(i18n.t("versions.installed"))
        suffix = "  " + ", ".join(marks) if marks else ""
        print("  %-10s %s%s" % (release.version, release.date, suffix))

    if not any(updater.compare_versions(release.version, current) == 0 for release in releases):
        print("\n" + i18n.t("versions.not_listed", version=current))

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
        use_proxy=not args.no_proxy,
    )

    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    elif result.status == "updated":
        print(i18n.t("update.updated", current=result.current, target=result.target))
        if result.leftover is not None:
            print(i18n.t("update.leftover", name=result.leftover.name))
    elif result.status == "available":
        print(i18n.t("update.available", target=result.target, current=result.current))
    elif args.check:
        print(i18n.t("update.no_updates", current=result.current))
    else:
        print(i18n.t("update.current", current=result.current))

    if result.status == "current" and args.check:
        return EXIT_FAILED
    return EXIT_OK


def _run_command(name: str, argv: Sequence[str]) -> int:
    parser = build_command_parser(name)
    args = parser.parse_args(list(argv))

    if name == "versions" and args.limit <= 0:
        parser.error(i18n.t("cli.error_limit"))

    try:
        if name == "interfaces":
            return _run_interfaces(args)
        if name == "versions":
            return _run_versions(args)
        return _run_update(args)
    except updater.IntegrityError as exc:
        print(i18n.t("error.prefix", message=str(exc)), file=sys.stderr)
        return EXIT_NETWORK
    except updater.NetworkError as exc:
        print(i18n.t("error.prefix", message=str(exc)), file=sys.stderr)
        return EXIT_NETWORK
    except updater.UpdateError as exc:
        print(i18n.t("error.prefix", message=str(exc)), file=sys.stderr)
        return EXIT_FAILED
    except KeyboardInterrupt:
        print(i18n.t("error.interrupted"), file=sys.stderr)
        return EXIT_INTERRUPTED
    except Exception as exc:
        if getattr(args, "debug", False):
            traceback.print_exc()
        print(i18n.t("error.internal", error=str(exc)), file=sys.stderr)
        return EXIT_INTERNAL


def _families(args: argparse.Namespace) -> List[int]:
    if args.ipv4 and not args.ipv6:
        return [4]
    if args.ipv6 and not args.ipv4:
        return [6]
    return [4, 6]


def _parse_ping_targets(
    parser: argparse.ArgumentParser, values: Sequence[str]
) -> List[str]:
    targets: List[str] = []
    for value in values:
        text = str(value).strip()
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            parser.error(i18n.t("cli.error_ping_target", value=value))
        rendered = str(address)
        if rendered not in targets:
            targets.append(rendered)
    return targets


def _flatten_values(values: Sequence[object]) -> List[str]:
    result: List[str] = []
    for item in values:
        if isinstance(item, (list, tuple)):
            result.extend(str(part) for part in item)
        else:
            result.append(str(item))
    return result


def _is_http_url(text: str) -> bool:
    parsed = urllib.parse.urlsplit(text)
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)


def _parse_check_urls(
    parser: argparse.ArgumentParser, values: Sequence[str]
) -> List[str]:
    urls: List[str] = []
    for raw in _flatten_values(values):
        text = str(raw).strip()
        parts = [part.strip() for part in text.split(",") if part.strip()]
        items = parts if len(parts) > 1 and all(_is_http_url(part) for part in parts) else [text]
        for item in items:
            if not _is_http_url(item):
                parser.error(i18n.t("cli.error_check_url", value=item))
            if item not in urls:
                urls.append(item)
    return urls


def _parse_check_pings(
    parser: argparse.ArgumentParser, values: Sequence[str]
) -> List[str]:
    hosts: List[str] = []
    for raw in _flatten_values(values):
        for part in str(raw).split(","):
            text = part.strip()
            if not text:
                parser.error(i18n.t("cli.error_check_ping"))
            if text not in hosts:
                hosts.append(text)
    return hosts


def _parse_dns_servers(
    parser: argparse.ArgumentParser, values: Sequence[str]
) -> List[str]:
    servers: List[str] = []
    for raw in _flatten_values(values):
        for part in str(raw).split(","):
            text = part.strip()
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                parser.error(i18n.t("cli.error_dns_server", value=part))
            rendered = str(address)
            if rendered not in servers:
                servers.append(rendered)
    return servers


def _save_format(parser: argparse.ArgumentParser, path: str) -> str:
    extension = os.path.splitext(path)[1].lower()
    mapping = {".txt": "txt", ".json": "json", ".md": "md"}
    kind = mapping.get(extension)
    if kind is None:
        parser.error(i18n.t("cli.error_save_format", ext=extension or path))
    return kind


def _write_report_file(
    path: str,
    kind: str,
    report: object,
    show_geo: bool,
    verbose: bool,
) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        if kind == "json":
            render_json(report, show_geo=show_geo, stream=handle)
        elif kind == "md":
            render_markdown(report, show_geo=show_geo, verbose=verbose, stream=handle)
        else:
            render_text(report, show_geo=show_geo, verbose=verbose, stream=handle)


def _collect_report(
    args: argparse.Namespace,
    families: Sequence[int],
    bind: object,
    ping_targets: Sequence[str],
    check_urls: Sequence[str],
    check_pings: Sequence[str],
    custom_dns_servers: Sequence[str],
) -> object:
    return collect(
        families,
        http_timeout=args.http_timeout,
        ping_timeout=args.ping_timeout,
        use_http=not args.no_http,
        use_ping=not args.no_ping,
        use_geo=not args.no_geo,
        use_local=not args.no_local,
        use_dns=not args.no_dns,
        use_stun=not args.no_stun,
        ping_targets=list(ping_targets) or None,
        verbose=args.verbose,
        use_proxy=not args.no_proxy,
        bind=bind,
        check_urls=list(check_urls) or None,
        check_pings=list(check_pings) or None,
        dns_timeout=args.dns_timeout,
        stun_timeout=args.stun_timeout,
        custom_dns_servers=list(custom_dns_servers) or None,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_streams()

    tokens = _normalize_tokens(argv)
    tokens, lang = _extract_lang(tokens)
    if tokens and tokens[0] == "-interfaces":
        tokens[0] = "interfaces"

    if lang is not None and lang not in LANGUAGES:
        i18n.select_language_without_save()
        if tokens and tokens[0] in COMMANDS:
            error_parser = build_command_parser(tokens[0])
        else:
            error_parser = build_parser()
        error_parser.error(i18n.t("warning.invalid_lang", value=lang))

    i18n.init_language(lang, warn=_warn_config)
    updater.cleanup_quietly()

    if tokens and tokens[0] in COMMANDS:
        return _run_command(tokens[0], tokens[1:])

    parser = build_parser()
    args = parser.parse_args(tokens)

    if args.update:
        child: List[str] = []
        if args.json:
            child.append("--json")
        if args.no_proxy:
            child.append("--no-proxy")
        if args.debug:
            child.append("--debug")
        return _run_command("update", child)
    if args.versions:
        child = []
        if args.json:
            child.append("--json")
        if args.no_proxy:
            child.append("--no-proxy")
        if args.debug:
            child.append("--debug")
        return _run_command("versions", child)

    if args.completion is not None:
        shell = str(args.completion).strip().lower()
        if shell not in completion.SHELLS:
            parser.error(i18n.t("cli.error_completion", value=args.completion))
        sys.stdout.write(completion.script(shell))
        return EXIT_OK

    if args.no_http and args.no_ping:
        parser.error(i18n.t("cli.conflict_http_ping"))
    if not (
        args.http_timeout > 0
        and args.ping_timeout > 0
        and args.dns_timeout > 0
        and args.stun_timeout > 0
    ):
        parser.error(i18n.t("cli.error_timeouts"))
    list_requested = bool(
        args.list_interfaces
        or (args.interface and str(args.interface).strip().lower() == "list")
    )
    if args.interface and not list_requested and args.all_interfaces:
        parser.error(i18n.t("cli.error_interface_conflict"))
    if args.save and (list_requested or args.all_interfaces):
        parser.error(i18n.t("cli.error_save_mode"))
    if args.watch and (args.json or args.save or list_requested or args.all_interfaces):
        parser.error(i18n.t("cli.error_watch_conflict"))

    save_kind = _save_format(parser, args.save) if args.save else None

    if list_requested:
        info = localinfo.collect_local()
        if args.json:
            render_interfaces_json(info)
        else:
            render_interfaces_text(info)
        return EXIT_OK

    if args.all_interfaces:
        info = localinfo.collect_local()
        summaries = collect_interface_summaries(
            info,
            http_timeout=args.http_timeout,
            ping_timeout=args.ping_timeout,
            use_http=not args.no_http,
            use_ping=not args.no_ping,
            use_proxy=not args.no_proxy,
        )
        if args.json:
            render_all_interfaces_json(summaries)
        else:
            render_all_interfaces_text(summaries)
        return EXIT_OK

    ping_targets = _parse_ping_targets(parser, args.ping_target)
    check_urls = _parse_check_urls(parser, args.check_url)
    check_pings = _parse_check_pings(parser, args.check_ping)
    custom_dns_servers = _parse_dns_servers(parser, args.dns_server)
    families = _families(args)

    bind = None
    if args.interface:
        local = localinfo.collect_local()
        selected = binding.select_interface(local, args.interface)
        if selected is None:
            parser.error(i18n.t("cli.error_interface", value=args.interface))
        bind = binding.make_binding(selected)

    show_geo = not args.no_geo and not args.no_http

    if args.watch:
        print(i18n.t("watch.started"), flush=True)
        previous_report = None
        try:
            while True:
                cycle_started = time.perf_counter()
                try:
                    current_report = _collect_report(
                        args,
                        families,
                        bind,
                        ping_targets,
                        check_urls,
                        check_pings,
                        custom_dns_servers,
                    )
                except KeyboardInterrupt:
                    raise
                except Exception as exc:
                    if args.debug:
                        traceback.print_exc()
                    print(
                        i18n.t("error.internal", error=str(exc)),
                        file=sys.stderr,
                        flush=True,
                    )
                    current_report = None
                if current_report is not None:
                    if previous_report is None:
                        render_text(
                            current_report,
                            show_geo=show_geo,
                            verbose=args.verbose,
                        )
                        sys.stdout.flush()
                    else:
                        events = watch.diff_reports(previous_report, current_report)
                        stamp = time.strftime("%H:%M:%S")
                        for event in events:
                            lines = event.split("\n")
                            print("[%s] %s" % (stamp, lines[0]), flush=True)
                            for line in lines[1:]:
                                print(line, flush=True)
                    previous_report = current_report
                remaining = watch.WATCH_INTERVAL - (time.perf_counter() - cycle_started)
                if remaining > 0:
                    time.sleep(remaining)
        except KeyboardInterrupt:
            print(i18n.t("watch.stopped"))
            return EXIT_OK

    try:
        report = _collect_report(
            args,
            families,
            bind,
            ping_targets,
            check_urls,
            check_pings,
            custom_dns_servers,
        )
    except KeyboardInterrupt:
        print(i18n.t("error.interrupted"), file=sys.stderr)
        return EXIT_INTERRUPTED
    except Exception as exc:
        if args.debug:
            traceback.print_exc()
        print(i18n.t("error.internal", error=str(exc)), file=sys.stderr)
        return EXIT_INTERNAL

    if args.json:
        render_json(report, show_geo=show_geo)
    else:
        render_text(report, show_geo=show_geo, verbose=args.verbose)

    if args.save and save_kind is not None:
        try:
            _write_report_file(args.save, save_kind, report, show_geo, args.verbose)
        except OSError as exc:
            print(
                i18n.t("error.save_failed", path=args.save, error=str(exc)),
                file=sys.stderr,
            )
            return EXIT_SAVE

    if report.verdict == "online":
        return EXIT_OK
    if report.verdict in ("restricted", "offline"):
        return EXIT_NO_INTERNET
    return EXIT_USAGE
