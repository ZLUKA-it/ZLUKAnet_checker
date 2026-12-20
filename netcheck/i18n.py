import ctypes
import locale
import os
import subprocess
import sys
from typing import Callable, Dict, Optional

from . import config

SUPPORTED = ("ru", "en")
DEFAULT = "ru"

_LANGUAGE = DEFAULT


def _pack(ru: str, en: str) -> Dict[str, str]:
    return {"ru": ru, "en": en}


STRINGS: Dict[str, Dict[str, str]] = {
    # labels
    "label.asn": _pack("ASN", "ASN"),
    "label.organization": _pack("организация", "organization"),
    "label.country": _pack("страна", "country"),
    "label.country_name": _pack("название страны", "country name"),
    "label.continent": _pack("континент", "continent"),
    "label.region": _pack("регион", "region"),
    "label.city": _pack("город", "city"),
    "label.timezone": _pack("часовой пояс", "timezone"),
    "label.postal": _pack("почтовый индекс", "postal code"),
    "label.coordinates": _pack("координаты", "coordinates"),
    "label.isp": _pack("ISP", "ISP"),
    "label.source": _pack("источник", "source"),
    "public.no_connection": _pack("{family}: нет подключения", "{family}: no connection"),
    "public.no_data": _pack("{family}: данные не получены", "{family}: no data received"),
    "public.geo_not_received": _pack(
        "{family}: {ip} (геоданные не получены)",
        "{family}: {ip} (geo data not received)",
    ),
    "public.stun_only": _pack(
        "{family}: {ip} (STUN, геоданные не получены)",
        "{family}: {ip} (STUN, geo data not received)",
    ),
    "watch.started": _pack(
        "Наблюдение запущено. Для остановки нажмите Ctrl+C.",
        "Watching started. Press Ctrl+C to stop.",
    ),
    "watch.stopped": _pack("Наблюдение остановлено.", "Watching stopped."),
    "watch.internet.appeared": _pack("Появился интернет.", "Internet appeared."),
    "watch.internet.lost": _pack("Пропал интернет.", "Internet lost."),
    "watch.internet.restricted": _pack("Интернет ограничен.", "Internet is restricted."),
    "watch.internet.changed": _pack(
        "Изменилось состояние интернета: {old} -> {new}",
        "Internet state changed: {old} -> {new}",
    ),
    "watch.verdict.online": _pack("доступен", "available"),
    "watch.verdict.restricted": _pack("ограничен", "restricted"),
    "watch.verdict.offline": _pack("недоступен", "unavailable"),
    "watch.verdict.unknown": _pack("не проверялся", "not checked"),
    "watch.interface.added": _pack(
        "Появился интерфейс {name}. Его параметры:",
        "Interface {name} appeared. Its parameters:",
    ),
    "watch.interface.removed": _pack(
        "Интерфейс {name} пропал.",
        "Interface {name} disappeared.",
    ),
    "watch.interface.changed": _pack(
        "Изменились настройки интерфейса {name}, его параметры теперь:",
        "Interface {name} settings changed, its parameters are now:",
    ),
    "watch.primary.changed": _pack(
        "Основной интерфейс изменён: {old} -> {new}",
        "Primary interface changed: {old} -> {new}",
    ),
    "watch.dns.changed": _pack(
        "Изменились настройки DNS: {old} -> {new}",
        "DNS settings changed: {old} -> {new}",
    ),
    "watch.dns.working": _pack("DNS работает.", "DNS is working."),
    "watch.dns.failed": _pack("DNS перестал работать.", "DNS stopped working."),
    "watch.dns_server.changed": _pack(
        "DNS-сервер {address}: {old} -> {new}",
        "DNS server {address}: {old} -> {new}",
    ),
    "watch.dns_server.ok": _pack("отвечает", "responds"),
    "watch.dns_server.fail": _pack("не отвечает", "no response"),
    "watch.public.appeared": _pack(
        "Появился публичный {family}: {ip}",
        "Public {family} appeared: {ip}",
    ),
    "watch.public.lost": _pack(
        "Пропал публичный {family}: был {ip}",
        "Public {family} disappeared: was {ip}",
    ),
    "watch.public.changed": _pack(
        "Изменился публичный {family}: {old} -> {new}",
        "Public {family} changed: {old} -> {new}",
    ),
    "watch.https.changed": _pack(
        "Изменилось состояние HTTPS ({family}): {old} -> {new}",
        "HTTPS state changed ({family}): {old} -> {new}",
    ),
    "watch.icmp.changed": _pack(
        "Изменилось состояние ICMP ({family}): {old} -> {new}",
        "ICMP state changed ({family}): {old} -> {new}",
    ),
    # sections
    "section.public": _pack("Публичный IP:", "Public IP:"),
    "section.local": _pack("Локальная сеть:", "Local network:"),
    "section.dns": _pack("DNS:", "DNS:"),
    "section.external": _pack("Внешние адреса:", "External addresses:"),
    "section.https": _pack("HTTPS:", "HTTPS:"),
    "section.icmp": _pack("ICMP:", "ICMP:"),
    "section.url_checks": _pack("Проверка URL:", "URL checks:"),
    "section.extra_ping": _pack("Дополнительный ping:", "Extra ping:"),
    # interface
    "interface.line": _pack("Интерфейс: {name} (индекс {index})", "Interface: {name} (index {index})"),
    "interfaces.title": _pack("Интерфейсы:", "Interfaces:"),
    "interfaces.none": _pack("активные интерфейсы не найдены", "no active interfaces found"),
    "interfaces.line": _pack(
        "{name} (индекс {index}, MTU {mtu}{primary})",
        "{name} (index {index}, MTU {mtu}{primary})",
    ),
    "interfaces.primary": _pack(", основной", ", primary"),
    "alliface.title": _pack("Проверка по интерфейсам:", "Interface checks:"),
    "alliface.empty": _pack("нет интерфейсов для проверки", "no interfaces to check"),
    "alliface.col.interface": _pack("Интерфейс", "Interface"),
    "alliface.col.id": _pack("ID", "ID"),
    "alliface.col.family": _pack("Семейство", "Family"),
    "alliface.col.local": _pack("Локальный адрес", "Local address"),
    "alliface.col.gateway": _pack("Шлюз", "Gateway"),
    "alliface.col.public": _pack("Публичный IP", "Public IP"),
    "alliface.col.dns": _pack("DNS", "DNS"),
    "alliface.col.https": _pack("HTTPS", "HTTPS"),
    "alliface.col.icmp": _pack("ICMP", "ICMP"),
    "alliface.col.status": _pack("Статус", "Status"),
    "alliface.status.online": _pack("доступен", "available"),
    "alliface.status.restricted": _pack("ограничен", "restricted"),
    "alliface.status.offline": _pack("недоступен", "unavailable"),
    "alliface.status.unknown": _pack("-", "-"),
    "alliface.none": _pack("-", "-"),
    # local
    "local.label.interface": _pack("интерфейс:", "interface:"),
    "local.label.ipv4": _pack("IPv4:", "IPv4:"),
    "local.label.ipv6_link_local": _pack("IPv6 link-local:", "IPv6 link-local:"),
    "local.label.ipv6": _pack("IPv6:", "IPv6:"),
    "local.label.gateway": _pack("шлюз:", "gateway:"),
    "local.label.dns": _pack("DNS:", "DNS:"),
    "local.interface_value": _pack("{name} (MTU {mtu})", "{name} (MTU {mtu})"),
    "local.interface_value_no_mtu": _pack("{name}", "{name}"),
    "local.no_data": _pack(
        "  не удалось получить данные о сетевых интерфейсах",
        "  could not read network interface data",
    ),
    "local.other": _pack("  другие интерфейсы:", "  other interfaces:"),
    "local.other_line": _pack("    {name}: {summary}", "    {name}: {summary}"),
    "local.other_ipv4": _pack("IPv4 {value}", "IPv4 {value}"),
    "local.other_ipv6": _pack("IPv6 {value}", "IPv6 {value}"),
    "local.other_gateway": _pack("шлюз {value}", "gateway {value}"),
    # dns
    "dns.servers": _pack("  серверы:", "  servers:"),
    "dns.custom_servers": _pack("  указанные серверы:", "  specified servers:"),
    "dns.names": _pack("  имена:", "  names:"),
    "dns.col.server": _pack("Сервер", "Server"),
    "dns.col.status": _pack("Статус", "Status"),
    "dns.col.name": _pack("Имя", "Name"),
    "dns.col.type": _pack("Тип", "Type"),
    "dns.col.result": _pack("Результат", "Result"),
    "dns.col.time": _pack("Время", "Time"),
    "dns.server_ok": _pack("отвечает, {ms} ms", "responds, {ms} ms"),
    "dns.server_fail": _pack("не отвечает: {reason}", "no response: {reason}"),
    "dns.server_none": _pack("не найдены", "not found"),
    "dns.check_no_data": _pack("нет записей", "no records"),
    "dns.check_fail": _pack("ошибка DNS ({reason})", "DNS error ({reason})"),
    "dns.time": _pack("{ms} ms", "{ms} ms"),
    # stun
    "stun.ok": _pack("{family} (STUN): {ip}:{port}", "{family} (STUN): {ip}:{port}"),
    "stun.fail": _pack("{family} (STUN): не отвечает ({reason})", "{family} (STUN): no response ({reason})"),
    # endpoint names
    "endpoint.cloudflare-ip": _pack("Cloudflare (IP)", "Cloudflare (IP)"),
    "endpoint.cloudflare": _pack("Cloudflare", "Cloudflare"),
    "endpoint.google": _pack("Google", "Google"),
    "endpoint.apple": _pack("Apple", "Apple"),
    # https
    "https.state.ok": _pack("{family}: доступен ({ok}/{total})", "{family}: available ({ok}/{total})"),
    "https.state.partial": _pack(
        "{family}: доступен, но не все сервисы ответили ({ok}/{total})",
        "{family}: available, but not every service responded ({ok}/{total})",
    ),
    "https.state.dns_problem": _pack(
        "{family}: доступен, но DNS не работает ({ok}/{total})",
        "{family}: available, but DNS does not work ({ok}/{total})",
    ),
    "https.state.tls_intercepted": _pack(
        "{family}: недоступен — TLS-соединение перехватывается ({ok}/{total})",
        "{family}: unavailable — TLS connection is intercepted ({ok}/{total})",
    ),
    "https.state.none": _pack("{family}: нет подключения ({ok}/{total})", "{family}: no connection ({ok}/{total})"),
    "https.service_failed": _pack(
        "  не ответил сервис: {name} — {reason} (это не проблема вашей сети)",
        "  service did not respond: {name} — {reason} (this is not a problem with your network)",
    ),
    "https.verbose_ok": _pack("доступен, {ms} ms", "available, {ms} ms"),
    "https.verbose_fail": _pack("ошибка: {reason} ({detail})", "error: {reason} ({detail})"),
    "https.verbose_line": _pack("  {family} {name}: {status} — {url}", "  {family} {name}: {status} — {url}"),
    "url.ok": _pack(
        "  {family} {url}: доступен (HTTP {status}), {ms} ms",
        "  {family} {url}: available (HTTP {status}), {ms} ms",
    ),
    "url.fail": _pack(
        "  {family} {url}: ошибка: {reason} ({detail})",
        "  {family} {url}: error: {reason} ({detail})",
    ),
    "extra_ping.ok": _pack(
        "  {family} {host}: доступен, {ms} ms",
        "  {family} {host}: available, {ms} ms",
    ),
    "extra_ping.fail": _pack(
        "  {family} {host}: не ответил: {reason}",
        "  {family} {host}: no response: {reason}",
    ),
    # ping
    "ping.ok": _pack("{family}: {ok}/{total}", "{family}: {ok}/{total}"),
    "ping.mixed": _pack("{family}: {ok}/{total}", "{family}: {ok}/{total}"),
    "ping.all_failed": _pack(
        "{family}: 0/{total} — узлы не ответили (ICMP часто закрыт провайдером или фаерволом, на итог не влияет)",
        "{family}: 0/{total} — no replies (ICMP is often blocked by an ISP or firewall; does not affect the result)",
    ),
    "ping.unavailable": _pack(
        "{family}: недоступен (нет утилиты ping или нет прав)",
        "{family}: unavailable (ping utility is missing or permission is denied)",
    ),
    "ping.no_targets": _pack("{family}: не проверялся", "{family}: not checked"),
    # verdict
    "verdict.online": _pack("Интернет: доступен", "Internet: available"),
    "verdict.restricted_icmp": _pack(
        "Интернет: ограничен — HTTPS недоступен, ICMP отвечает",
        "Internet: restricted — HTTPS is unavailable, ICMP replies",
    ),
    "verdict.restricted_tls": _pack(
        "Интернет: ограничен — HTTPS недоступен, TLS-соединение перехватывается",
        "Internet: restricted — HTTPS is unavailable, TLS is intercepted",
    ),
    "verdict.offline": _pack("Интернет: недоступен", "Internet: unavailable"),
    "verdict.unknown": _pack("Интернет: не проверялся", "Internet: not checked"),
    "verdict.time": _pack("{text}, {seconds:.1f} s", "{text}, {seconds:.1f} s"),
    # notes
    "note.http_service_failed": _pack(
        "Примечание: часть HTTPS-сервисов не ответила — это проблема сервисов, а не вашей сети.",
        "Note: some HTTPS services did not respond — that is a problem with the services, not your network.",
    ),
    "note.tls_intercepted": _pack(
        "Примечание: TCP-соединение устанавливается, но TLS не проходит — возможен вход в сеть (captive portal) или блокировка HTTPS.",
        "Note: TCP connects but TLS fails — a captive portal or HTTPS blocking is possible.",
    ),
    "note.dns_failed": _pack(
        "Примечание: DNS не работает — имена не разрешаются.",
        "Note: DNS is not working — names do not resolve.",
    ),
    "note.geo_service_failed": _pack(
        "Примечание: геоданные не получены ни от одного сервиса.",
        "Note: geo data was not received from any service.",
    ),
    "note.icmp_unavailable": _pack(
        "Примечание: ICMP недоступен (нет утилиты ping или прав) — на итог не влияет.",
        "Note: ICMP is unavailable (missing ping utility or permission denied) — does not affect the result.",
    ),
    "note.icmp_no_replies": _pack(
        "Примечание: ICMP не отвечает (часто закрыт провайдером или фаерволом) — на итог не влияет.",
        "Note: ICMP does not reply (often blocked by an ISP or firewall) — does not affect the result.",
    ),
    "note.stun_failed": _pack(
        "Примечание: STUN не ответил — внешний адрес по UDP определить не удалось.",
        "Note: STUN did not respond — external UDP address could not be determined.",
    ),
    # error kinds
    "err.dns_failed": _pack("DNS не отвечает", "DNS failed"),
    "err.dns_no_address": _pack("DNS не вернул адрес", "DNS returned no address"),
    "err.timeout_connect": _pack("таймаут подключения", "connection timeout"),
    "err.timeout_tls": _pack("таймаут TLS", "TLS timeout"),
    "err.timeout_read": _pack("таймаут ответа", "read timeout"),
    "err.refused": _pack("соединение отклонено", "connection refused"),
    "err.unreachable": _pack("сеть недоступна", "network unreachable"),
    "err.reset": _pack("соединение сброшено", "connection reset"),
    "err.tls_cert": _pack("ошибка сертификата TLS", "TLS certificate error"),
    "err.tls_error": _pack("ошибка TLS", "TLS error"),
    "err.proxy_error": _pack("ошибка прокси", "proxy error"),
    "err.http_status": _pack("неверный HTTP-статус", "unexpected HTTP status"),
    "err.invalid_response": _pack("некорректный ответ сервиса", "invalid response"),
    # proxy
    "proxy.line": _pack(
        "Прокси: {url} ({source}) — публичный IP ниже показан для прокси",
        "Proxy: {url} ({source}) — the public IP below belongs to the proxy",
    ),
    "proxy.source.system": _pack("системный", "system"),
    "proxy.source.env": _pack("переменные окружения", "environment"),
    "proxy.via": _pack(" (через прокси)", " (via proxy)"),
    "proxy.via_short": _pack("через прокси", "via proxy"),
    "err.network_error": _pack("сетевая ошибка", "network error"),
    "err.timeout": _pack("таймаут", "timeout"),
    "err.permission": _pack("нет доступа", "permission denied"),
    "err.tool_missing": _pack("нет утилиты", "utility missing"),
    "err.usage_error": _pack("ошибка запуска", "usage error"),
    "err.no_response": _pack("нет ответа", "no response"),
    # warnings
    "warning.config_save": _pack(
        "netcheck: не удалось сохранить настройку языка: {error}",
        "netcheck: could not save language setting: {error}",
    ),
    "warning.invalid_lang": _pack(
        "неизвестный язык: {value} (доступно: ru, en, auto)",
        "unknown language: {value} (available: ru, en, auto)",
    ),
    # cli help
    "cli.description": _pack(
        "Проверка публичных IP-адресов и доступности интернета.",
        "Check public IP addresses and internet connectivity.",
    ),
    "cli.help": _pack("показать эту справку и выйти", "show this help and exit"),
    "cli.lang": _pack(
        "язык вывода: ru, en или auto (запоминается; auto — определить заново)",
        "output language: ru, en or auto (remembered; auto — detect again)",
    ),
    "cli.ipv4": _pack("проверять только IPv4", "check IPv4 only"),
    "cli.ipv6": _pack("проверять только IPv6", "check IPv6 only"),
    "cli.no_http": _pack("не выполнять HTTPS-запросы", "skip HTTPS requests"),
    "cli.no_ping": _pack("не выполнять ICMP-проверки", "skip ICMP checks"),
    "cli.no_geo": _pack(
        "не запрашивать геоданные (HTTPS-проверка остаётся)",
        "skip geo lookups (HTTPS checks remain)",
    ),
    "cli.no_local": _pack("не проверять локальную сеть и интерфейсы", "skip local network interfaces"),
    "cli.no_dns": _pack("не проверять DNS", "skip DNS checks"),
    "cli.no_stun": _pack("не проверять внешний адрес через STUN", "skip STUN external address check"),
    "cli.no_proxy": _pack(
        "не использовать прокси (полностью игнорировать системный прокси)",
        "do not use a proxy (ignore the system proxy completely)",
    ),
    "cli.ping_target": _pack(
        "IP-адрес для ICMP-проверки (можно повторять; заменяет стандартный набор)",
        "IP address for ICMP checks (repeatable; replaces the default set)",
    ),
    "cli.conflict_http_ping": _pack(
        "--no-http и --no-ping нельзя использовать вместе",
        "--no-http and --no-ping cannot be used together",
    ),
    "cli.error_timeouts": _pack(
        "таймауты должны быть положительными",
        "timeouts must be positive",
    ),
    "cli.error_ping_target": _pack(
        "некорректный IP-адрес для --ping-target: {value}",
        "invalid IP address for --ping-target: {value}",
    ),
    "cli.error_limit": _pack(
        "--limit должен быть положительным",
        "--limit must be positive",
    ),
    "cli.error_interface": _pack(
        "интерфейс не найден: {value}",
        "interface not found: {value}",
    ),
    "cli.error_interface_conflict": _pack(
        "--interface и --all-interfaces нельзя использовать вместе",
        "--interface and --all-interfaces cannot be used together",
    ),
    "cli.error_check_url": _pack(
        "некорректный URL для --check-url: {value} (нужен http:// или https://)",
        "invalid URL for --check-url: {value} (http:// or https:// required)",
    ),
    "cli.error_check_ping": _pack(
        "пустой узел для --check-ping",
        "empty host for --check-ping",
    ),
    "cli.error_save_format": _pack(
        "неподдерживаемый формат файла: {ext} (доступно: .txt, .json, .md)",
        "unsupported file format: {ext} (available: .txt, .json, .md)",
    ),
    "cli.error_save_mode": _pack(
        "--save не поддерживается вместе с --list-interfaces и --all-interfaces",
        "--save is not supported with --list-interfaces or --all-interfaces",
    ),
    "cli.error_dns_server": _pack(
        "некорректный IP-адрес для --dns-server: {value}",
        "invalid IP address for --dns-server: {value}",
    ),
    "cli.error_completion": _pack(
        "неподдерживаемая оболочка для --completion: {value} (доступно: bash, zsh, fish, powershell)",
        "unsupported shell for --completion: {value} (available: bash, zsh, fish, powershell)",
    ),
    "cli.error_watch_conflict": _pack(
        "--watch не сочетается с --json, --save, --list-interfaces, --all-interfaces и --completion",
        "--watch cannot be used with --json, --save, --list-interfaces, --all-interfaces, or --completion",
    ),
    "cli.suggestion": _pack(
        "\nвозможно, вы имели в виду: {options}",
        "\ndid you mean: {options}",
    ),
    "cli.json": _pack("вывести результат в JSON", "output JSON"),
    "cli.verbose": _pack("подробный вывод (эндпоинты, интерфейсы, причины)", "verbose output (endpoints, interfaces, reasons)"),
    "cli.http_timeout": _pack("таймаут HTTPS-запроса в секундах (по умолчанию 8)", "HTTPS request timeout in seconds (default 8)"),
    "cli.ping_timeout": _pack("таймаут одной ICMP-проверки в секундах (по умолчанию 3)", "single ICMP timeout in seconds (default 3)"),
    "cli.debug": _pack("показывать трассировку при ошибках", "show traceback on errors"),
    "cli.list_interfaces": _pack("показать сетевые интерфейсы и выйти", "list network interfaces and exit"),
    "cli.interface": _pack(
        "проверять через указанный интерфейс (имя, индекс или IP; list — показать список)",
        "check through the specified interface (name, index, or IP; list — show the list)",
    ),
    "cli.all_interfaces": _pack(
        "краткая проверка по всем интерфейсам",
        "brief check for every interface",
    ),
    "cli.check_url": _pack(
        "дополнительно проверить URL (можно несколько значений и повторов)",
        "additionally check URLs (multiple values and repeats allowed)",
    ),
    "cli.check_ping": _pack(
        "дополнительно пропинговать узлы (можно несколько значений и повторов)",
        "additionally ping hosts (multiple values and repeats allowed)",
    ),
    "cli.save": _pack(
        "сохранить отчёт в файл (.txt, .json, .md)",
        "save the report to a file (.txt, .json, .md)",
    ),
    "cli.watch": _pack(
        "наблюдать за изменениями сети до Ctrl+C",
        "watch for network changes until Ctrl+C",
    ),
    "cli.dns_server": _pack(
        "дополнительно проверить DNS-сервер (можно несколько значений и повторов)",
        "additionally check a DNS server (multiple values and repeats allowed)",
    ),
    "cli.dns_timeout": _pack(
        "таймаут DNS-запроса в секундах (по умолчанию 2)",
        "DNS request timeout in seconds (default 2)",
    ),
    "cli.stun_timeout": _pack(
        "таймаут STUN-запроса в секундах (по умолчанию 3)",
        "STUN request timeout in seconds (default 3)",
    ),
    "cli.completion": _pack(
        "вывести автодополнение для bash, zsh, fish или powershell",
        "print shell completion for bash, zsh, fish, or powershell",
    ),
    "cli.update": _pack("обновить до последней версии", "update to the latest version"),
    "cli.versions": _pack("показать доступные версии", "list available versions"),
    "cli.epilog": _pack(
        """примеры:
  netcheck                     полная проверка
  netcheck --ipv4              только IPv4
  netcheck --json              результат в JSON
  netcheck --verbose           подробный вывод
  netcheck --lang en           переключить язык на английский навсегда
  netcheck --lang auto         определить язык заново
  netcheck --no-http           без HTTPS
  netcheck --no-ping           без ICMP
  netcheck --no-proxy          игнорировать системный прокси
  netcheck --list-interfaces   список сетевых интерфейсов
  netcheck interfaces list     то же самое командой
  netcheck --interface Ethernet  проверка через интерфейс
  netcheck --all-interfaces    сводка по всем интерфейсам
  netcheck --check-url URL     дополнительная проверка URL
  netcheck --check-ping HOST   дополнительный ping узла
  netcheck --dns-server IP     проверка DNS-сервера
  netcheck --watch             наблюдение за изменениями
  netcheck --save report.md    сохранить отчёт в файл
  netcheck --completion bash   автодополнение для оболочки

  netcheck update              обновить до последней версии
  netcheck update 0.2.3        установить указанную версию
  netcheck update --check      только проверить наличие обновления
  netcheck versions            список доступных версий

коды возврата:
  0  интернет доступен (HTTPS или ICMP), операция выполнена
  1  интернет ограничен или недоступен, операция не выполнена
  2  ошибка аргументов
  3  внутренняя ошибка
  4  ошибка сети или проверки целостности
  5  ошибка записи файла""",
        """examples:
  netcheck                     full check
  netcheck --ipv4              IPv4 only
  netcheck --json              JSON output
  netcheck --verbose           verbose output
  netcheck --lang en           switch the language to English permanently
  netcheck --lang auto         detect the language again
  netcheck --no-http           without HTTPS
  netcheck --no-ping           without ICMP
  netcheck --no-proxy          ignore the system proxy
  netcheck --list-interfaces   list network interfaces
  netcheck interfaces list     same as a command
  netcheck --interface Ethernet  check through an interface
  netcheck --all-interfaces    summary for every interface
  netcheck --check-url URL     additional URL check
  netcheck --check-ping HOST   additional host ping
  netcheck --dns-server IP     check a DNS server
  netcheck --watch             watch for network changes
  netcheck --save report.md    save the report to a file
  netcheck --completion bash   shell completion

  netcheck update              update to the latest version
  netcheck update 0.2.3        install the specified version
  netcheck update --check      only check for an update
  netcheck versions            list available versions

exit codes:
  0  internet is available (HTTPS or ICMP), operation succeeded
  1  internet is restricted or unavailable, operation failed
  2  invalid arguments
  3  internal error
  4  network error or integrity check failed
  5  file write error""",
    ),
    "cli.update_epilog": _pack(
        """примеры:
  netcheck update                 обновить до последней версии
  netcheck update 0.2.3           установить версию 0.2.3
  netcheck update --check         узнать, есть ли обновление
  netcheck update --force         переустановить текущую версию
  netcheck update --pre           учитывать пререлизы

коды возврата:
  0  обновление установлено или доступно (--check)
  1  обновление не требуется (--check) или операция не выполнена
  2  ошибка аргументов
  3  внутренняя ошибка
  4  ошибка сети или несовпадение SHA-256""",
        """examples:
  netcheck update                 update to the latest version
  netcheck update 0.2.3           install version 0.2.3
  netcheck update --check         check whether an update is available
  netcheck update --force         reinstall the current version
  netcheck update --pre           include pre-releases

exit codes:
  0  update installed or available (--check)
  1  no update required (--check) or operation failed
  2  invalid arguments
  3  internal error
  4  network error or SHA-256 mismatch""",
    ),
    "cli.interfaces_epilog": _pack(
        """примеры:
  netcheck interfaces list         список сетевых интерфейсов
  netcheck interfaces list --json  машинный формат

коды возврата:
  0  список получен
  2  ошибка аргументов""",
        """examples:
  netcheck interfaces list         list network interfaces
  netcheck interfaces list --json  machine-readable output

exit codes:
  0  list received
  2  invalid arguments""",
    ),
    "cli.versions_epilog": _pack(
        """примеры:
  netcheck versions               последние 30 версий
  netcheck versions --all         включая пререлизы
  netcheck versions --limit 5     только пять версий
  netcheck versions --json        машинный формат

коды возврата:
  0  список получен
  1  релизов нет
  4  ошибка сети""",
        """examples:
  netcheck versions               latest 30 versions
  netcheck versions --all         including pre-releases
  netcheck versions --limit 5     only five versions
  netcheck versions --json        machine-readable output

exit codes:
  0  list received
  1  no releases
  4  network error""",
    ),
    # commands
    "cmd.update.description": _pack("Обновление netcheck из GitHub Releases.", "Update netcheck from GitHub Releases."),
    "cmd.update.version": _pack("установить указанную версию, например 0.2.3", "install the specified version, e.g. 0.2.3"),
    "cmd.update.check": _pack("только проверить наличие обновления", "only check for an update"),
    "cmd.update.force": _pack("переустановить, даже если версия совпадает", "reinstall even if the version matches"),
    "cmd.update.pre": _pack("учитывать пререлизы", "include pre-releases"),
    "cmd.versions.description": _pack("Список доступных версий в GitHub Releases.", "List available versions in GitHub Releases."),
    "cmd.interfaces.description": _pack("Сетевые интерфейсы.", "Network interfaces."),
    "cmd.interfaces.action": _pack("действие: list — показать интерфейсы", "action: list — show interfaces"),
    "cmd.versions.all": _pack("включая пререлизы", "include pre-releases"),
    "cmd.versions.limit": _pack("сколько версий показать", "how many versions to show"),
    # text output for update/versions
    "versions.none": _pack("в репозитории пока нет опубликованных релизов", "no published releases in the repository yet"),
    "versions.header": _pack("доступные версии ({repo}):", "available versions ({repo}):"),
    "versions.latest": _pack("последняя", "latest"),
    "versions.installed": _pack("установлена", "installed"),
    "versions.not_listed": _pack("установленной версии {version} в списке нет", "installed version {version} is not in the list"),
    "update.updated": _pack("обновлено: {current} -> {target}", "updated: {current} -> {target}"),
    "update.leftover": _pack("старый файл удалится при следующем запуске: {name}", "old file will be removed on next launch: {name}"),
    "update.available": _pack("доступна версия {target}, установлена {current}", "version {target} is available, {current} is installed"),
    "update.no_updates": _pack("обновлений нет: установлена версия {current}", "no updates: version {current} is installed"),
    "update.current": _pack("уже установлена версия {current}", "version {current} is already installed"),
    "error.interrupted": _pack("netcheck: прервано", "netcheck: interrupted"),
    "error.internal": _pack("netcheck: внутренняя ошибка: {error}", "netcheck: internal error: {error}"),
    "error.prefix": _pack("netcheck: {message}", "netcheck: {message}"),
    "error.save_failed": _pack(
        "netcheck: не удалось сохранить {path}: {error}",
        "netcheck: could not save {path}: {error}",
    ),
    # update module messages
    "upd.not_found": _pack("не найдено: {url}", "not found: {url}"),
    "upd.rate_limit": _pack("исчерпан лимит запросов GitHub API, повторите после {moment}", "GitHub API rate limit exceeded, retry after {moment}"),
    "upd.github_rejected": _pack("GitHub отклонил запрос (HTTP {code}): {url}", "GitHub rejected the request (HTTP {code}): {url}"),
    "upd.http_status": _pack("HTTP {code}: {url}", "HTTP {code}: {url}"),
    "upd.timeout": _pack("таймаут при обращении к {host}", "timeout contacting {host}"),
    "upd.no_connection": _pack("нет связи с {host}: {reason}", "no connection to {host}: {reason}"),
    "upd.invalid_json": _pack("некорректный ответ {host}", "invalid response from {host}"),
    "upd.unexpected_releases": _pack("неожиданный ответ GitHub API: ожидался список релизов", "unexpected GitHub API response: expected a list of releases"),
    "upd.version_unknown": _pack("не удалось определить последнюю версию", "could not determine the latest version"),
    "upd.empty_version": _pack("пустой номер версии", "empty version number"),
    "upd.release_info_failed": _pack("не удалось получить сведения о релизах: {error}", "could not get release information: {error}"),
    "upd.no_releases": _pack("в репозитории пока нет опубликованных релизов", "no published releases in the repository yet"),
    "upd.save_failed": _pack("не удалось сохранить {name}: {error}", "could not save {name}: {error}"),
    "upd.sha_mismatch": _pack("несовпадение SHA-256 для {name}", "SHA-256 mismatch for {name}"),
    "upd.member_missing": _pack("в архиве {archive} нет файла {member}", "archive {archive} does not contain {member}"),
    "upd.unknown_arch": _pack("неизвестная архитектура: {machine}", "unknown architecture: {machine}"),
    "upd.no_package_pip": _pack("для {system}/{machine} готового пакета нет: установите через pip", "no prebuilt package for {system}/{machine}: install via pip"),
    "upd.no_package_os": _pack("для {system} готового пакета нет: установите через pip", "no prebuilt package for {system}: install via pip"),
    "upd.permission": _pack("нет прав на запись в {path}", "no permission to write to {path}"),
    "upd.replace_failed": _pack("не удалось заменить {path}: {error}", "could not replace {path}: {error}"),
    "upd.no_sums_entry": _pack("в SHA256SUMS нет записи для {asset}", "SHA256SUMS has no entry for {asset}"),
    "upd.downloading": _pack("скачиваю {name}", "downloading {name}"),
    "upd.installing": _pack("устанавливаю в {path}", "installing to {path}"),
    "upd.installing_pip": _pack("устанавливаю через pip", "installing via pip"),
    "upd.pip_exit_code": _pack("код {code}", "code {code}"),
    "upd.empty_file": _pack("получен пустой файл {member}", "received empty file {member}"),
    "upd.pip_start_failed": _pack("не удалось запустить pip: {error}", "could not start pip: {error}"),
    "upd.pip_failed": _pack("pip install завершился ошибкой: {detail}", "pip install failed: {detail}"),
    "upd.source_mode": _pack(
        "обновление недоступно: программа запущена из исходного кода, обновляйте каталог через git или установите пакет",
        "update is unavailable: running from source; update the directory via git or install the package",
    ),
    "upd.older_needs_force": _pack(
        "версия {target} старше установленной {current}, для установки используйте --force",
        "version {target} is older than installed {current}; use --force to install",
    ),
}


def current() -> str:
    return _LANGUAGE


def set_language(language: str) -> None:
    global _LANGUAGE
    if language not in SUPPORTED:
        raise ValueError("unsupported language: %s" % language)
    _LANGUAGE = language


def t(key: str, **kwargs: object) -> str:
    variants = STRINGS.get(key)
    if variants is None:
        return key
    text = variants.get(_LANGUAGE) or variants.get("en") or key
    if kwargs:
        try:
            return text.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            return text
    return text


def error_label(kind: Optional[str]) -> str:
    if not kind:
        return t("err.no_response")
    return t("err." + kind)


def _locale_language(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    text = value.strip().lower()
    if text in ("c", "posix", "c.utf-8", "c.utf8"):
        return None
    if text.startswith("ru") or "_ru" in text or ".ru" in text:
        return "ru"
    if text.startswith("en") or "_en" in text or ".en" in text:
        return "en"
    return None


def _windows_language() -> Optional[str]:
    try:
        language_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
        if (language_id & 0x3FF) == 0x19:
            return "ru"
        if (language_id & 0x3FF) == 0x09:
            return "en"
    except Exception:
        pass
    try:
        buffer = ctypes.create_unicode_buffer(85)
        if ctypes.windll.kernel32.GetUserDefaultLocaleName(buffer, 85):
            detected = _locale_language(buffer.value)
            if detected:
                return detected
    except Exception:
        pass
    return None


def _macos_language() -> Optional[str]:
    try:
        completed = subprocess.run(
            ["defaults", "read", "-g", "AppleLanguages"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        text = completed.stdout.lower()
        if '"ru' in text or "-ru" in text:
            return "ru"
        if '"en' in text or "-en" in text:
            return "en"
    except Exception:
        pass
    return None


def detect_language() -> str:
    for name in ("LC_ALL", "LC_MESSAGES", "LANG"):
        detected = _locale_language(os.environ.get(name))
        if detected:
            return detected

    if sys.platform.startswith("win"):
        detected = _windows_language()
        if detected:
            return detected
    elif sys.platform == "darwin":
        detected = _macos_language()
        if detected:
            return detected

    try:
        detected = _locale_language(locale.getlocale()[0])
        if detected:
            return detected
    except Exception:
        pass

    return "en"


Warn = Optional[Callable[[str], None]]


def _save(language: str, warn: Warn) -> None:
    try:
        config.save_language(language)
    except OSError as exc:
        if warn is not None:
            previous = current()
            set_language(language)
            try:
                warn(t("warning.config_save", error=str(exc)))
            finally:
                set_language(previous)


def select_language_without_save() -> str:
    env_value = (os.environ.get("NETCHECK_LANG") or "").strip().lower()
    if env_value in SUPPORTED:
        set_language(env_value)
        return env_value

    saved = config.saved_language()
    if saved in SUPPORTED:
        set_language(saved)
        return saved

    chosen = detect_language()
    set_language(chosen)
    return chosen


def init_language(cli_lang: Optional[str] = None, warn: Warn = None) -> str:
    if cli_lang == "auto":
        chosen = detect_language()
        set_language(chosen)
        _save(chosen, warn)
        return chosen

    if cli_lang in SUPPORTED:
        set_language(cli_lang)
        _save(cli_lang, warn)
        return cli_lang

    env_value = (os.environ.get("NETCHECK_LANG") or "").strip().lower()
    if env_value in SUPPORTED:
        set_language(env_value)
        return env_value

    saved = config.saved_language()
    if saved in SUPPORTED:
        set_language(saved)
        return saved

    chosen = detect_language()
    set_language(chosen)
    _save(chosen, warn)
    return chosen
