# Сопровождение кода

Документ для тех, кто меняет код или разбирается, почему что-то не работает.
Обычному пользователю он не нужен: для установки и работы достаточно README.

## Запуск из исходников

```sh
python -m netcheck
python -m netcheck --json
```

Требуется Python 3.9 или новее. Сторонних зависимостей нет: используется только
стандартная библиотека.

## Тесты

```sh
python -m unittest discover -s tests -v
```

Сейчас это 330 тестов: ping-команды для каждой системы, HTTPS с принудительным
семейством адресов и прокси, разбор геосервисов и DNS/STUN-пакетов, вердикты,
язык и конфиг, локальная сеть, JSON-схема, разбор аргументов, обновления и
замена файлов.

Тесты не должны трогать пользовательский конфиг: путь переопределяется
переменной `NETCHECK_CONFIG` на временный файл. Там, где проверяется русский
текст, язык принудительно включается через `i18n.set_language("ru")`.

## Сборка бинарника

```sh
python -m pip install pyinstaller
python scripts/make_version_info.py build/version_info.txt
python -m PyInstaller --onefile --console --clean --noconfirm --noupx \
    --name netcheck --paths . --version-file build/version_info.txt netcheck/__main__.py
```

Результат: `dist/netcheck.exe` (Windows) или `dist/netcheck` (Linux, macOS).
`--paths .` нужен потому, что точка входа `netcheck/__main__.py` импортирует
пакет по абсолютному имени.

На Windows в файл встраивается ресурс версии (компания, продукт, версия,
имя файла). Его готовит `scripts/make_version_info.py`, беря номер из
`netcheck/__init__.py`. У файла без таких данных нет репутации, и эвристики
антивирусов относятся к нему настороженно. `--version-file` принимается
только на Windows, поэтому в Actions шаг выполняется под условием.

`--noupx` отключает упаковщик UPX: сжатые им исполняемые файлы антивирусы
проверяют строже.

PyInstaller не умеет кросс-компиляцию: на Windows получается только Windows-файл.
Поэтому сборка под каждую систему идёт на своей машине, в GitHub Actions.

## Структура

```
netcheck/
  cli.py         аргументы, команды, коды возврата
  checks.py      параллельный запуск проверок
  config.py      постоянный конфиг вне каталога установки
  i18n.py        строки ru/en и выбор языка
  proxy.py       определение прокси, маскировка, описание
  web.py         HTTPS с принудительным IPv4/IPv6 и через прокси
  httpcheck.py   HTTPS-сервисы и геосервисы с резервными источниками
  dnscheck.py    системный DNS и UDP-запросы к DNS-серверам
  localinfo.py   интерфейсы, шлюзы и DNS локальной сети
  stun.py        внешний адрес через STUN (UDP)
  verdict.py     итоговый вердикт и список проблем
  platforms.py   команды ping для Windows, macOS, Linux, Termux
  output.py      текстовый и JSON-вывод
  models.py      структуры данных и JSON-сериализация
  update.py      проверка и установка обновлений
scripts/
  install.sh     установщик для Linux, macOS, других систем
  install.ps1    установщик для Windows
tests/           модульные тесты
```

## Аргументы командной строки

| Аргумент | Назначение |
|---|---|
| `-4`, `--ipv4` | проверять только IPv4 |
| `-6`, `--ipv6` | проверять только IPv6 |
| `--no-http` | не проверять HTTPS и не запрашивать геоданные |
| `--no-ping` | не проверять ICMP |
| `--no-geo` | не запрашивать геоданные |
| `--no-local` | не собирать локальную сеть |
| `--no-dns` | не проверять DNS |
| `--no-stun` | не запрашивать STUN |
| `--no-proxy` | полностью игнорировать прокси |
| `--ping-target IP` | свой список целей ping (повторяемый) |
| `-v`, `--verbose` | подробный текст: все HTTPS-адреса, источники, интерфейсы |
| `-j`, `--json` | JSON-вывод |
| `--lang ru\|en\|auto` | язык интерфейса и сохранение его в конфиг |
| `--http-timeout SEC` | таймаут HTTPS, по умолчанию 8 секунд |
| `--ping-timeout SEC` | таймаут ping, по умолчанию 3 секунды |
| `--debug` | трассировка внутренней ошибки |
| `--version` | версия программы |
| `--update`, `--versions` | псевдонимы команд `update` и `versions` |

Длинные аргументы можно писать с одним дефисом: `-ipv4`, `-no-proxy`,
`-lang=en`. Старые короткие формы `-4`, `-6`, `-j`, `-v` сохранены.

`--no-http` вместе с `--no-ping` запрещены (код `2`): без них нечем определить
доступность интернета. Отрицательные или нулевые таймауты тоже дают код `2`.
`--ping-target` принимает только IP-литералы IPv4/IPv6; имена и мусор дают код
`2`. Повторяющиеся адреса удаляются, адрес приводится к канонической записи.
Если для выбранного семейства подходящих целей нет, ICMP получает состояние
`unavailable`, это не ошибка аргументов.

## Язык и конфиг

Язык интерфейса — `ru` или `en`. Где хранится конфиг:

- Windows: `%APPDATA%\ZLUKA\NetChecker\config.json`;
- macOS: `~/Library/Application Support/ZLUKA/NetChecker/config.json`;
- Linux и Termux: `${XDG_CONFIG_HOME:-~/.config}/netcheck/config.json`.

Файл — UTF-8 JSON вида `{"language": "ru"}`. Запись атомарная: временный файл
в том же каталоге, `fsync`, затем `os.replace`. Посторонние ключи в конфиге
сохраняются. Каталог конфига не совпадает с каталогом установки, поэтому язык
переживает обновление, переустановку и удаление программы.

Переменная `NETCHECK_CONFIG` переопределяет путь: если значение оканчивается на
`.json`, это файл, иначе — каталог, внутри которого берётся `config.json`.

Приоритет выбора языка:

1. Явный `--lang ru|en` — применяется и сохраняется в конфиг.
2. `--lang auto` — заново определяет язык по системе и сохраняет результат.
3. `NETCHECK_LANG=ru|en` — разовый override на один запуск, в конфиг не пишется;
   недопустимое значение игнорируется.
4. Сохранённый язык из конфига (без записи).
5. Автоопределение при первом запуске — результат сохраняется.

Автоопределение идёт по порядку: переменные `LC_ALL`, `LC_MESSAGES`, `LANG`;
на Windows — `GetUserDefaultUILanguage`/`GetUserDefaultLocaleName`; на macOS —
`defaults read -g AppleLanguages`; затем `locale.getlocale()`; если ничего не
подошло — `en`.

Битый или нечитаемый конфиг считается отсутствующим: язык определяется заново и
файл перезаписывается. Если записать конфиг не удалось (например, нет прав),
выбранный язык всё равно применяется в текущем запуске, а в stderr выводится
предупреждение; падения нет.

Тексты хранятся только в `i18n.py` (без внешних файлов локалей), чтобы
PyInstaller гарантированно включал их в бинарник. Встроенные сообщения
`argparse` вроде `unrecognized arguments` могут оставаться на английском;
подсказка к опечатке локализована.

## Прокси

По умолчанию HTTPS-проверки, геосервисы, `update` и `versions` используют
системный/переменный прокси так же, как `urllib` (`HTTPS_PROXY`, `HTTP_PROXY`,
`NO_PROXY` и системные настройки). Для HTTPS устанавливается туннель `CONNECT`
через прокси; при наличии логина/пароля отправляется `Proxy-Authorization:
Basic`. Адрес в выводе маскируется: логин и пароль не показываются.

`--no-proxy` полностью отключает прокси для проверок, геосервисов, обновления и
списка версий. При этом в JSON-поле `proxy` всё равно попадают замаскированный
адрес и источник, но `active=false` и `disabled_by_flag=true`. Если прокси не
настроен, `source="none"`, `url=null`.

Ошибка DNS/соединения/туннеля именно с прокси помечается как
`error_kind="proxy_error"`, а у результата `via_proxy=true`. STUN всегда идёт
напрямую UDP и от HTTP-прокси не зависит; запросы по HTTPS через прокси
помечаются в тексте как `(через прокси)`.

## Проверки и вердикт

HTTPS — основной источник решения. Проверяются четыре независимых сервиса на
семейство: `cloudflare-ip` (`https://1.1.1.1/cdn-cgi/trace` или IPv6-адрес),
`cloudflare` (`https://cp.cloudflare.com/generate_204`), `google`
(`https://connectivitycheck.gstatic.com/generate_204`), `apple`
(`https://captive.apple.com/hotspot-detect.html`, требуется `200` и `Success`).
Успех любого из них означает доступность HTTPS; геосервисы на этот вывод не
влияют.

Геоданные запрашиваются параллельно у `ipinfo.io`, `ipwho.is`, `ipapi.co`,
`api.ip.sb`, `ipapi.is`. Приоритет источников: `ipinfo.io` → `ipwho.is` →
`ipapi.co` → `api.ip.sb` → `ipapi.is` → `api.ipify.org` (только IP) →
`cloudflare-trace` (IP и страна). Недостающие негеографические поля (ASN,
организация, ISP) добираются из других провайдеров. Город, координаты и индекс
берутся одной группой из одного источника, чтобы не смешивать разные базы.
`ip-api.com` и `ifconfig.co/json` не используются.

ICMP по умолчанию проверяет по 6 целей на семейство. `--ping-target` заменяет
набор; адреса другого семейства просто не попадают в его список. Если утилиты
`ping` нет или нет прав, состояние `unavailable`, а не вводящее в заблуждение
`0/N`. ICMP не влияет на вердикт, кроме режима `--no-http`.

Правила вердикта:

- есть успешный HTTPS хотя бы у одного сервиса → `online`, код `0`;
- HTTPS не подтверждён, но есть перехват TLS (`tls_intercepted`) или ответы
  ICMP → `restricted`, код `1`;
- ничего не подтвердило доступность → `offline`, код `1`;
- при `--no-http` решает ICMP: ответы → `online`, нет ответов → `offline`;
- `unknown` остаётся внутренним состоянием для отчёта без выбранных проверок,
  CLI в такое состояние не попадает (оба флага запрещены).

Коды возврата основной команды: `0` — интернет доступен, `1` — ограничен или
недоступен, `2` — ошибка аргументов, `3` — внутренняя ошибка, `130` — прерывание
с клавиатуры.

Дополнительные проверки:

- **Локальная сеть**: интерфейсы, адреса, шлюзы и DNS. На Windows используется
  `GetAdaptersAddresses` через ctypes (без запуска PowerShell), на Linux/Termux —
  `ip -j addr`, `/proc/net/route`, `/proc/net/ipv6_route`, `/etc/resolv.conf`,
  `getprop net.dns1/2`, на macOS — `ifconfig -a`, `netstat -rn`, `scutil --dns`.
- **DNS**: системный `getaddrinfo("example.com")` для A/AAAA и прямая UDP-проверка
  каждого DNS-сервера минимальным DNS-пакетом с таймаутом 2 секунды.
- **STUN**: UDP-запросы к `stun.l.google.com:19302` и резервному
  `stun.cloudflare.com:3478` отдельно для IPv4 и IPv6, общий таймаут 3 секунды
  на семейство. Показывается как факт внешнего адреса, без выводов о VPN/NAT.

## JSON-схема 1

JSON не локализуется: для `ru` и `en` байты совпадают. В нём только машинные
коды, числа и строки. Отключённые разделы всё равно присутствуют: `null` для
объектов и `{}` для словарей. Корневые ключи:

`schema` (`1`), `version`, `os`, `elapsed_seconds`, `families`, `verdict`,
`internet`, `issues`, `proxy`, `ipv4`, `ipv6`, `stun`, `local`, `dns`, `http`,
`ping`.

- `verdict`: `online` | `restricted` | `offline` | `unknown`.
- `proxy`: `{active, url, source, disabled_by_flag}`, `source`: `none` | `env` |
  `system`.
- `ipv4` / `ipv6`: объект с адресом, геоданными, `source`, `via_proxy` и
  `attempts` (список попыток провайдеров) или `null`, если данных нет/раздел
  отключён.
- `stun`: `{"4": {...}, "6": {...}}` с `ok`, `external_ip`, `external_port`,
  `server`, `elapsed_seconds`, `error_kind`; при `--no-stun` — `{}`.
- `local`: `{primary, interfaces: [{name, up, mtu, ipv4, ipv6, gateways}]}` или
  `null`.
- `dns`: `{servers: [{address, family, query: {ok, elapsed_seconds, error_kind}}],
  system: {ok, checks: [{name, type, ok, addresses, elapsed_seconds, error_kind}]}}`
  или `null`.
- `http`: `{"4": {...}, "6": {...}}`, каждый объект имеет `ok`, `state`,
  `ok_count`, `total`, `via_proxy` и `endpoints`; элемент `endpoints` содержит
  `name`, `url`, `ok`, `status`, `elapsed_seconds`, `stages`
  (`dns_seconds`, `connect_seconds`, `tls_seconds`, `http_seconds`), `via_proxy`,
  `error_kind`, `error_detail`. `state`: `ok` | `partial` | `dns_problem` |
  `tls_intercepted` | `none`.
- `ping`: `{"4": {...}, "6": {...}}`, каждый объект имеет `ok`, `total`, `state`,
  `elapsed_seconds`, `targets: [{host, ok, elapsed_seconds, error_kind}]`.
  `state`: `ok` | `mixed` | `all_failed` | `unavailable`; при выключенном ping
  словарь пустой.
- `issues`: коды `dns_failed`, `ipv6_unavailable`, `geo_service_failed`,
  `http_service_failed`, `icmp_unavailable`, `icmp_no_replies`,
  `tls_intercepted`.
- `error_kind`: `dns_failed`, `dns_no_address`, `timeout_connect`, `timeout_tls`,
  `timeout_read`, `refused`, `unreachable`, `reset`, `tls_cert`, `tls_error`,
  `proxy_error`, `http_status`, `invalid_response`, `network_error`, `timeout`,
  `permission`, `tool_missing`, `usage_error`.

JSON команд обновления и версий тоже содержит `"schema": 1` и не локализуется:
`update --json` возвращает поля результата обновления (`current`, `target`,
`status`, `mode`, `asset` и служебные), `versions --json` — `schema`, `current`,
`repository`, `versions` со списком `{version, date, prerelease, latest,
installed}`.

Отличия от JSON `0.1.0` (схема не имела номера): добавлены `schema`, `proxy`,
`stun`, `local`, `dns`, `via_proxy`, `error_kind` и этапы HTTPS; `ping.targets`
стал списком объектов вместо словаря `host → bool`; из `ping` убрана старая
структура, а `http`/`stun`/`ping` ключуются семействами `"4"`/`"6"`. Потребителям
старых JSON нужно обновиться.

## Как выпускается релиз

Версия хранится в одном месте — `netcheck/__init__.py`. Тег должен совпадать с
ней: для версии `0.1.1` тег ровно `v0.1.1`. `release.yml` проверяет это первым
шагом и останавливается при расхождении.

```sh
git tag v0.1.1
git push origin v0.1.1
```

Дальше GitHub Actions собирает файлы и публикует релиз. Локально ничего
собирать не нужно.

## Файлы в релизе

| Файл | Платформа |
|---|---|
| `netcheck-<версия>-windows-x64.zip` | Windows 64-бит |
| `netcheck-<версия>-windows-x86.zip` | Windows 32-бит |
| `netcheck-<версия>-linux-x64.tar.gz` | Linux 64-бит, Intel/AMD |
| `netcheck-<версия>-linux-arm64.tar.gz` | Linux 64-бит, ARM |
| `netcheck-<версия>-macos-x64.tar.gz` | macOS Intel |
| `netcheck-<версия>-macos-arm64.tar.gz` | macOS Apple Silicon |
| `zlukanet_checker-<версия>-py3-none-any.whl` | любая система с Python |
| `version.txt` | номер последней версии |
| `SHA256SUMS` | контрольные суммы всех файлов |

Имена задаются матрицей в `release.yml` и повторяются в установщиках и в
`netcheck/update.py`. Если менять — менять одновременно в трёх местах, иначе
установка и обновление получат 404.

## Workflow

`ci.yml` — при каждом пуше в `main` и в pull request. Матрица: Ubuntu, Windows,
macOS; Python 3.9 и 3.12. Запускает тесты, `netcheck --version` и `sh -n` для
`install.sh`.

`release.yml` — только по тегу `v*`. Порядок: тесты → wheel → шесть бинарников
(каждый проверяется запуском `--version`) → установка wheel → публикация.
Публикация происходит последней, поэтому сломанная сборка не станет релизом.

Сборка для macOS Apple Silicon помечена как необязательная. GitHub не всегда
выдаёт машину этого типа и через некоторое время снимает задачу с сообщением
`The job was not acquired by Runner of type hosted even after multiple attempts`.
В этом случае релиз публикуется без неё, а `install.sh` на такой системе
определяет отсутствие файла по `SHA256SUMS` и ставит программу через Python.

Оба workflow клонируют репозиторий командой `git clone`, а не через
`actions/checkout`. Причина: репозиторий использует формат объектов SHA-256, а
`actions/checkout@v4` создаёт локальный репозиторий SHA-1 и падает на `git fetch`
с ошибкой `mismatched algorithms`. `git clone` определяет формат сам.

## Обновление из кода

`netcheck/update.py` определяет способ установки:

| Способ | Признак | Действие |
|---|---|---|
| `binary` | `sys.frozen` | заменяет свой файл |
| `wheel` | пакет в `site-packages` | `pip install --force-reinstall` |
| `source` | ни то, ни другое | отказывается обновлять |

Замена на Windows: старый файл переименовывается в `<имя>.old-<pid>`, новый
копируется на его место, при ошибке выполняется откат. Переименованный файл
удаляется при следующем запуске, потому что работающий `.exe` удалить нельзя.

Замена на Linux и macOS: новый файл пишется рядом и подменяет старый через
`os.replace`, то есть атомарно.

Перед установкой всегда скачивается `SHA256SUMS` из того же релиза и сумма
сверяется. Без совпадения установка не выполняется, код возврата `4`.

`update` и `versions` понимают `--no-proxy` (полный обход прокси) и `--lang`.
Без `--no-proxy` используется системный/переменный прокси, как в `urllib`.
Сообщения обновления локализованы, JSON — нет (содержит `schema: 1`).

Коды возврата команд обновления: `0` — установлено или доступно, `1` — не
требуется или не выполнено, `2` — аргументы, `3` — внутренняя ошибка, `4` — сеть
или контрольная сумма.

## Переменные окружения

| Переменная | Назначение |
|---|---|
| `NETCHECK_LANG` | разовый язык `ru`/`en` без записи в конфиг |
| `NETCHECK_CONFIG` | путь к файлу или каталогу конфига (для тестов и переноса) |
| `ZC_REPO` | другой репозиторий, например форк |
| `ZC_API_BASE` | адрес GitHub API, по умолчанию `https://api.github.com` |
| `ZC_DOWNLOAD_BASE` | адрес загрузки, по умолчанию `https://github.com` |
| `ZC_BASE_URL` | адрес готовых файлов для установщика |
| `ZC_VERSION` | версия для установщика вместо последней |
| `ZC_BIN_DIR` | каталог установки для `install.sh` |
| `ZC_PREFIX` | каталог установки для `install.ps1` |

Последние три нужны и для тестов: так установщик можно направить на локальный
сервер вместо GitHub.

## Установка через pip

Пакет нигде не публикуется. Wheel лежит в релизе и используется установщиком как
запасной путь для систем без готовой сборки.

Вручную:

```sh
python -m pip install --force-reinstall --no-deps \
  https://github.com/ZLUKA-it/ZLUKAnet_checker/releases/latest/download/zlukanet_checker-0.1.1-py3-none-any.whl
```

## Ограничения

- **Windows ARM64** получает сборку `windows-x64` и работает через встроенную
  эмуляцию x64. Родной сборки нет.
- **Linux x86 (32-бит)**, ARMv7, mips, riscv — только Python-путь, потому что
  PyInstaller не собирает под эти архитектуры.
- **Linux-бинарник** собран на Ubuntu 22.04, значит требует glibc 2.35 или новее.
  Для более старых дистрибутивов нужна сборка на более старом образе.
- **macOS** без подписи: при скачивании через браузер Gatekeeper может
  заблокировать файл. Установщик обходит это, потому что скачивает файл сам.
- **GitHub API без авторизации** даёт 60 запросов в час на адрес. При
  исчерпании `netcheck versions` и `netcheck update` сообщают время повтора.
- **Репозиторий использует SHA-256 объекты**, а не SHA-1. Локальный клон нужно
  создавать так: `git init --object-format=sha256`.
- **Живая проверка локальной сети, DNS и STUN** на macOS и Linux выполняется
  только в CI и вручную; на Windows-машине разработки проверен Windows-путь, а
  парсеры остальных систем покрыты модульными тестами на фикстурах.
