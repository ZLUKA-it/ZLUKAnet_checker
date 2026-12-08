# ZLUKAnet Checker

Проверка публичных IP-адресов и доступности интернета из командной строки.
Команда называется `netcheck`.

Что делает:

- показывает публичный адрес IPv4 и IPv6 с геоданными;
- проверяет доступность интернета по HTTPS и по ICMP;
- умеет выводить результат в JSON и возвращать код состояния для скриптов;
- работает на Windows, Linux, macOS, Android (Termux).

---

## Установка

### Linux, macOS, Termux

```sh
curl -fsSL https://raw.githubusercontent.com/ZLUKA-it/ZLUKAnet_checker/main/scripts/install.sh | sh
```

Скрипт сам определяет систему и архитектуру. Если для платформы есть готовый
бинарник, он его скачивает. Если нет (Termux, ARMv7, mips, riscv), ставит
Python-пакет; в Termux при необходимости сначала выполнит `pkg install python`.

Если каталог `~/.local/bin` не в `PATH`, скрипт подскажет строку для добавления.

### Windows

```powershell
irm https://raw.githubusercontent.com/ZLUKA-it/ZLUKAnet_checker/main/scripts/install.ps1 | iex
```

Скрипт скачивает сборку, проверяет контрольную сумму, распаковывает в
`%LOCALAPPDATA%\ZLUKAnet` и добавляет каталог в пользовательский `PATH`.
После установки нужно перезапустить терминал.

Удаление:

```powershell
$s = irm https://raw.githubusercontent.com/ZLUKA-it/ZLUKAnet_checker/main/scripts/install.ps1
& ([scriptblock]::Create($s)) -Uninstall
```

### Через pip

```sh
python -m pip install zlukanet-checker
```

Пакет опубликован не будет, поэтому используйте wheel из релиза:

```sh
python -m pip install --force-reinstall --no-deps https://github.com/ZLUKA-it/ZLUKAnet_checker/releases/latest/download/zlukanet_checker-0.1.0-py3-none-any.whl
```

### Обновление

```sh
netcheck update               # обновить до последней версии
netcheck update 0.1.0         # установить конкретную версию
netcheck update --check       # только проверить, есть ли обновление
netcheck update --force       # переустановить текущую версию
netcheck versions             # список доступных версий
```

Как это работает:

1. `netcheck` запрашивает у GitHub список релизов.
2. Выбирает нужную версию (последнюю или указанную).
3. Скачивает подходящий для этой системы и процессора файл.
4. Сверяет SHA-256 с файлом `SHA256SUMS` из того же релиза.
5. Заменяет установленный файл. На Windows старый файл сначала переименовывается,
   а удаляется при следующем запуске, потому что работающий `.exe` нельзя перезаписать.

Если программа установлена через pip (в том числе в Termux), вместо замены файла
выполняется `pip install --force-reinstall` того же wheel.

Если программа запущена прямо из исходного кода, обновление отказывается работать:
непонятно, какой файл заменять. Проверка версии (`--check`) при этом доступна.

| Код | Значение |
|---|---|
| `0` | обновление установлено или доступно (`--check`) |
| `1` | обновление не требуется (`--check`) или операция не выполнена |
| `2` | ошибка аргументов |
| `3` | внутренняя ошибка |
| `4` | ошибка сети или несовпадение SHA-256 |

Пример `netcheck versions`:

```
доступные версии (ZLUKA-it/ZLUKAnet_checker):
  0.1.1      2026-01-02  последняя
  0.1.0      2025-12-20  установлена
```

`netcheck versions --json` выдаёт то же машинным форматом.

У GitHub есть лимит на запросы без авторизации: 60 в час на адрес. Если он
исчерпан, обновление сообщит время, после которого можно повторить.

Для форков и зеркал адреса переопределяются переменными:

```sh
ZC_REPO=user/repo
ZC_API_BASE=https://api.github.com
ZC_DOWNLOAD_BASE=https://github.com
```

---

## Использование

```sh
netcheck
netcheck --ipv4
netcheck --ipv6
netcheck --json
netcheck --no-ping
netcheck --no-http
```

| Флаг | Значение |
|---|---|
| `-4`, `--ipv4` | проверять только IPv4 |
| `-6`, `--ipv6` | проверять только IPv6 |
| `--no-http` | не выполнять HTTPS-запросы |
| `--no-ping` | не выполнять ICMP-проверки |
| `--no-geo` | HTTPS-проверка без геоданных |
| `-j`, `--json` | вывести результат в JSON |
| `--http-timeout SEC` | таймаут HTTPS, по умолчанию 8 |
| `--ping-timeout SEC` | таймаут одной ICMP-проверки, по умолчанию 3 |
| `--debug` | трассировка при внутренних ошибках |
| `--version` | версия |

Одиночный дефис тоже принимается: `-ipv4` равнозначно `--ipv4`.

Коды возврата:

| Код | Значение |
|---|---|
| `0` | интернет доступен |
| `1` | интернет недоступен |
| `2` | ошибка аргументов |
| `3` | внутренняя ошибка |
| `130` | прервано пользователем |

Пример JSON:

```json
{
  "version": "0.1.0",
  "os": "linux",
  "internet": true,
  "elapsed_seconds": 1.2,
  "families": [4, 6],
  "ipv4": {
    "family": 4,
    "ip": "203.0.113.10",
    "asn": "AS64500",
    "organization": "Example",
    "country": "DE",
    "region": "Hesse",
    "city": "Frankfurt",
    "timezone": "Europe/Berlin",
    "postal": "60306",
    "coordinates": "50.11,8.68"
  },
  "ipv6": null,
  "http": {
    "4": {
      "url": "https://ipinfo.io/json",
      "ok": true,
      "elapsed_seconds": 0.4,
      "error": null
    }
  },
  "ping": {
    "4": {
      "family": 4,
      "ok": 4,
      "total": 4,
      "elapsed_seconds": 0.3,
      "targets": {
        "1.1.1.1": true,
        "1.0.0.1": true,
        "8.8.8.8": true,
        "8.8.4.4": true
      }
    }
  }
}
```

---

## Готовые сборки

| Целевая платформа | Файл релиза |
|---|---|
| Windows x64 | `netcheck-<версия>-windows-x64.zip` |
| Windows x86 (32 бит) | `netcheck-<версия>-windows-x86.zip` |
| Linux x86_64 | `netcheck-<версия>-linux-x64.tar.gz` |
| Linux aarch64 | `netcheck-<версия>-linux-arm64.tar.gz` |
| macOS Intel | `netcheck-<версия>-macos-x64.tar.gz` |
| macOS Apple Silicon | `netcheck-<версия>-macos-arm64.tar.gz` |
| Любая платформа с Python | `zlukanet_checker-<версия>-py3-none-any.whl` |

Windows ARM64 использует сборку `windows-x64` (эмуляция x64).
Linux ARMv7, mips, riscv и Termux устанавливаются из wheel.

Все сборки создаются в GitHub Actions при пуше тега `v*`. Локально ничего
кросс-компилировать не нужно.

---

## Разработка

```sh
python -m unittest discover -s tests -v
python -m netcheck --json
```

Сборка бинарника:

```sh
python -m pip install pyinstaller
python -m PyInstaller --onefile --console --clean --noconfirm --name netcheck --paths . netcheck/__main__.py
```

Структура:

```
netcheck/
  cli.py         разбор аргументов, коды возврата
  update.py      проверка и установка обновлений
  checks.py      параллельный запуск проверок
  web.py         HTTPS-запросы с принудительным семейством адресов
  platforms.py   команды ping для Windows, macOS, Linux, Termux
  output.py      текстовый и JSON-вывод
  models.py      структуры данных
scripts/
  install.sh     установщик для Linux, macOS, Termux
  install.ps1    установщик для Windows
tests/           модульные тесты
```

---

## English

`netcheck` reports public IPv4/IPv6 addresses with geodata and checks internet
connectivity over HTTPS and ICMP. Install with the one-liner above, then run:

```sh
netcheck --json
```

Exit codes: `0` online, `1` offline, `2` bad arguments, `3` internal error.

## License

GPL-3.0. See `LICENSE`.
