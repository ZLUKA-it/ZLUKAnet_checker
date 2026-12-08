"""Создание файла ресурсов версии для Windows-сборки.

PyInstaller принимает путь к файлу с описанием VSVersionInfo и встраивает
эти данные в исполняемый файл. Текст собирается здесь, чтобы версия бралась
из пакета и не приходилось править её вручную.
"""

import pathlib
import sys
from typing import List

ROOT = pathlib.Path(__file__).resolve().parents[1]

TEMPLATE = """VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={filevers},
    prodvers={prodvers},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '040904B0',
        [
          StringStruct('CompanyName', 'ZLUKA'),
          StringStruct('FileDescription', 'ZLUKAnet Checker - internet and public IP diagnostics'),
          StringStruct('FileVersion', '{version}'),
          StringStruct('InternalName', 'netcheck'),
          StringStruct('LegalCopyright', 'GPL-3.0'),
          StringStruct('OriginalFilename', 'netcheck.exe'),
          StringStruct('ProductName', 'ZLUKAnet Checker'),
          StringStruct('ProductVersion', '{version}')
        ]
      )
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""


def version_numbers(version: str) -> List[int]:
    numbers = []
    for part in version.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        numbers.append(int(digits) if digits else 0)
    while len(numbers) < 4:
        numbers.append(0)
    return numbers[:4]


def read_version() -> str:
    namespace = {}
    text = (ROOT / "netcheck" / "__init__.py").read_text(encoding="utf-8")
    exec(compile(text, "netcheck/__init__.py", "exec"), namespace)
    return namespace["__version__"]


def build_text(version: str) -> str:
    numbers = version_numbers(version)
    return TEMPLATE.format(
        filevers=tuple(numbers),
        prodvers=tuple(numbers),
        version=".".join(str(number) for number in numbers),
    )


def main(argv: List[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Создать файл ресурсов версии для Windows-сборки.")
    parser.add_argument("output", nargs="?", default=str(ROOT / "build" / "version_info.txt"))
    parser.add_argument("--version", default=None, help="версия вручную, по умолчанию из пакета")
    options = parser.parse_args(argv[1:])

    version = options.version or read_version()
    target = pathlib.Path(options.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(build_text(version), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
