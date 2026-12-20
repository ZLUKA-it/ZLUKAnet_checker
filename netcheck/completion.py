from typing import List, Tuple

SHELLS: Tuple[str, ...] = ("bash", "zsh", "fish", "powershell")

OPTIONS: Tuple[str, ...] = (
    "-h",
    "--help",
    "-4",
    "--ipv4",
    "-6",
    "--ipv6",
    "--lang",
    "--no-http",
    "--no-ping",
    "--no-geo",
    "--no-local",
    "--no-dns",
    "--no-stun",
    "--no-proxy",
    "--ping-target",
    "--list-interfaces",
    "--interface",
    "--all-interfaces",
    "--watch",
    "--check-url",
    "--check-ping",
    "--dns-server",
    "--dns-timeout",
    "--stun-timeout",
    "--save",
    "--completion",
    "-v",
    "--verbose",
    "-j",
    "--json",
    "--http-timeout",
    "--ping-timeout",
    "--debug",
    "--update",
    "--versions",
    "--version",
    "update",
    "versions",
)

LANG_VALUES = ("ru", "en", "auto")
SHELL_VALUES = ("bash", "zsh", "fish", "powershell")


def _bash() -> str:
    options = " ".join(OPTIONS)
    return (
        "# bash completion for netcheck\n"
        "_netcheck_completions() {\n"
        "    local cur prev\n"
        "    cur=\"${COMP_WORDS[COMP_CWORD]}\"\n"
        "    prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n"
        "    case \"$prev\" in\n"
        "        --lang) COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") ); return 0 ;;\n"
        "        --completion) COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") ); return 0 ;;\n"
        "    esac\n"
        "    COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") )\n"
        "}\n"
        "complete -F _netcheck_completions netcheck\n"
    ) % (" ".join(LANG_VALUES), " ".join(SHELL_VALUES), options)


def _zsh() -> str:
    options = " ".join(OPTIONS)
    return (
        "#compdef netcheck\n"
        "_netcheck() {\n"
        "    local cur prev\n"
        "    cur=\"${words[CURRENT]}\"\n"
        "    prev=\"${words[CURRENT-1]}\"\n"
        "    case \"$prev\" in\n"
        "        --lang) compadd -- %s; return ;;\n"
        "        --completion) compadd -- %s; return ;;\n"
        "    esac\n"
        "    compadd -- %s\n"
        "}\n"
        "if (( $+functions[compdef] )); then\n"
        "    compdef _netcheck netcheck\n"
        "else\n"
        "    _netcheck \"$@\"\n"
        "fi\n"
    ) % (" ".join(LANG_VALUES), " ".join(SHELL_VALUES), options)


def _fish() -> str:
    lines: List[str] = ["# fish completion for netcheck"]
    lines.append(
        "complete -c netcheck -f -n 'not __fish_seen_subcommand_from update versions' "
        "-a 'update versions' -d 'command'"
    )
    descriptions = {
        "-h": "show help",
        "--help": "show help",
        "-4": "IPv4 only",
        "--ipv4": "IPv4 only",
        "-6": "IPv6 only",
        "--ipv6": "IPv6 only",
        "--no-http": "without HTTPS",
        "--no-ping": "without ICMP",
        "--no-geo": "without geo data",
        "--no-local": "without local network",
        "--no-dns": "without DNS",
        "--no-stun": "without STUN",
        "--no-proxy": "ignore system proxy",
        "--list-interfaces": "list interfaces",
        "--all-interfaces": "brief check for every interface",
        "--watch": "watch network changes",
        "--verbose": "verbose output",
        "-v": "verbose output",
        "--json": "JSON output",
        "-j": "JSON output",
        "--debug": "show traceback on errors",
        "--update": "update to latest version",
        "--versions": "list available versions",
        "--version": "show version",
    }
    for option, description in descriptions.items():
        if option.startswith("--"):
            flag = "-l %s" % option[2:]
        else:
            flag = "-s %s" % option[1:]
        lines.append("complete -c netcheck %s -d '%s'" % (flag, description))
    for option in (
        "--lang",
        "--ping-target",
        "--interface",
        "--check-url",
        "--check-ping",
        "--dns-server",
        "--save",
        "--completion",
        "--http-timeout",
        "--ping-timeout",
        "--dns-timeout",
        "--stun-timeout",
    ):
        if option in ("--lang", "--completion", "--interface"):
            continue
        lines.append("complete -c netcheck -l %s -r" % option[2:])
    lines.append("complete -c netcheck -l lang -x -a 'ru en auto'")
    lines.append("complete -c netcheck -l completion -x -a 'bash zsh fish powershell'")
    lines.append("complete -c netcheck -l interface -x -a 'list'")
    return "\n".join(lines) + "\n"


def _powershell() -> str:
    options = ", ".join("'%s'" % option for option in OPTIONS)
    return (
        "# PowerShell completion for netcheck\n"
        "Register-ArgumentCompleter -Native -CommandName 'netcheck' -ScriptBlock {\n"
        "    param($wordToComplete, $commandAst, $cursorPosition)\n"
        "    $tokens = @($commandAst.CommandElements | ForEach-Object { $_.Extent.Text })\n"
        "    $prev = ''\n"
        "    if ($tokens.Count -ge 2) {\n"
        "        $prev = $tokens[$tokens.Count - 2]\n"
        "        if ($prev -eq $wordToComplete -and $tokens.Count -ge 3) {\n"
        "            $prev = $tokens[$tokens.Count - 3]\n"
        "        }\n"
        "    }\n"
        "    $values = switch ($prev) {\n"
        "        '--lang' { @('ru', 'en', 'auto'); break }\n"
        "        '--completion' { @('bash', 'zsh', 'fish', 'powershell'); break }\n"
        "        default { @(%s) }\n"
        "    }\n"
        "    $values | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n"
        "        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n"
        "    }\n"
        "}\n"
    ) % options


def script(shell: str) -> str:
    name = shell.strip().lower()
    if name == "bash":
        return _bash()
    if name == "zsh":
        return _zsh()
    if name == "fish":
        return _fish()
    if name == "powershell":
        return _powershell()
    raise ValueError("unsupported shell: %s" % shell)
