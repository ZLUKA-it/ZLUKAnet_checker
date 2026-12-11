#!/bin/sh
set -eu

REPO="${ZC_REPO:-ZLUKA-it/ZLUKAnet_checker}"
BASE_URL="${ZC_BASE_URL:-https://github.com/${REPO}/releases/latest/download}"
BIN_DIR="${ZC_BIN_DIR:-$HOME/.local/bin}"

log() { printf '%s\n' "$*" >&2; }
die() { log "ошибка: $*"; exit 1; }

TMP_DIR=$(mktemp -d 2>/dev/null || mktemp -d -t netcheck)
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

is_termux() {
    [ -n "${TERMUX_VERSION:-}" ] && return 0
    case "${PREFIX:-}" in
        *com.termux*) return 0 ;;
    esac
    return 1
}

download() {
    url=$1
    out=$2
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --proto '=https' --tlsv1.2 "$url" -o "$out"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$out" "$url"
    else
        die "нужна утилита curl или wget"
    fi
}

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "нужна утилита sha256sum или shasum"
    fi
}

verify() {
    file=$1
    name=$2
    sums="$TMP_DIR/SHA256SUMS"
    [ -f "$sums" ] || download "$BASE_URL/SHA256SUMS" "$sums"
    expected=$(awk -v f="$name" '$2 == f || $2 == "./" f { print $1; exit }' "$sums")
    [ -n "$expected" ] || die "в SHA256SUMS нет записи для $name"
    actual=$(hash_file "$file")
    [ "$expected" = "$actual" ] || die "несовпадение контрольной суммы для $name"
}

install_binary() {
    asset=$1
    log "скачиваю $asset"
    download "$BASE_URL/$asset" "$TMP_DIR/$asset"
    verify "$TMP_DIR/$asset" "$asset"
    tar -xzf "$TMP_DIR/$asset" -C "$TMP_DIR"
    mkdir -p "$BIN_DIR"
    install -m 0755 "$TMP_DIR/netcheck" "$BIN_DIR/netcheck"
    log "установлено: $BIN_DIR/netcheck"
    case ":${PATH:-}:" in
        *":$BIN_DIR:"*) ;;
        *) log "добавьте каталог в PATH: export PATH=\"$BIN_DIR:\$PATH\"" ;;
    esac
}

has_asset() {
    name=$1
    sums="$TMP_DIR/SHA256SUMS"
    [ -f "$sums" ] || download "$BASE_URL/SHA256SUMS" "$sums"
    awk -v f="$name" '$2 == f || $2 == "./" f { found = 1 } END { exit !found }' "$sums"
}

install_python() {
    if ! command -v python3 >/dev/null 2>&1; then
        if is_termux; then
            log "Python не найден, устанавливаю через pkg"
            pkg install -y python || die "не удалось установить python"
        else
            die "Python 3 не найден, установите python3 и повторите"
        fi
    fi

    wheel="zlukanet_checker-${version}-py3-none-any.whl"
    log "скачиваю $wheel"
    download "$BASE_URL/$wheel" "$TMP_DIR/$wheel"
    verify "$TMP_DIR/$wheel" "$wheel"
    python3 -m pip install --upgrade --force-reinstall --no-deps "$TMP_DIR/$wheel" \
        || die "pip install завершился ошибкой"
    log "установлено через Python: $(command -v netcheck 2>/dev/null || echo netcheck)"
}

detect_asset() {
    case "$(uname -s)" in
        Linux) os_tag=linux ;;
        Darwin) os_tag=macos ;;
        *) return 1 ;;
    esac

    case "$(uname -m)" in
        x86_64|amd64) arch_tag=x64 ;;
        aarch64|arm64) arch_tag=arm64 ;;
        *) return 1 ;;
    esac

    case "$os_tag-$arch_tag" in
        linux-x64|linux-arm64|macos-x64|macos-arm64) ;;
        *) return 1 ;;
    esac

    printf 'netcheck-%s-%s-%s.tar.gz\n' "$version" "$os_tag" "$arch_tag"
}

main() {
    version="${ZC_VERSION:-}"

    if [ -z "$version" ]; then
        download "$BASE_URL/version.txt" "$TMP_DIR/version.txt"
        version=$(tr -d '[:space:]' < "$TMP_DIR/version.txt")
    fi
    [ -n "$version" ] || die "не удалось определить версию"

    log "ZLUKA NetChecker $version"

    if is_termux; then
        log "обнаружен Termux: установка через Python"
        install_python
        return 0
    fi

    if asset=$(detect_asset); then
        if has_asset "$asset"; then
            install_binary "$asset"
            return 0
        fi
        log "сборки $asset в релизе нет"
    else
        log "готового пакета для $(uname -s)/$(uname -m) нет"
    fi

    log "установка через Python"
    install_python
}

main "$@"
