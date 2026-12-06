#!/bin/sh
set -eu

install_crt_sh() {
    if [ "$#" -ne 2 ]; then
        printf '%s\n' 'Usage: install.sh OWNER/REPO REF' >&2
        return 2
    fi
    case "$(uname -s)" in
        Darwin|Linux) ;;
        *) printf '%s\n' 'Use install.ps1 on Windows.' >&2; return 2 ;;
    esac
    if ! command -v cargo >/dev/null 2>&1; then
        printf '%s\n' 'Install Rust and Cargo from https://rustup.rs/ first.' >&2
        return 1
    fi

    repository=$1
    ref=$2
    destination=${CRT_SH_INSTALL_DIR:-"$HOME/.local/bin"}
    work=$(mktemp -d)
    trap 'rm -r "$work"' EXIT
    mkdir "$work/source"
    curl -fsSL "https://github.com/$repository/archive/$ref.tar.gz" -o "$work/source.tar.gz"
    tar -xzf "$work/source.tar.gz" -C "$work/source"
    set -- "$work"/source/*/Cargo.toml
    if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
        printf '%s\n' 'The GitHub archive did not contain a single Rust project.' >&2
        return 1
    fi
    cargo build --locked --release --manifest-path "$1" --target-dir "$work/target"
    mkdir -p "$destination"
    install -m 755 "$work/target/release/crt-sh-rust" "$destination/crt.sh"
    printf 'Installed %s\n' "$destination/crt.sh"
}

install_crt_sh "$@"
