#!/bin/sh
set -eu

main() {
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64) target=aarch64-apple-darwin ;;
        Linux-x86_64|Linux-aarch64|Linux-arm64)
            arch=$(uname -m)
            [ "$arch" != arm64 ] || arch=aarch64
            case "$(ldd --version 2>&1 || true)" in
                *musl*) libc=musl ;;
                *) libc=gnu ;;
            esac
            target=$arch-unknown-linux-$libc
            ;;
        *) echo "Unsupported platform: $(uname -sm)" >&2; exit 1 ;;
    esac

    releases=https://github.com/v1rtl/rahakott/releases
    latest=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$releases/latest")
    tag=${latest##*/}
    case "$tag" in
        *[!a-zA-Z0-9._+-]*) exit 1 ;;
        v[0-9]*) ;;
        *) echo "No published rahakott release found" >&2; exit 1 ;;
    esac

    name=rahakott-$tag-$target
    url=$releases/download/$tag/$name.tar.gz
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    curl -fsSL --retry 3 "$url" -o "$tmp/$name.tar.gz"
    curl -fsSL --retry 3 "$url.sha256" -o "$tmp/$name.tar.gz.sha256"
    (
        cd "$tmp"
        if command -v sha256sum >/dev/null; then
            sha256sum -c "$name.tar.gz.sha256"
        else
            shasum -a 256 -c "$name.tar.gz.sha256"
        fi
        tar -xzf "$name.tar.gz" "$name/rahakott"
    )
    dir=${INSTALL_DIR:-"$HOME/.local/bin"}
    mkdir -p "$dir"
    install -m 755 "$tmp/$name/rahakott" "$dir/rahakott"
    echo "Installed rahakott $tag to $dir/rahakott"
}

main
