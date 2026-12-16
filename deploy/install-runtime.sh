#!/bin/sh
set -eu

node_version=24.24.0
openclaw_version=2026.12.11
runtime=/opt/secops/runtime
node_archive=node-v${node_version}-linux-x64.tar.xz
node_sha256=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
openclaw_archive=openclaw-${openclaw_version}.tgz
openclaw_sha512='YXjP6GQIrZ+P1uQixDLxyEdpmGZxaozN/wB6R66v/cLBuajKjdoMkXVJxyfXon+nFl07XJVH4PfR3YxQh/mG6g=='

if [ "$(id -u)" -eq 0 ] || [ "$(uname -m)" != x86_64 ]; then
    printf 'Ejecuta este script como usuario normal con sudo en Ubuntu x86_64.\n' >&2
    exit 1
fi

check_versions() {
    prefix=$1
    [ "$("$prefix/node/bin/node" --version)" = "v$node_version" ] || return 1
    version=$(PATH="$prefix/node/bin:$PATH" "$prefix/openclaw/bin/openclaw" --version) || return 1
    case " $version " in
        *" $openclaw_version "*) printf 'Node.js v%s\n%s\n' "$node_version" "$version" ;;
        *) return 1 ;;
    esac
}

if [ -e "$runtime" ]; then
    if check_versions "$runtime"; then
        exit 0
    fi
    printf 'Ya existe %s con un runtime distinto o incompleto.\n' "$runtime" >&2
    exit 1
fi

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
download() {
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 \
        --output "$stage/$2" "$1"
}

download "https://nodejs.org/dist/v$node_version/$node_archive" "$node_archive"
printf '%s  %s\n' "$node_sha256" "$stage/$node_archive" | sha256sum --check --status
mkdir "$stage/node" "$stage/openclaw"
tar -xJf "$stage/$node_archive" -C "$stage/node" --strip-components=1

download "https://registry.npmjs.org/openclaw/-/$openclaw_archive" "$openclaw_archive"
digest=$(openssl dgst -sha512 -binary "$stage/$openclaw_archive" | openssl base64 -A)
if [ "$digest" != "$openclaw_sha512" ]; then
    printf 'La suma de verificación del paquete OpenClaw no coincide.\n' >&2
    exit 1
fi
PATH="$stage/node/bin:$PATH" npm install --global --prefix "$stage/openclaw" \
    --registry=https://registry.npmjs.org --no-audit --no-fund --allow-scripts=openclaw "$stage/$openclaw_archive"
check_versions "$stage"

sudo /bin/sh -s -- "$stage" <<'ROOT'
set -eu
install -d -m 755 /opt/secops
storage=$(mktemp -d /opt/secops/.runtime.XXXXXXXX)
trap 'rm -rf -- "$storage"' EXIT
cp -a --no-preserve=ownership -- "$1/node" "$1/openclaw" "$storage/"
chmod 755 "$storage"
mv -T -- "$storage" /opt/secops/runtime
trap - EXIT
ROOT
