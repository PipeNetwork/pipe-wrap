#!/bin/sh
set -eu

require=${PIPE_WRAP_REQUIRE_CONSUMERS:-0}
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pipe-wrap-consumers.XXXXXX")
cleanup() {
    if [ -n "${container:-}" ] && command -v buildah >/dev/null 2>&1; then
        buildah --storage-driver=vfs rm "$container" >/dev/null 2>&1 || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM

skip_or_fail() {
    if [ "$require" = 1 ]; then
        echo "FAIL: $*" >&2
        exit 1
    fi
    echo "SKIP: $*"
}

cargo build --release --quiet
mkdir -p "$tmp/bin"
ln -s "$root/target/release/pipe-wrap" "$tmp/bin/bwrap"
unset PIPE_WRAP_AS_BWRAP
PATH="$tmp/bin:$PATH"
export PATH

[ "$(command -v bwrap)" = "$tmp/bin/bwrap" ] || {
    echo "FAIL: test bwrap symlink is not first in PATH" >&2
    exit 1
}
[ "$(bwrap --version)" = "bubblewrap 0.11.x" ] || {
    echo "FAIL: bwrap symlink did not activate compatibility branding" >&2
    exit 1
}

ran=0
if command -v flatpak >/dev/null 2>&1; then
    mkdir -p "$tmp/flatpak/files"
    printf '[Application]\nname=org.pipewrap.Acceptance\nruntime=\n' >"$tmp/flatpak/metadata"
    if output=$(flatpak build "$tmp/flatpak" /bin/sh -eu -c 'test -d /app; printf flatpak-ok' 2>&1); then
        printf '%s\n' "$output" | grep -q flatpak-ok || {
            echo "FAIL: Flatpak smoke produced no success marker" >&2
            exit 1
        }
        echo "PASS: Flatpak via test bwrap symlink"
        ran=$((ran + 1))
    else
        echo "$output" >&2
        echo "FAIL: Flatpak was installed but rejected pipe-wrap" >&2
        exit 1
    fi
else
    skip_or_fail "flatpak is not installed"
fi

if command -v buildah >/dev/null 2>&1; then
    if [ -z "${PIPE_WRAP_BUILDAH_IMAGE:-}" ]; then
        skip_or_fail "set PIPE_WRAP_BUILDAH_IMAGE to a pinned local image for Buildah acceptance"
    else
        mkdir -p "$tmp/run" "$tmp/storage"
        chmod 700 "$tmp/run"
        export XDG_RUNTIME_DIR="$tmp/run"
        export TMPDIR="$tmp/storage"
        if container=$(buildah --storage-driver=vfs from --pull-never "$PIPE_WRAP_BUILDAH_IMAGE" 2>&1); then
            output=$(buildah --storage-driver=vfs run "$container" -- /bin/sh -eu -c 'printf buildah-ok')
            [ "$output" = buildah-ok ] || {
                echo "FAIL: Buildah smoke produced no success marker" >&2
                exit 1
            }
            echo "PASS: Buildah rootless workflow (OCI runtime; not a bwrap invocation claim)"
            ran=$((ran + 1))
        else
            echo "$container" >&2
            echo "FAIL: Buildah could not create a container from the pinned local image" >&2
            exit 1
        fi
    fi
else
    skip_or_fail "buildah is not installed"
fi

if [ "$require" = 1 ] && [ "$ran" -lt 2 ]; then
    echo "FAIL: strict consumer acceptance requires both Flatpak and Buildah" >&2
    exit 1
fi

echo "Consumer acceptance completed: $ran workflow(s) exercised"
