#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
stage=$(mktemp -d "${TMPDIR:-/tmp}/pipe-wrap-package.XXXXXX")
trap 'rm -rf "$stage"' EXIT HUP INT TERM

make -C "$root" release >/dev/null
make -C "$root" install-native DESTDIR="$stage" PREFIX=/usr >/dev/null

test -x "$stage/usr/bin/pipe-wrap"
test ! -e "$stage/usr/bin/bwrap"
test -f "$stage/usr/share/man/man1/pipe-wrap.1"
test -f "$stage/usr/share/bash-completion/completions/pipe-wrap"
test -f "$stage/usr/share/zsh/site-functions/_pipe-wrap"

printf old >"$stage/usr/bin/bwrap"
if make -C "$root" install-bwrap-compat DESTDIR="$stage" PREFIX=/usr >/dev/null 2>&1; then
    echo "install-bwrap-compat overwrote a foreign bwrap" >&2
    exit 1
fi
test "$(cat "$stage/usr/bin/bwrap")" = old
rm "$stage/usr/bin/bwrap"
for foreign in \
    usr/share/man/man1/bwrap.1 \
    usr/share/bash-completion/completions/bwrap \
    usr/share/zsh/site-functions/_bwrap
do
    mkdir -p "$stage/$(dirname "$foreign")"
    printf foreign >"$stage/$foreign"
    if make -C "$root" install-bwrap-compat DESTDIR="$stage" PREFIX=/usr >/dev/null 2>&1; then
        echo "install-bwrap-compat overwrote foreign $foreign" >&2
        exit 1
    fi
    test "$(cat "$stage/$foreign")" = foreign
    rm "$stage/$foreign"
done
make -C "$root" install-bwrap-compat DESTDIR="$stage" PREFIX=/usr >/dev/null
test "$(readlink "$stage/usr/bin/bwrap")" = pipe-wrap
test "$(readlink "$stage/usr/share/man/man1/bwrap.1")" = pipe-wrap.1

make -C "$root" uninstall-bwrap-compat DESTDIR="$stage" PREFIX=/usr >/dev/null
test ! -e "$stage/usr/bin/bwrap"
test -x "$stage/usr/bin/pipe-wrap"
make -C "$root" uninstall-native DESTDIR="$stage" PREFIX=/usr >/dev/null
test ! -e "$stage/usr/bin/pipe-wrap"

echo "Packaging lifecycle passed"
