#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$root/Cargo.toml" | head -1)
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || date +%s)}
out=${DIST_DIR:-$root/dist}
name="pipe-wrap-$version"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pipe-wrap-dist.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

mkdir -p "$out" "$tmp/$name"
for path in Cargo.lock Cargo.toml LICENSE Makefile README.md SECURITY.md apparmor completions docs man scripts security src tests; do
    cp -a "$root/$path" "$tmp/$name/"
done
find "$tmp/$name" -exec touch -h -d "@$epoch" {} +
archive="$out/$name.tar.gz"
tar --sort=name --format=posix --owner=0 --group=0 --numeric-owner \
    --mtime="@$epoch" --pax-option=delete=atime,delete=ctime \
    -C "$tmp" -cf - "$name" | gzip -n >"$archive"
(
    cd "$out"
    sha256sum "$(basename "$archive")" > SHA256SUMS
)
printf '%s\n' "$archive"
