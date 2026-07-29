#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-$root/security/unsafe-inventory.txt}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT HUP INT TERM
find "$root/src" -name '*.rs' -type f -print | sort | while IFS= read -r file; do
    rel=${file#"$root/"}
    grep -n 'unsafe[[:space:]]*{' "$file" 2>/dev/null | sed "s|^|$rel:|" || true
done >"$tmp"
if [ "${UPDATE_UNSAFE_INVENTORY:-0}" = 1 ]; then
    mkdir -p "$(dirname "$out")"
    cp "$tmp" "$out"
else
    diff -u "$out" "$tmp"
fi
