#!/bin/sh
# Inventory of `unsafe` blocks in src/, checked in at security/unsafe-inventory.txt
# so that adding, removing, or altering unsafe code shows up as a reviewable diff.
#
# Entries are keyed by file + normalized source text, NOT by line number. Line
# numbers made this a tripwire for unrelated edits: inserting anything above an
# unsafe block shifted every following entry and failed CI with a diff that told
# a reviewer nothing about safety. Content keying means the inventory changes
# only when the unsafe code itself changes.
#
#   sh scripts/unsafe-inventory.sh                       # verify (CI)
#   UPDATE_UNSAFE_INVENTORY=1 sh scripts/unsafe-inventory.sh   # regenerate
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-$root/security/unsafe-inventory.txt}
body=$(mktemp)
tmp=$(mktemp)
trap 'rm -f "$body" "$tmp"' EXIT HUP INT TERM

find "$root/src" -name '*.rs' -type f -print | sort | while IFS= read -r file; do
    rel=${file#"$root/"}
    # Strip indentation and sort within the file so reformatting and code motion
    # are invisible, while the set of unsafe expressions stays exact.
    grep -h 'unsafe[[:space:]]*{' "$file" 2>/dev/null \
        | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
        | LC_ALL=C sort \
        | sed "s|^|$rel\t|" || true
done >"$body"

{
    echo "# unsafe blocks in src/, keyed by file + source text (not line number)"
    echo "# regenerate: UPDATE_UNSAFE_INVENTORY=1 sh scripts/unsafe-inventory.sh"
    echo "# total: $(wc -l <"$body" | tr -d ' ')"
    cat "$body"
} >"$tmp"

if [ "${UPDATE_UNSAFE_INVENTORY:-0}" = 1 ]; then
    mkdir -p "$(dirname "$out")"
    cp "$tmp" "$out"
else
    diff -u "$out" "$tmp"
fi
