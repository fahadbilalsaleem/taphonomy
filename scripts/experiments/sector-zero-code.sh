#!/usr/bin/env bash
# sector-zero-code.sh: empty tables that carry boot code, for ADR-0027.
#
# Usage: sector-zero-code.sh MBR_EMPTY OUTDIR SOURCE...
#
# For each SOURCE writes OUTDIR/mbr-empty-code-<SOURCE's name without its
# last extension>.img: the first 4 MiB of MBR_EMPTY (fixtures/partition/
# mbr-empty.img, an empty table) with bytes 0 to 439 of sector 0 replaced by
# the SOURCE's, so the copy keeps the empty table and the disk signature and
# gains the SOURCE's boot code. Prints, per SOURCE, the sha256 of the SOURCE,
# of the copy and of the 440 bytes. Only reads MBR_EMPTY and the SOURCEs;
# writes only under OUTDIR, which must not exist. Needs head, dd, sha256sum.
set -eu
[ $# -ge 3 ] || { sed -n '2,13p' "$0" >&2; exit 2; }
MBR=$1 OUT=$2
shift 2
[ -f "$MBR" ] || { echo "no such file: $MBR" >&2; exit 1; }
[ ! -e "$OUT" ] || { echo "refusing: $OUT exists" >&2; exit 1; }
for src in "$@"; do
    [ -f "$src" ] && [ "$(wc -c < "$src")" -ge 440 ] || { echo "not a file of 440 bytes or more: $src" >&2; exit 1; }
done
mkdir -p "$OUT"
export LC_ALL=C
for src in "$@"; do
    name=$(basename "$src")
    copy=$OUT/mbr-empty-code-${name%.*}.img
    [ ! -e "$copy" ] || { echo "two sources named $name" >&2; exit 1; }
    head -c 4194304 "$MBR" > "$copy"
    head -c 440 "$src" | dd of="$copy" bs=440 count=1 conv=notrunc status=none
    printf 'source %s  %s\ncopy   %s  %s\ncode   %s  bytes 0-439\n' \
        "$(sha256sum < "$src" | cut -d' ' -f1)" "$name" \
        "$(sha256sum < "$copy" | cut -d' ' -f1)" "$(basename "$copy")" \
        "$(head -c 440 "$src" | sha256sum | cut -d' ' -f1)"
done
