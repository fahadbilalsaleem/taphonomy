#!/usr/bin/env bash
# sector-zero-damage.sh: the damaged-boot-sector image set, for ADR-0027.
#
# Usage: sector-zero-damage.sh OUTDIR
#
# Without root, makes four volumes with no partition table (FAT12, FAT16,
# FAT32, exFAT) and, for each, one copy per single-field boot-sector damage,
# then writes OUTDIR/images.sha256 (the FAT images, reproducible) and
# OUTDIR/images-exfat.sha256 (the exFAT images, kept apart: mkfs.exfat 1.2.2
# writes a time-based volume serial and so a different boot checksum on each
# run). Two runs into two folders give the same images.sha256.
#
# Sizes: FAT12 8 MiB, -s 4 (4081 clusters); FAT16 32 MiB, -s 4 (16343);
# FAT32 40 MiB, -s 1 (a 32 MiB volume at -s 1 has 64,480 clusters, under the
# 65,525 that makes FAT32 by count, so 40 MiB is used); exFAT 32 MiB.
# Needs: mkfs.fat (dosfstools 4.2), mkfs.exfat (exfatprogs), cp, dd, od,
# printf, sha256sum. Writes only under OUTDIR, which must not exist.
set -eu
OUT=${1:-}
[ -n "$OUT" ] || { sed -n '2,15p' "$0" >&2; exit 2; }
[ ! -e "$OUT" ] || { echo "refusing: $OUT exists" >&2; exit 1; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
export LC_ALL=C

# poke FILE OFFSET HEXBYTES...: overwrite bytes in place.
poke() {
    local f=$1 off=$2; shift 2
    local b
    for b in "$@"; do
        printf "\\x$b" | dd of="$f" bs=1 seek="$off" conv=notrunc status=none
        off=$((off + 1))
    done
}
# le FILE OFFSET WIDTH VALUE: little-endian integer.
le() {
    local f=$1 off=$2 w=$3 v=$4 i
    for ((i = 0; i < w; i++)); do
        poke "$f" $((off + i)) "$(printf '%02x' $(((v >> (8 * i)) & 255)))"
    done
}
byte_at() { od -An -tu1 -j "$2" -N1 "$1" | tr -d ' '; }
copy() { cp --sparse=always "$1" "$2"; }

base=$OUT/base
mkdir "$base"
truncate -s 8M  "$base/fat12.img"
truncate -s 32M "$base/fat16.img"
truncate -s 40M "$base/fat32.img"
truncate -s 32M "$base/exfat.img"
mkfs.fat -F 12 -s 4 -i 12345678 -n VOL12 --invariant "$base/fat12.img" >/dev/null
mkfs.fat -F 16 -s 4 -i 12345678 -n VOL16 --invariant "$base/fat16.img" >/dev/null
mkfs.fat -F 32 -s 1 -i 12345678 -n VOL32 --invariant "$base/fat32.img" >/dev/null
mkfs.exfat -L VOLX "$base/exfat.img" >/dev/null 2>&1

dmg=$OUT/damaged
mkdir "$dmg"
for t in fat12 fat16 fat32; do
    copy "$base/$t.img" "$dmg/$t-control.img"
    f=$dmg/$t-FATSz16-0.img;     copy "$base/$t.img" "$f"; le "$f" 0x16 2 0
    f=$dmg/$t-BytsPerSec-0.img;  copy "$base/$t.img" "$f"; le "$f" 0x0B 2 0
    f=$dmg/$t-BytsPerSec-3000.img; copy "$base/$t.img" "$f"; le "$f" 0x0B 2 3000
    f=$dmg/$t-SecPerClus-0.img;  copy "$base/$t.img" "$f"; le "$f" 0x0D 1 0
    f=$dmg/$t-SecPerClus-3.img;  copy "$base/$t.img" "$f"; le "$f" 0x0D 1 3
    f=$dmg/$t-NumFATs-0.img;     copy "$base/$t.img" "$f"; le "$f" 0x10 1 0
    f=$dmg/$t-RsvdSecCnt-0.img;  copy "$base/$t.img" "$f"; le "$f" 0x0E 2 0
    f=$dmg/$t-TotSec-0.img;      copy "$base/$t.img" "$f"; le "$f" 0x13 2 0; le "$f" 0x20 4 0
    f=$dmg/$t-jump-00.img;       copy "$base/$t.img" "$f"; le "$f" 0x00 1 0
done
for t in fat12 fat16; do
    f=$dmg/$t-RootEntCnt-0.img; copy "$base/$t.img" "$f"; le "$f" 0x11 2 0
done
f=$dmg/fat32-FATSz32-0.img; copy "$base/fat32.img" "$f"; le "$f" 0x24 4 0
# On FAT32, FATSz16 is already 0: that file equals the control and is kept
# so the table has a cell for it.

t=exfat
copy "$base/$t.img" "$dmg/$t-control.img"
f=$dmg/$t-jump-000000.img;       copy "$base/$t.img" "$f"; poke "$f" 0 00 00 00
f=$dmg/$t-FileSystemName-0.img;  copy "$base/$t.img" "$f"; poke "$f" 3 00 00 00 00 00 00 00 00
f=$dmg/$t-BytesPerSectorShift-0.img;  copy "$base/$t.img" "$f"; le "$f" 108 1 0
f=$dmg/$t-BytesPerSectorShift-13.img; copy "$base/$t.img" "$f"; le "$f" 108 1 13
f=$dmg/$t-SectorsPerClusterShift-26.img; copy "$base/$t.img" "$f"; le "$f" 109 1 26
f=$dmg/$t-NumberOfFats-0.img;    copy "$base/$t.img" "$f"; le "$f" 110 1 0
f=$dmg/$t-NumberOfFats-3.img;    copy "$base/$t.img" "$f"; le "$f" 110 1 3
f=$dmg/$t-VolumeLength-0.img;    copy "$base/$t.img" "$f"; le "$f" 72 8 0
f=$dmg/$t-FatOffset-0.img;       copy "$base/$t.img" "$f"; le "$f" 80 4 0
f=$dmg/$t-ClusterHeapOffset-0.img; copy "$base/$t.img" "$f"; le "$f" 88 4 0
# Boot checksum sector is sector 11 (offset 5632). Alter its first byte by
# XOR 0x01.
f=$dmg/$t-BootChecksum-1byte.img; copy "$base/$t.img" "$f"
v=$(byte_at "$f" 5632); poke "$f" 5632 "$(printf '%02x' $((v ^ 1)))"

( cd "$OUT" && find base damaged -type f ! -name 'exfat*' ! -name '*exfat*' | sort | xargs sha256sum > images.sha256 )
( cd "$OUT" && find base damaged -type f -name '*exfat*' | sort | xargs sha256sum > images-exfat.sha256 )
echo "images.sha256       $(sha256sum "$OUT/images.sha256" | cut -c1-64)  ($(wc -l < "$OUT/images.sha256") files)"
echo "images-exfat.sha256 $(sha256sum "$OUT/images-exfat.sha256" | cut -c1-64)  ($(wc -l < "$OUT/images-exfat.sha256") files, not reproducible)"
