#!/usr/bin/env bash
# Usage: exp-0013-run.sh WORKDIR BINARY
#
# Builds benchmark D's 320 FatFs cards twice and scores BINARY on one copy
# (EXP-0013, ADR-0026). Input, not committed: WORKDIR/src/ff16.zip, FatFs
# R0.16 (https://elm-chan.org/fsw/ff/arc/ff16.zip), checked by digest first;
# BINARY is a built taphonomy executable, which is only run on the cards.
# Writes only under WORKDIR (created if missing):
#   fatfs/      the unpacked FatFs, with seven ffconf.h settings changed
#   host        exp-0013-host.c compiled against it
#   cards-a/, cards-b/   the cards, truth files and cards.sha256 (twice)
#   scores/     BINARY's reports and recovered files, and scores.txt
# Prints the two cards.sha256 digests (they must be equal) and the path of
# scores.txt. An existing fatfs, host, cards-a, cards-b or scores is refused,
# so nothing is overwritten. A failure prints a line starting FAIL. An
# archive that does not match its digest, or a FatFs setting that did not
# take, stops the script with nothing built or run: it compiles and runs the
# code it unpacks, and must not do so unverified.
set -u
W=${1:-}
BIN=${2:-}
[ -n "$W" ] && [ -n "$BIN" ] || { echo "usage: exp-0013-run.sh WORKDIR BINARY" >&2; exit 2; }
T=$(cd "$(dirname "$0")" && pwd)
mkdir -p -- "$W" || { echo "FAIL cannot create $W"; exit 1; }
W=$(cd "$W" && pwd)
[ -x "$BIN" ] && [ -f "$BIN" ] || { echo "FAIL $BIN is not an executable file"; exit 1; }
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")

want=99f7dc1f7e095356e4a9e3dbe29959090d8b948afe2bbc5441e52fdf4b85449e
got=$(sha256sum "$W/src/ff16.zip" 2>/dev/null | cut -c1-64)
if [ "$got" != "$want" ]; then
    echo "FAIL ff16.zip is ${got:-missing}, expected $want: nothing is built or run"
    exit 1
fi
for p in fatfs host cards-a cards-b scores; do
    [ ! -e "$W/$p" ] || { echo "FAIL $W/$p exists: refusing to overwrite it"; exit 1; }
done

mkdir "$W/fatfs" || exit 1
python3 -I -m zipfile -e "$W/src/ff16.zip" "$W/fatfs" || { echo "FAIL unpack FatFs"; exit 1; }
F=$W/fatfs/source

# The seven settings D used. The values are set whatever the file held, and
# each is then checked: a line that did not take stops the script.
while read -r name value; do
    sed -i -E "s/^(#define $name[[:space:]]+)[0-9]+/\1$value/" "$F/ffconf.h"
    [ "$(/bin/grep -c -E "^#define $name[[:space:]]+$value([[:space:]]|\$)" "$F/ffconf.h")" = 1 ] ||
        { echo "FAIL configure FatFs: $name is not $value: nothing more is built or run"; exit 1; }
done <<'EOF'
FF_USE_MKFS 1
FF_FS_EXFAT 1
FF_USE_LFN 1
FF_FS_NORTC 0
FF_LBA64 0
FF_MAX_SS 512
FF_CODE_PAGE 437
EOF

cc -O1 -Wall -Wextra -I "$F" -o "$W/host" "$T/exp-0013-host.c" \
    "$F/ff.c" "$F/ffunicode.c" "$F/ffsystem.c" || { echo "FAIL build the host"; exit 1; }

for c in cards-a cards-b; do
    python3 -I "$T/exp-0013-cards.py" "$W/host" "$W/$c" || { echo "FAIL $c was not built cleanly"; exit 1; }
done
a=$(sha256sum "$W/cards-a/cards.sha256" | cut -c1-64)
b=$(sha256sum "$W/cards-b/cards.sha256" | cut -c1-64)
echo "cards-a cards.sha256 $a"
echo "cards-b cards.sha256 $b"
[ "$a" = "$b" ] || { echo "FAIL the two builds differ: nothing is scored"; exit 1; }

python3 -I "$T/exp-0013-score.py" "$BIN" "$W/cards-a" "$W/scores" || { echo "FAIL the scorer reported FAIL lines or failed"; exit 1; }
echo "scores $W/scores/scores.txt"
