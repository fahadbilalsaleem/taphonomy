#!/usr/bin/env bash
# fat1216-acceptance.sh: ADR-0028 Appendix A, item 1. Recovers from the
# FAT12 and FAT16 partitions of NIST CFReDS' dfr-01, dfr-02 and dfr-11 and
# judges every deleted file NIST's layout document lists there against its
# true content.
#
# Usage: fat1216-acceptance.sh BINARY CFREDS_DIR OUTDIR
#   BINARY      the taphonomy binary to judge
#   CFREDS_DIR  holds dfr-01-fat.dd, dfr-02-fat.dd and dfr-11-fat.dd
#   OUTDIR      must not exist; receives each image's report and files
#
# The true digests are in fat1216-cfreds-truth.tsv beside this script: the
# sha256 of each file's data as the layout document places it, cut from the
# image and trimmed to the entry's size. A file is right if BINARY writes it
# with that digest, wrong if it writes any other bytes, refused if it writes
# nothing for it. Any other file written on partitions 1 and 2 (the FAT12
# and FAT16 ones) is counted as extra, a wrong recovery. Prints one row per
# file and a total; exits 1 if any file is wrong or extra.
set -u
[ $# -eq 3 ] || { sed -n '2,19p' "$0" >&2; exit 2; }
bin=$1 dir=$2 out=$3
truth=$(dirname "$0")/fat1216-cfreds-truth.tsv
[ -x "$bin" ] || { echo "FAIL not executable: $bin" >&2; exit 2; }
[ -f "$truth" ] || { echo "FAIL no truth table: $truth" >&2; exit 2; }
[ ! -e "$out" ] || { echo "FAIL $out exists" >&2; exit 2; }
mkdir -p "$out"
for img in dfr-01-fat.dd dfr-02-fat.dd dfr-11-fat.dd; do
    [ -f "$dir/$img" ] || { echo "FAIL missing $dir/$img" >&2; exit 2; }
    mkdir "$out/$img.files"
    "$bin" "$dir/$img" --recover --output "$out/$img.files" > "$out/$img.report" 2>&1
    echo "$img exit $?"
done
right=0 wrong=0 refused=0 extra=0
claimed=$out/claimed.txt
: > "$claimed"
while IFS=$'\t' read -r img part first size sha path; do
    [ "$img" = image ] && continue
    files=("$out/$img.files"/p"$part"-*-first-"$first".bin)
    if [ ! -e "${files[0]}" ]; then
        verdict=refused; refused=$((refused + 1))
    else
        echo "${files[0]}" >> "$claimed"
        got=$(sha256sum < "${files[0]}" | cut -c1-64)
        if [ "$got" = "$sha" ]; then verdict=right; right=$((right + 1))
        else verdict=wrong; wrong=$((wrong + 1)); fi
    fi
    printf '%s\tp%s\t%s\t%s\n' "$img" "$part" "$path" "$verdict"
done < "$truth"
for f in "$out"/*.files/p1-* "$out"/*.files/p2-*; do
    [ -e "$f" ] || continue
    /bin/grep -qxF "$f" "$claimed" && continue
    echo "EXTRA $f"; extra=$((extra + 1))
done
echo "right $right, wrong $wrong, refused $refused, extra $extra"
[ "$wrong" -eq 0 ] && [ "$extra" -eq 0 ]
