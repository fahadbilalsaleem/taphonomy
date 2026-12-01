#!/usr/bin/env bash
# ADR-0025 acceptance item 1 (Appendix A): NIST's nine GPT exFAT images,
# binary against EXP-0011's scripts under rule moec, by the same steps as
# m15-acceptance.sh's one(), which skips GPT images.
# Usage: gpt-acceptance.sh BINARY INPUTS WORK [EXPECTED_FAILING]
# INPUTS holds nist/img/*.dd and nist/img-sha256.txt as exp-0011-run.sh
# names them; WORK must not exist. An image is taken as GPT when any of
# its four MBR records has type 0xEE. A failure prints a line starting
# FAIL or a DECISION line; the last two lines count the images selected
# and failing. Exits 1 when the images failing differ from
# EXPECTED_FAILING (default 0): ADR-0025 Appendix A expects 2, the two
# /.Trashes/._501 sets ADR-0022 Appendix H refuses.
set -u
bin=$1; in=$2; work=$3; want=${4:-0}; T=$(cd "$(dirname "$0")" && pwd)
[ -x "$bin" ] && [ -d "$in/nist/img" ] || { echo "FAIL usage" >&2; exit 2; }
[ -n "$work" ] && [ ! -e "$work" ] || { echo "FAIL $work exists or is empty" >&2; exit 2; }
mkdir -p "$work" || exit 2
(cd "$in/nist" && sha256sum -c --quiet img-sha256.txt) || echo "FAIL NIST digests"
echo "binary $(sha256sum < "$bin" | cut -c1-64)"
fails=0; selected=0
for f in "$in"/nist/img/*.dd; do
    python3 -I -c "import sys; b=open(sys.argv[1],'rb').read(512); sys.exit(0xEE not in (b[450], b[466], b[482], b[498]))" "$f" || continue
    selected=$((selected + 1))
    name=$(basename "$f"); out=$work/out-$name
    mkdir "$out" || { echo "FAIL mkdir $out"; fails=$((fails + 1)); continue; }
    python3 -I "$T/exp-0011-scan.py" "$f" --deleted-dirs > "$work/$name.tsv" || echo "FAIL scan $name"
    "$bin" "$f" --recover --output "$out" > "$work/$name.stdout" 2> "$work/$name.stderr"
    echo "$name exit $? $(grep -E '^coverage|^artifacts' "$work/$name.stdout" | tr -s ' ' | tr '\n' ';')"
    python3 -I "$T/m15-acceptance.py" "$T" "$f" "$work/$name.tsv" "$work/$name.stdout" "$out" || fails=$((fails + 1))
done
echo "images selected: $selected"
echo "images failing: $fails"
[ "$fails" = "$want" ]
