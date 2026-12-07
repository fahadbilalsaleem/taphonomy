#!/usr/bin/env bash
# exp-0013-mtools-fsck.sh: checks the cards of exp-0013-mtools-cards.py for EXP-0013 Appendix A
# (ADR-0026).
# Usage: exp-0013-mtools-fsck.sh CARDS_DIR
# Runs `fsck.fat -n` (check only, nothing written) on every card of CARDS_DIR. The cards carry
# no partition table (mkfs.vfat formatted the whole image), so the check is on the card itself.
# Prints one line per card and a count; exits non-zero if any card's exit status is not 0 or
# its output holds more than the two lines of a clean run.
set -u
dir=${1:-}
[ -d "$dir" ] || { echo "usage: exp-0013-mtools-fsck.sh CARDS_DIR" >&2; exit 2; }
bad=0; n=0
for img in "$dir"/*.img; do
    out=$(LC_ALL=C fsck.fat -n "$img" 2>&1); rc=$?
    n=$((n + 1))
    lines=$(printf '%s\n' "$out" | wc -l)
    if [ "$rc" -ne 0 ] || [ "$lines" -ne 2 ]; then bad=$((bad + 1)); echo "BAD $(basename "$img") rc=$rc: $out"; else
        echo "ok  $(basename "$img") $(printf '%s\n' "$out" | tail -1 | cut -d: -f2-)"; fi
done
echo "$n cards, $bad not clean"
[ "$bad" -eq 0 ]
