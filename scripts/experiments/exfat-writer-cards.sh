#!/bin/bash
# exfat-writer-cards.sh WRITER OUTDIR   (run as root; WRITER = kernel | fuse)
# ADR-0030: what the Linux kernel's exfat driver and exfat-fuse leave when they delete.
# Builds synthetic exFAT images with scenarios S1..S4 at cluster sizes 512 and 4096, using the chosen writer.
# Needs mkfs.exfat (exfatprogs), losetup, the exfat module (kernel) or mount.exfat-fuse (fuse).
# Root is needed for loop devices and mounts; it writes only OUTDIR and a temporary mount point.
# The images carry the writer's clock, so two runs give different digests: judge them, do not compare digests.
# Every 512-byte block of every file is "TAG <path> <block-number>" padded with spaces (last block cut to size).
# Writes OUTDIR/<writer>-c<cluster>-<scenario>.img, .truth.tsv (path kind size deleted clusters), .sha256
set -euo pipefail
W=${1:?writer kernel|fuse}; OUT=${2:?outdir}
HERE=$(cd "$(dirname "$0")" && pwd)
INS="python3 -I $HERE/exfat-writer-inspect.py"
MNT=$(mktemp -d); mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)

mnt()  { LOOP=$(losetup -f --show "$IMG")   # exfat-fuse refuses a regular file: "Block device required"
         if [ "$W" = kernel ]; then mount -t exfat "$LOOP" "$MNT"; else mount.exfat-fuse "$LOOP" "$MNT"; fi; }
umnt() { sync; if [ "$W" = kernel ]; then umount "$MNT"; else fusermount -u "$MNT"; fi; losetup -d "$LOOP"; sync; }

# blocks PATH FIRST COUNT SIZE_OR_-1: emit tagged blocks; the final cut applies only when SIZE >= 0
blocks() { local p=$1 n=$2 c=$3 i; for ((i=n; i<n+c; i++)); do printf '%-512.512s' "TAG $p $i"; done; }
mkf() { local p=$1 size=$2; blocks "$p" 0 $(( (size + 511) / 512 )) | head -c "$size" > "$MNT$p"; }

new_image() {  # cluster size, name
  IMG="$OUT/$W-c$1-$2.img"; rm -f "$IMG"; truncate -s 32M "$IMG"; mkfs.exfat -c "$1" "$IMG" >/dev/null
  PRE=$(mktemp); DEL=$(mktemp)
}
S1_SIZES=(1 511 CS CS+1 2*CS 3*CS+7 5*CS 8*CS+1 20*CS 40*CS)
s1_make() {
  local i n s
  for i in "${!S1_SIZES[@]}"; do n=$(printf '/f%02d' $((i+1))); s=${S1_SIZES[$i]}; mkf "$n" $(( ${s//CS/$CS} )); done
}
s1_delete() { for n in /f02 /f04 /f07 /f10; do rm "$MNT$n"; echo "$n" >> "$DEL"; done; }

truth() {  # name: join PRE (+ extra live rows from $1 if given) with DEL
  awk -F'\t' -v OFS='\t' 'NR==FNR{d[$1]=1; next} {print $1,$2,$3,($1 in d)?"yes":"no",$4}' "$DEL" "$PRE" > "$OUT/$NAME.truth.tsv"
}

run() {  # scenario
  local sc=$1; NAME="$W-c$CS-$sc"; new_image "$CS" "$sc"; mnt
  case $sc in
  s1) s1_make; umnt; $INS "$IMG" files > "$PRE"; mnt; s1_delete; umnt ;;
  s2) mkdir "$MNT/D" "$MNT/D/E"
      for i in 1 2 3 4 5; do mkf "/D/d$i" $((i*CS+i)); done
      mkf /D/E/e1 $((2*CS)); mkf /D/E/e2 $((CS+3)); umnt
      $INS "$IMG" files > "$PRE"; mnt; rm -rf "$MNT/D"; umnt
      awk -F'\t' '{print $1}' "$PRE" > "$DEL" ;;
  s3) : > "$MNT/a"; : > "$MNT/b"; exec 3>>"$MNT/a" 4>>"$MNT/b"
      local per=$((CS/512)) k
      for k in 0 1 2 3 4 5; do blocks /a $((k*per)) $per >&3; blocks /b $((k*per)) $per >&4; done
      exec 3>&- 4>&-; umnt; $INS "$IMG" files > "$PRE"; mnt; rm "$MNT/a"; umnt; echo /a > "$DEL" ;;
  s4) s1_make; umnt; $INS "$IMG" files > "$PRE"; mnt; s1_delete
      mkf /n1 $((2*CS)); mkf /n2 $((6*CS)); mkf /n3 16; umnt
      $INS "$IMG" files | grep -E '^/n[123]	' > "$OUT/$NAME.newfiles.tsv"
      cat "$OUT/$NAME.newfiles.tsv" >> "$PRE" ;;
  esac
  truth; sha256sum "$IMG" | sed "s|$OUT/||" > "$OUT/$NAME.sha256"; rm -f "$PRE" "$DEL"
}
trap 'rmdir "$MNT" 2>/dev/null || true' EXIT
for CS in 512 4096; do for sc in s1 s2 s3 s4; do run $sc; done; done
echo done
