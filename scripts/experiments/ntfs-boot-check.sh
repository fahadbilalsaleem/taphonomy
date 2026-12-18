#!/usr/bin/env bash
# Compares the NTFS geometry Taphonomy prints with The Sleuth Kit's fsstat.
# Usage: ntfs-boot-check.sh BINARY IMAGE...
# For each image: runs BINARY on it, finds the first NTFS volume (a partition
# or the whole image), runs fsstat on the same volume and compares bytes per
# sector, sectors per cluster, cluster count, the clusters of $MFT and its
# mirror, and the MFT and index record sizes. One line per image: OK, or FAIL
# with the first difference. Exit 1 if any image fails or has no NTFS volume.
# FSSTAT names another fsstat, so a test can alter its output.
set -u
[ $# -ge 2 ] || { echo "usage: ntfs-boot-check.sh BINARY IMAGE..." >&2; exit 2; }
bin=$1; shift
fsstat=${FSSTAT:-fsstat}
status=0
for img in "$@"; do
    name=$(basename "$img")
    out=$("$bin" "$img" 2>/dev/null)
    # The sector the first NTFS volume starts at: its partition's start, or 0.
    start=$(awk '
        /^partition [0-9]+ +type/ { first[$2] = $6 }
        /^partition [0-9]+ +filesystem NTFS/ { print first[$2]; found = 1; exit }
        /^whole image +filesystem NTFS/ { print 0; found = 1; exit }
        END { if (!found) exit 1 }' <<<"$out") || {
        echo "FAIL $name: no NTFS volume in the report"; status=1; continue; }
    ours=$(awk -v n="$start" '
        /filesystem NTFS/ { on = 1; next }
        on && /^    bytes per sector / { bps = $4 }
        on && /^    sectors per cluster / { spc = $4 }
        on && /^    cluster count / { cc = $3 }
        on && /^    MFT first cluster / { mft = $4 }
        on && /^    MFT mirror cluster / { mir = $4 }
        on && /^    MFT record bytes / { rec = $4 }
        on && /^    index record bytes / { idx = $4 }
        on && /^$/ { exit }
        END { print bps, spc, cc, mft, mir, rec, idx }' <<<"$out")
    theirs=$("$fsstat" -o "$start" "$img" 2>/dev/null | awk '
        /^Sector Size:/ { bps = $3 }
        /^Cluster Size:/ { cs = $3 }
        /^Total Cluster Range:/ { cc = $6 + 1 }
        /^First Cluster of MFT:/ { mft = $5 }
        /^First Cluster of MFT Mirror:/ { mir = $6 }
        /^Size of MFT Entries:/ { rec = $5 }
        /^Size of Index Records:/ { idx = $5 }
        END { if (bps > 0) print bps, cs / bps, cc, mft, mir, rec, idx }')
    oracle=fsstat
    # fsstat refuses a cluster of more than 128 sectors (the encoded form).
    # For a whole-image volume, ntfs-3g's ntfsinfo reads those.
    if [ -z "$theirs" ] && [ "$start" = 0 ]; then
        oracle=ntfsinfo
        theirs=$(ntfsinfo -m "$img" 2>/dev/null | awk -F': ' '
            /Sector Size:/ { bps = $2 }
            /Cluster Size:/ { cs = $2 }
            /Volume Size in Clusters:/ { cc = $2 }
            /LCN of Data Attribute for FILE_MFT:/ { mft = $2 }
            /LCN of Data Attribute for File_MFTMirr:/ { mir = $2 }
            /MFT Record Size:/ { rec = $2 }
            /Index Block Size:/ { idx = $2 }
            END { if (bps > 0) print bps, cs / bps, cc, mft, mir, rec, idx }')
    fi
    if [ -n "$theirs" ] && [ "$ours" = "$theirs" ]; then
        echo "OK $name start $start ($oracle): $ours"
    else
        echo "FAIL $name start $start: binary [$ours] $oracle [$theirs]" \
            "(bytes/sector sectors/cluster clusters mft mirror record index)"
        status=1
    fi
done
exit $status
