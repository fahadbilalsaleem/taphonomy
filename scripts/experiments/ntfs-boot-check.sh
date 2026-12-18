#!/usr/bin/env bash
# Compares the NTFS geometry Taphonomy prints with The Sleuth Kit's fsstat.
# Usage: ntfs-boot-check.sh BINARY IMAGE...
# For each image: runs BINARY on it, finds the first NTFS volume (a partition
# or the whole image), runs fsstat on the same volume and compares bytes per
# sector, sectors per cluster, cluster count, the clusters of $MFT and its
# mirror, and the MFT and index record sizes. It also compares the printed
# $MFT lines (record count, run count, first run's cluster and length, data
# and valid bytes) with istat of record 0 on the same volume. One line per
# image: OK, or FAIL with the first difference. Exit 1 if any image fails or
# has no NTFS volume. FSSTAT, ISTAT and NTFSINFO name other tools, so a test
# can alter their output. Where fsstat cannot read a whole-image volume (the
# encoded cluster size) ntfsinfo is the oracle for the boot sector and for
# $MFT, and the line says so; that path needs gawk.
set -u
[ $# -ge 2 ] || { echo "usage: ntfs-boot-check.sh BINARY IMAGE..." >&2; exit 2; }
bin=$1; shift
fsstat=${FSSTAT:-fsstat}
istat=${ISTAT:-istat}
ntfsinfo=${NTFSINFO:-ntfsinfo}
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
        theirs=$("$ntfsinfo" -m "$img" 2>/dev/null | awk -F': ' '
            /Sector Size:/ { bps = $2 }
            /Cluster Size:/ { cs = $2 }
            /Volume Size in Clusters:/ { cc = $2 }
            /LCN of Data Attribute for FILE_MFT:/ { mft = $2 }
            /LCN of Data Attribute for File_MFTMirr:/ { mir = $2 }
            /MFT Record Size:/ { rec = $2 }
            /Index Block Size:/ { idx = $2 }
            END { if (bps > 0) print bps, cs / bps, cc, mft, mir, rec, idx }')
    fi
    # $MFT: the printed record count, run count, first run (cluster, length)
    # and data bytes against `istat` of record 0 (ADR-0033). istat lists the
    # data clusters one by one and pads a run's end with 0s, so a run is a
    # block of consecutive clusters, trailing 0s join the last run, and the
    # records are the size over the record size.
    rec=$(awk '{ print $6 }' <<<"$ours")
    mft_ours=$(awk '
        /filesystem NTFS/ { on = 1; next }
        on && /^    MFT records / { n = $3 }
        on && /^    MFT runs / { runs = $3; first = $7; sub(/,$/, "", first); len = $8 }
        on && /^    MFT data bytes / { data = $4; valid = $6; sub(/\)$/, "", valid) }
        on && /^$/ { exit }
        END { if (n != "") print n, runs, first, len, data, valid }' <<<"$out")
    mft_theirs=$("$istat" -o "$start" "$img" 0 2>/dev/null | awk -v rec="$rec" '
        /^Type: \$DATA/ && !seen { seen = 1; on = 1
            for (i = 1; i <= NF; i++) { if ($i == "size:") size = $(i + 1); if ($i == "init_size:") init = $(i + 1) }
            next }
        on && /^Type:/ { on = 0 }
        on { for (i = 1; i <= NF; i++) t[++n] = $i + 0 }
        END {
            if (!seen || rec == "") exit
            while (n > 0 && t[n] == 0 && n > 1) { n--; pad++ }
            for (i = 1; i <= n; i++) {
                if (i == 1 || t[i] != t[i - 1] + 1) { runs++; if (runs == 1) first = t[i] }
                if (runs == 1) len++
            }
            print int(size / rec), runs, first, len + (runs == 1 ? pad : 0), size, init }')
    # Where the boot sector was read by ntfsinfo (fsstat refuses the encoded
    # cluster size), istat does not read it either: take $MFT's $DATA from
    # `ntfsinfo -i 0 -v` (data and initialised size, runlist rows in hex; a
    # row that continues the previous one joins its run). Needs gawk.
    mft_oracle=istat
    if [ "$oracle" = ntfsinfo ]; then
        mft_oracle=ntfsinfo
        mft_theirs=$("$ntfsinfo" -i 0 -v "$img" 2>/dev/null | awk -v rec="$rec" '
            /^Dumping attribute/ { on = ($0 ~ /\$DATA \(0x80\) from mft record 0 /) && !done; if (on) seen = 1; if (seen && !on) done = 1; next }
            on && /Data size:/ { size = $3 }
            on && /Initialized size:/ { init = $3 }
            on && $1 ~ /^0x/ && NF == 3 {
                vcn = strtonum($1); lcn = strtonum($2); len = strtonum($3)
                if (n > 0 && lcn == plcn + plen) { rl[n] += len } else { n++; rl[n] = len; first[n] = lcn }
                plcn = lcn; plen = len
            }
            END { if (seen && n > 0) print int(size / rec), n, first[1], rl[1], size, init }')
    fi
    if [ -n "$theirs" ] && [ "$ours" = "$theirs" ] && [ -n "$mft_ours" ] && [ "$mft_ours" = "$mft_theirs" ]; then
        echo "OK $name start $start ($oracle): $ours; MFT $mft_ours"
    elif [ -n "$theirs" ] && [ "$ours" = "$theirs" ]; then
        echo "FAIL $name start $start: boot sector equal, MFT [$mft_ours] $mft_oracle [$mft_theirs]" \
            "(records runs first-cluster first-run-clusters data valid)"
        status=1
    else
        echo "FAIL $name start $start: binary [$ours] $oracle [$theirs]" \
            "(bytes/sector sectors/cluster clusters mft mirror record index)"
        status=1
    fi
done
exit $status
