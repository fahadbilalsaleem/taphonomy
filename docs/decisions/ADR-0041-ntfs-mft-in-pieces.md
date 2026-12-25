# ADR-0041: An $MFT Mapped by More Than One Record Is Followed Through Its Own Pieces

* **Status:** Accepted (Appendix A, 2026-12-25)
* **Date:** 2026-12-25
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-25 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-25
* **Scope:** How `$MFT` is opened when its run list does not fit record 0.
  Replaces the refusal in `ADR-0033` for that case only

---

## 1. Context

`$MFT`'s own run list grows with its fragments. When it no longer fits
record 0, the rest is moved to other records, and record 0 gets an
`$ATTRIBUTE_LIST`. `ADR-0033` refuses such an `$MFT`, so nothing of the
volume is listed or recovered. A volume filled with small files between
others reaches this state: three made volumes of 64 MiB did.

The pieces are themselves records of `$MFT`. Linux's `ntfs` driver
(`fs/ntfs/inode.c`, `ntfs_read_inode_mount`, v6.8, GPL-2.0-or-later) wants
the first piece in record 0, then looks up each next piece from the cluster
where the last one ended, reading its record through the part mapped so far;
an `$MFT` that cannot be followed so is corrupt to it. ntfs-3g
(`libntfs-3g/volume.c`, `ntfs_mft_load`, GPL-2.0-or-later) does the same. Both
were read on 2026-12-25; no code is taken from them.

## 2. Decision

**A. The pieces are followed in order.** Record 0 holds the piece that
starts at cluster 0. The list's entries for the unnamed `$DATA` name the
record of each other piece. Each is read through the runs mapped so far; one
that lies outside them is not reached.

**B. A piece is believed on its own evidence.** Its record must be in use,
name record 0 with record 0's sequence number as its base, have the sequence
number the list gives, and hold an unnamed, non-resident `$DATA`, neither
compressed, encrypted nor sparse, that starts at the cluster where the last
one ended.

**C. A map that breaks off is used as far as it goes, and says so.** Where a
piece fails A or B, the records mapped until then are listed. The rest are
the end of `$MFT`, since the pieces are in order: the listing stops there, as
at a bound, and counts them as not visited. Without this, one bad record would
hide every file of the volume. A deleted file's rival may lie in the part not
mapped, so while any of it is missing no stream with clusters of its own is
assessed; values inside their records are recovered.

**D. The list is bounded.** One of more than 256 KiB, the most the attribute
holds (ntfs-3g's `layout.h`), is not followed, and at most 4096 runs are held
in all (`MftLimits`). A list that cannot be read or parsed is a map that
breaks off after record 0's piece (C).

**E. Every check of `ADR-0033` stays for record 0's piece,** and refuses the
volume as before: the first run at the boot sector's cluster, the allocation,
the record count, no two runs on the same clusters. A later piece that
overlaps the runs held, passes the allocation or exceeds the bound on runs is
not used, and the map breaks off before it (C).

## 3. Alternatives

* **Keep the refusal.** Rejected: the volumes it drops are the full and
  fragmented ones.
* **Use record 0's piece alone and say so.** Rejected as the whole answer:
  the rest can be followed. It is what is left where it cannot (C).
* **Search the volume for `FILE` records that name record 0.** Deferred: it
  helps only where the list is damaged.
* **Use `$MFTMirr`.** Not here: it copies the first four records only. An
  `$MFT` with a damaged record 0 is another case and stays refused.

## 4. Acceptance

1. The three made volumes with such an `$MFT`: the live listing equals
   `fls`'s, every deleted file written is judged by the generator's truth,
   and each wrong one is explained by a record used again.
2. On every other NTFS volume and image, and on the comparison set, no output
   changes.
3. Unit tests hold each condition of B, a piece outside the part mapped, a
   list that loops, a list past the bound, and C's refusal; each fails when
   its rule is removed.
4. Every test and gate passes and the fuzz target reaches the new path.

---

## Appendix A: Acceptance (2026-12-25)

Measured on the release build of the tree this record is committed with, on
top of `ADR-0040`; each written file is judged by
`scripts/experiments/ntfs-recover-check.py`. The three volumes, of clusters
of 4096 bytes, are not in the repository.

1. All three were refused whole before. Each map is now held in two records
   and is whole: 12178, 12169 and 12178 records. The first volume gives 1356
   deleted files and the second 5619, none of them wrong. The third gives 352
   right and 916 wrong: those hold the bytes of two later files that no
   record names any more (`KNOWN_ISSUES.md`).
   The live listing equals `fls`'s in the names and sizes of all records but
   one, one and three, whose names lie in extension records. The paths do
   not: one of those records is the directory that holds nearly every file,
   and the listing follows no file's `$ATTRIBUTE_LIST`. That part of the
   condition is not met here and is a decision of its own.
2. NIST's 24 images give the same 680 files, the 27 volumes of `ADR-0037` the
   same 1052, and the comparison set of 122 images the same report.
3. Each condition was removed in turn and a test failed each time, but for
   one: that the list is read only when clusters are missing saves a read and
   changes no output.
4. The tests and gates pass. The fuzz input `ntfs_mft-mft-in-pieces.seed`
   reaches the following of a further piece.
