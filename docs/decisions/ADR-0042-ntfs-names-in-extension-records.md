# ADR-0042: Names, Sizes and Streams Held in Extension Records Are Listed With Their File

* **Status:** Accepted
* **Date:** 2026-12-25
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-25 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-25
* **Scope:** What the NTFS listing takes from a record's extension records,
  live and deleted. Replaces, for the listing, "no `$ATTRIBUTE_LIST` is
  followed" of `ADR-0034` and `ADR-0035`

---

## 1. Context

When a file's attributes do not fit its base record, some move to extension
records, and an `$ATTRIBUTE_LIST` in the base record names them. The listing
takes only what the base record holds. A large directory's index does this,
and its `$FILE_NAME` can be among what moves: then the directory has no name,
and every live and deleted name below it is printed as an orphan. On three
made volumes with some 6,000 to 8,000 files in one directory, 3,150 to 4,068
live files were.

`ADR-0040` already finds, in the pass that collects the claims, the extension
records of each freed base record, tied by the reference each one carries.

## 2. Decision

**A. One map of extension records, for live and freed files.** The pass over
`$MFT` keeps, for each extension record that holds a `$FILE_NAME`, a `$DATA`
or a `$REPARSE_POINT`, the base it names. Where the base is loaded, the tie is
judged by the two headers: both in use and the reference's sequence number
the base's, or both freed and the base's the one that freeing leaves
(`ADR-0040` Decision C). An extension record whose attributes cannot all be
walked is kept too, so that its base is not taken for whole. The bounds of
`ADR-0040` hold for both; every extension record that names a base counts
toward the bound for that base, tied or not, before any is read.

**B. A record is listed with its extension records.** Its names, streams and
sizes are those of the base record and of every record tied to it, wherever a
record is loaded: for its own lines and as a parent in a path.

**C. The list itself is not read.** A freed file's list may lie in clusters
used again, and the references say the same. What this cannot see is an
extension record that is gone.

**D. What may be missing is counted.** A live record with an
`$ATTRIBUTE_LIST` is no longer counted where the map is whole, as many
`$FILE_NAME`s are found as its link count states (one in the DOS namespace
is a link of its own), each of its extension records parses, and the size of
every stream found is known, with an unnamed one among them unless it is a
directory. A deleted record is counted as before, since a part of it may have
been used again. Where the map is not whole (a bound reached, `$MFT` not all
mapped), what it holds is listed and every record with a list stays counted;
with no usable `$Bitmap` there is no map, and the listing is that of the base
records alone.

**E. An extension record cannot take a line away.** One that does not parse,
or gives a second size for one stream, adds nothing: the base record's own
lines stay, and the record stays counted.

## 3. Alternatives

* **Read each live record's list.** It would prove completeness, but it is a
  second way to find what the map holds, and needs the list's clusters.
* **Take the name from the directory index.** Rejected here: no index is read
  (`ADR-0034`), and its stale rows name files that are gone.

## 4. Acceptance

1. On the volumes made for it, and on those of `ADR-0040`, every live line
   equals `fls`'s, but for the stale index rows `fls` prints for records
   `istat` calls not allocated; every deleted name and stream is judged by the
   generator's truth.
2. On NIST's 24 images and the 27 volumes only lines of records with an
   `$ATTRIBUTE_LIST`, and of names below them, change; each change is read. No
   recovered file changes. On the comparison set nothing does.
3. Unit tests hold each tie, a parent whose name lies in an extension record,
   both sides of each condition of D, and E; each fails when its rule is
   removed.
4. Every test and gate passes; the fuzz target reaches the new path.

---

## Appendix A: Acceptance (2026-12-25)

Measured on the release build of the tree this record is committed with,
against the build before it. The volumes were written through ntfs-3g and are
not in the repository.

1. Ten volumes made for this and the fourteen of `ADR-0040`, with clusters of
   4096 and 512 bytes. On ten of them the listing printed 44,359 live names as
   orphans, below folders whose names lie in extension records; it now prints
   none. `scripts/experiments/ntfs-list-check.py` finds every live line equal
   to `fls`'s on all 24. As worded, this condition is not met: beside the rows
   of records that are not allocated, `fls` prints ten names of one file on
   each of four volumes that are hard links removed since. `istat` does not
   give the record those names, and neither does the generator's truth.
   A deleted name that lay in an extension record is not found: ntfs-3g
   leaves such a record empty when it deletes the file (`KNOWN_ISSUES.md`).
2. The recovered files are the same on every volume and image: on NIST's 24
   images 680, on the 27 volumes of `ADR-0037` 1052, none of them wrong.
   The listing changes on one NIST image: the live file `/box/FILL.TXT` of
   `dfr-10`, whose name and size lie in extension records, had no line and was
   counted, and is now listed. On the 27 volumes it changes on four, by one
   live record each. The comparison set of 122 images gives the same report.
3. Each rule was removed in turn and a test failed each time.
4. The tests and gates pass. The fuzz input
   `ntfs_mft-names-in-extensions.seed` reaches the merging of a live and of a
   freed extension record.
