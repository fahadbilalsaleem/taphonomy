# ADR-0034: An NTFS Volume's Live Files Are Listed from Its MFT Records, and Its Deleted Ones Stay a Gap

* **Status:** Accepted (Appendix A, 2026-12-23)
* **Date:** 2026-12-23
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-23 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-08
* **Scope:** Which records of a read `$MFT` are listed as live files,
  directories and streams, how their paths are built, and what the report
  and the coverage say of the rest
* **Related:** `ADR-0016` Decision E; `ADR-0032` Decision D; `ADR-0033`
  Decisions E and F; `RESEARCH_LOG.md` 2026-12-23

---

## 1. Context

`ADR-0033` reads and checks every record of an NTFS volume's `$MFT` and
lists nothing. A record in use holds the file's names, each with a
reference to its parent directory's record and that record's sequence
number, and its data streams. Two sources can give a path: the directory
indexes, which The Sleuth Kit's `fls` walks, and the parent references.
The second needs no index reader, reaches a file whose directory index is
damaged, and is what a deleted record, which no index lists, will need.

Three facts shape the decision:

* A deleted file's record can be used again, so the records not in use do
  not count the files lost. NIST's document lists 780 deleted files on
  `dfr-10`, and 260 records that are not in use name one. A volume whose
  every such record was used again would hold none, and a gap counted per
  unassessed record would read zero there.
* A record whose attributes do not fit names the others in an
  `$ATTRIBUTE_LIST`. A large directory can need one, so refusing such a record
  outright would leave every file under it without a path.
* A file can hold named data streams beside its content. A listing that
  leaves them out leaves out data a file can hide.

## 2. Decision

* **A. What is listed.** Each in-use base record's names and each of its
  named `$DATA` streams. A name in the DOS namespace is listed only when the
  record has no other; the same name under the same parent is listed once; a
  hard link gives one line for each parent. The size is the unnamed
  `$DATA`'s, never the copy in `$FILE_NAME`; a directory that holds an
  unnamed `$DATA` shows its size too. A record with no name still has its
  named streams listed, under its number. The root's own name is not listed.
* **B. Paths.** From parent references, by reading each parent's record
  until the root (record 5). A parent must be an in-use directory whose
  sequence number equals the reference's; a reference of 0 is not a
  wildcard. A parent's name is taken by namespace: Win32 and DOS, Win32,
  POSIX, DOS. A path deeper than `ADR-0016` Decision E's bound is not built.
* **C. Orphans.** A record whose path cannot be built is listed under its
  own name with the reason, and never under a path. That is not a gap: the
  file is listed and its place is not known. If record 5 cannot be used, the
  rest is listed as orphans and record 5 is counted under D.
* **D. Records not listed.** One gap, `NTFS records not listed`, counts each
  record that was refused, that the evidence would not give, that has an
  `$ATTRIBUTE_LIST`, or that a bound left unvisited, and a root that cannot
  be used; the volume's own line gives each its number, and each record a
  bound did not cut off has a line naming it and the reason. An
  `$ATTRIBUTE_LIST` is not followed: what the base record holds is listed
  and serves as a parent, and the record is counted, because names, streams
  or its size may lie elsewhere.
* **E. Bounds.** The records visited, the parent records read for one
  volume and the depth of a path are bounded by named constants the project
  chose. Reaching either of the first two ends the listing and says so.
* **F. Deleted files.** Not assessed. Every volume listed counts one gap,
  `NTFS deleted not assessed`, whatever its records hold, so `ADR-0032`
  Decision D still stands: no run with an NTFS volume reports `coverage
  complete`. The volume is counted as analysed and no longer under
  `filesystems not analysed`, which replaces `ADR-0033` Decision F's count;
  a run whose only volume is NTFS reports `coverage incomplete` and exits 0
  where it reported `none` and exited 3. The stage that assesses deleted
  records replaces this gap.
* **G. Version.** Listing is not recovery: a patch.

## 3. Alternatives

* **A gap for each record not in use.** Rejected: it would read zero, and
  the run complete, on a volume whose deleted records were all used again.
* **Walk the directory indexes.** Deferred: a second structure to parse,
  which gives no path for a deleted record.
* **Keep every directory in memory and read the `$MFT` twice.** Rejected: a
  table to bound, up to hundreds of megabytes on a hostile image, for a
  cost the parent reads do not show on any image measured.
* **Refuse a record with an `$ATTRIBUTE_LIST`.** Rejected: it orphans a
  large directory's files.
* **Print timestamps.** Not adopted here: no listing of this project prints
  one and this stage decides nothing by them.

## 4. Implementation

One module, `src/ntfs_list.rs`, called by the NTFS arm in `analysis.rs`
after `$MFT` is read; two counts; the `ntfs_mft` fuzz target calls it with
small bounds. `scripts/experiments/ntfs-list-check.py` compares the listing
with The Sleuth Kit's `fls`.

## 5. Acceptance

1. `scripts/experiments/ntfs-list-check.py` on NIST's 24 NTFS images:
   record, kind, size and path of every file, directory and stream equal
   `fls`'s, except records The Sleuth Kit shows only by their index rows and
   records counted for an `$ATTRIBUTE_LIST`; the script is shown able to fail.
2. Every one of the 24 reports `coverage incomplete`, `dfr-15`, `dfr-16` and
   `dfr-17` included.
3. `scripts/experiments/report-diff.sh` over the 106 images of the
   comparison set and the sixteen cards of `ADR-0030`: no image changes.
4. Every test and gate passes, and the fuzz crate builds.

---

## Appendix A: acceptance (2026-12-23)

The decision was implemented in one stage, in the same commit as this
appendix. Section 5's items were checked on 2026-12-23 by the planning
session, under the decision-making the author delegated on 2026-11-13
and restated on 2026-12-08, with the release build of the change (sha256
`cef4204d01ba81432da56895c70f1b1cf1424fa75ca70ce86c9ed98e325a87d3`)
against the release build of `2c28c0d`'s source (sha256
`debb1e67f3a30cfb7eac2ddca311a30b9221d3cff93db69fe81ceeb58afa159d`).
With this appendix the decision is accepted.

**Item 1.** `scripts/experiments/ntfs-list-check.py` on NIST's 24 NTFS
images (each image's SHA-256 checked against its record first): OK on all
24. The expected differences it prints are records 9, 24, 25 and 26 on
each, which hold no unnamed `$DATA` and which `fls` shows only by their
index rows, and record 847 on `dfr-10`, counted for its
`$ATTRIBUTE_LIST`. With one size of `fls`'s output altered, or one row
removed, the script reports the volume as failing and exits 1.

**Item 2.** All 24 report `coverage incomplete` and exit 0.

**Item 3.** `scripts/experiments/report-diff.sh` over the 106 images of
the comparison set: no image differs. Over the sixteen cards of
`ADR-0030`: no image differs.

**Item 4.** Formatting, lints, documentation and every test pass, and
the fuzz crate builds.

**Beyond the items.** The script also reports OK on 27 volumes on which
files were written, linked, renamed and deleted through ntfs-3g, whose
generator is not in this repository. Against the generator's own record of
the live files, every path, size and stream is equal except those of four
records, each counted for its `$ATTRIBUTE_LIST`.

**Not measured:** a live orphan, a loop and a stale parent sequence on a
real volume, and a volume past either listing bound (held by unit tests on
built records); an NTFS volume in a GPT partition.
