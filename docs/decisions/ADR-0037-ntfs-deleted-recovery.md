# ADR-0037: A Deleted NTFS File Is Recovered Where Its Clusters Are Free and No Later Deleted File Claims Them

* **Status:** Accepted (Appendix A, 2026-12-25)
* **Date:** 2026-12-24
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-24 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-08
* **Scope:** Which deleted NTFS files and streams are recovered, what bytes
  they are given, their level, and what the report and the coverage say
* **Related:** `ADR-0015`; `ADR-0019` section 4; `ADR-0022` Decisions A, B
  and K; `ADR-0033` to `ADR-0035`

---

## 1. Context

`ADR-0035` lists an NTFS volume's deleted files and reads no content.
Freeing a record leaves its attributes, so a small file's bytes are still
inside its record and a larger one's run list still names every cluster it
held, fragmented or not. What the record cannot say is whether something
has been written to those clusters since. Two sources can:

* `$Bitmap` (record 6) marks every cluster a live file holds.
* Another freed record can name the same cluster. Whichever of the two
  files held it last wrote what is there now.

Each record holds the time it was last changed (`$STANDARD_INFORMATION`)
and, on a volume Windows wrote, the `$LogFile` sequence number of its last
logged change. ntfs-3g leaves that number 0.

## 2. Decision

* **A. What is decided.** Every deleted base record's unnamed `$DATA` and
  each of its named streams, one decision for each. A stream claims its own
  clusters with its record's times, so a rival met by one stream of a file
  does not refuse the others.
* **B. Recovered.** A resident value is recovered from its record. A
  non-resident stream is recovered if its run list decodes, every cluster it
  names is free in `$Bitmap`, and Decision C gives it every cluster another
  freed record also names. Anything else is refused, with the reason. With
  `--recover`, a stream is also refused if clusters are read for it and every
  byte of them up to the valid length is zero (`ADR-0022` Decision G, before
  any file is opened): a drive that has trimmed freed clusters returns zeros
  for them. Zeros the file states itself, a hole or what lies past the valid
  length, do not refuse it. Without `--recover` nothing is read, and a stream
  that passes the rest is reported as recoverable.
* **C. Two deleted files on one cluster.** The one whose record changed
  last holds it: its change time must be strictly later than every rival's,
  and where both carry a log sequence number that must be larger too. A file
  written later cannot have a record that changed earlier, since its record
  changed when it took the cluster and the older file's record had by then
  been freed; the sequence number does not depend on the clock. Equal,
  absent or disagreeing evidence refuses the file. Runs of a freed extension
  record, and a live file's run over a cluster `$Bitmap` calls free, are
  rivals with no time: they refuse every file they meet. A freed record or
  run list that cannot be read may hide a rival; what could be read of it is
  kept, and the report counts such records.
* **D. `$Bitmap`.** Record 6's unnamed `$DATA`, read through its runs a
  piece at a time. If it cannot be used, no non-resident stream is decided
  and each is counted as not assessed.
* **E. Bytes.** Exactly the data size: the clusters in order, zeros for a
  hole and for everything past the valid length, nothing of the slack.
* **F. Not assessed.** A non-resident stream that is compressed, any stream
  that is encrypted, a record with an `$ATTRIBUTE_LIST`, and what a bound left
  out. Each is counted, one for one, in place of `ADR-0034` Decision F's
  "deleted not assessed" for each volume. One gap for each volume stays, for
  the records used again: they leave no trace, so an NTFS volume is still
  never `complete`. Also not assessed is an unnamed non-resident stream that
  is not all stored, by a hole or a valid length short of its data size, in a
  record that holds a `$REPARSE_POINT`: Windows' system compression,
  deduplication and files kept online leave that shape, and the content is
  held elsewhere.
* **G. Level and files.** `UNVERIFIED` (`ADR-0022` Decision A): the extent is
  read, not inferred. With `--output` a file is written as
  `p<partition>-r<record>-s<sequence>-a<attribute>.bin`; no byte of the
  evidence reaches the path.
* **H. Bounds.** The claims kept, the bytes of `$Bitmap` examined and read
  and the bytes written for holes are bounded for one volume by named
  constants the project chose. The bytes written for holes are bounded by the
  image's length and 1 GiB, so a small image cannot fill the destination.

## 3. Alternatives

Measured on 2026-12-24 with an independent reader, before any of this was
built, on NIST's 24 images and 27 volumes made with ntfs-3g:

* **The bitmap alone.** Rejected: it gives files whose clusters another
  deleted file overwrote.
* **Refuse every shared cluster**, as `ADR-0026` does for FAT32. Rejected: a
  FAT entry's run is inferred, an NTFS record's is read; it refuses files
  whose content is right and prevents no wrong one Decision C lets through.
* **The change time alone.** Rejected: a clock set back orders two files
  wrongly, and where the sequence number exists it costs nothing to ask.
* **Decompress now; follow `$ATTRIBUTE_LIST` now.** Deferred: each is a
  parser of its own. They are the next stages.

## 4. Implementation

One new module, `src/ntfs_recovery.rs`. The order rule is
`exfat_claims::decide`, unchanged, called with each stream as a claimant that
carries its record's key; the files are written by
`extraction::ArtifactWriter`.

## 5. Acceptance

1. NIST's 24 images: every file written is judged by its block tags, and the
   27 volumes' by the generator's digests. The only wrong file is the one
   section 6 names.
2. `scripts/experiments/report-diff.sh` over the 106 images of the
   comparison set and the sixteen cards of `ADR-0030`: no image changes.
3. Every test and gate passes, the fuzz target reaches the new module, and
   each refusal is shown to be needed by removing it.

## 6. Limits

A record with a `$REPARSE_POINT` whose unnamed stream is not all stored is
not assessed even where the hole, or the unwritten end, is the file's own.

A file overwritten by a later one whose own record has since been used
again: the cluster is free, no record names the later file, and nothing in
the `$MFT` shows it. NIST's `dfr-08` holds one (`Atlas.txt`, which holds
`Mimosa.txt`'s block). `$LogFile` may still tell and is not read. This is
why the level is `UNVERIFIED`.

A file whose clusters were all written with zeros is refused with the trimmed
ones: nothing tells them apart. A file of which only some clusters were
trimmed is recovered with zeros in their place.

Where the log sequence number is 0, as ntfs-3g leaves it, the change time
decides alone, and a clock set back between two files can give the older one
the later one's clusters. A freed record that cannot be read may have named a
cluster another file is given; the report counts those records.

---

## Appendix A: acceptance (2026-12-25)

The decision was implemented in one stage, in the same commit as this
appendix. Section 5's items were checked on 2026-12-24 and 2026-12-25 by the
planning session, under the decision-making the author delegated on
2026-11-13 and restated on 2026-12-08, with the release build of the change
(sha256
`913dc058818b153bce4e0cbaab7f3ad639aa2aced3a4d8f98b9049e86266ed84`)
against `ADR-0036`'s (sha256
`a4b61f7b3abcaf0958cc1f73fbddf585b00aae570bd1cbcf37f5450f4c617df2`), and
with The Sleuth Kit 4.12.1. With this appendix the decision is accepted.

**Item 1.** `scripts/experiments/ntfs-recover-check.py`:

* NIST's 24 images (each image's SHA-256 checked against its record first):
  677 files written, each equal to what `icat` reads for the same record and
  attribute.
* The 27 volumes, whose generator is not in this repository: 1046 files
  written, each unnamed stream with the size and digest of a deleted file in
  the generator's truth and each named one equal to `icat`'s; none is wrong,
  and 2511 deleted files are not written.

`icat` reads the clusters a record names and cannot tell whose bytes they
are, so NIST's files were also judged by the tag NIST wrote in every
512-byte block, which names the file and numbers the block. In 657 every
block names the file and is in its place. Of the other 20:

* five carry no tag: two symbolic links, empty, two shortcuts and one of the
  recycle bin's own information files;
* twelve, on `dfr-04`, have names with letters outside ASCII and NIST's
  English name in every block, each in its place;
* two hold the blocks of the name they stand for: a file in the recycle bin
  and a hard link;
* one is wrong: `Atlas.txt` on `dfr-08`, the file section 6 names.

An independent reader, written apart from this code and not in this
repository, was compared with it stream by stream on all 51 images. Every
stream the program recovers, the reader recovers with the same bytes. The
reader recovers nine more, each compressed or in a record with an
`$ATTRIBUTE_LIST`, which Decision F leaves not assessed.

**Item 2.** `scripts/experiments/report-diff.sh`: no image of the 106
differs, and none of the sixteen cards.

**Item 3.** Formatting, lints, documentation and every test pass, and the
fuzz crate builds; its `ntfs_mft` target decides and reads the deleted
streams of its input. Each refusal was removed in turn and a unit test
failed.

**Added in review.** Decision B's refusal of clusters that hold only zeros
was added on 2026-12-24, before acceptance: a drive that had trimmed the
freed clusters gave back a file of zeros as recovered. No image of item 1
holds such a file, so the rule is held by unit tests, and it changed none of
item 1's counts.

**Not measured:** a volume whose files Windows deleted, other than NIST's;
an image of a drive that trims; content behind a real `$REPARSE_POINT` of
Windows' system compression, deduplication or a file kept online (held by
unit tests on built records); a volume where a freed record that cannot be
read hides a rival.

## Appendix B: what a damaged run list still names (2026-12-25)

Decision C says that of a run list that cannot be read, what could be read is
kept. The code kept the record's other streams and dropped the list whole,
and an attribute that was refused hid every one after it. The runs before the
fault are now claims, with the record's own keys, and so are those of every
attribute whose length can be followed: past a refused one, and of a refused
one where its header still points at a run list. The record is still counted
as not all read. The listing and the recovery of the record's own streams
stay as strict as they were.
Decided by the planning session under the decision-making the author
delegated on 2026-11-13 and restated on 2026-12-25.

**Measured** on a made volume of 512-byte clusters with one bit flipped in
about 1 of 50 records, with scripts that are not in the repository: in one
copy a single bit in the run list of one deleted file of 237 runs had 110
older files recovered with that file's bytes. With this change none is. 38
more files are refused: those that lost clusters to it, and some that did
not, because a length or a start read from a damaged list can be wrong. A
refused file is named in the report; a wrong one is not known to be wrong.

**Corrected the same day.** This holds for the list of a file that is
deleted. One of a live file that does not decode claims nothing, as before:
its clusters are in `$Bitmap`, and what the list names among the free ones is
more likely the damage. On that volume one bit in the list of `$LogFile` had
948 of 3477 files refused. Its record is still counted.

**What this does not reach:** a record that is lost whole. On another copy
of that volume 93 files hold the bytes of a later file whose record was
overwritten. The report says that not every claim was read.
