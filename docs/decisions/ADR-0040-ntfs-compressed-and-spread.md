# ADR-0040: A Deleted NTFS File That Is Compressed, or Spread over Several Records, Is Recovered

* **Status:** Accepted (Appendix A, 2026-12-25)
* **Date:** 2026-12-24
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-24 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-08
* **Scope:** Two kinds of deleted NTFS stream `ADR-0037` leaves not
  assessed, and why the others stay so
* **Related:** `ADR-0035` Decision C; amends `ADR-0037` Decisions B, C, F and G

---

## 1. Context

`ADR-0037` Decision F leaves four kinds of deleted stream not assessed:
compressed, encrypted, held in a record with an `$ATTRIBUTE_LIST`, and not
all stored in a record with a `$REPARSE_POINT`.

NTFS compresses a stream in units of 16 clusters. A unit whose 16 clusters
are all allocated is stored as it is, one with none is zeros, and one with
some, at its start, holds LZNT1 data ([MS-XCA] v20240423, section 2.5).

A run list too long for one record is cut into extents, each an attribute of
its own in an extension record, whose header names the base record and its
sequence number. On a volume ntfs-3g wrote, deleting such a file freed every
record, left the extents in them, and cut the last entry off the list
itself. The list cannot be relied on after a deletion; the extents can be
put in order without it, by their first cluster numbers.

## 2. Decision

* **A. Compressed.** A stream whose flags give method 1, in units of 16
  clusters, on a volume of clusters of at most 4096 bytes, is decided as any
  other (`ADR-0037` Decisions B and C). Its content is made unit by unit as
  section 1 says; past the valid length it is zeros. Any other method, unit or
  cluster size stays not assessed.
* **B. A unit that does not decompress refuses the stream.** Every chunk
  must have its signature, end inside the unit, refer only to bytes of its
  own, and give 4096 bytes unless the valid length ends in it. The clusters
  were free and unclaimed and still hold something else. With `--recover`
  every unit is tried before any file is opened, in the pass that refuses a
  stream of zeros only (`ADR-0037` Decision B), so no partial file is made.
  Without it such a stream is reported as recoverable, its content not read. A
  unit with a cluster after a hole is no unit NTFS writes: its run list alone
  refuses the stream, with `--recover` or without.
* **C. Spread over records.** Where the base record has an
  `$ATTRIBUTE_LIST`, a stream's extents are those of its name in the base
  record and in every extension record that is not in use and names this base
  record with the sequence number it had before it was freed (`ADR-0035`
  Decision C). In order of their first clusters they must start at 0, follow
  one another without a gap or an overlap, and end where the first one's
  allocated size ends. Anything else refuses the stream: an extent is missing.
  The list itself is not read. A base record with more than 8192 extension
  records, a bound of the project's own, is not assessed.
* **D. Their claims.** The runs of an extension record that Decision C ties
  to a freed base record are claims with that record's change time and
  sequence number, no longer with none. Every extent's claims must hold.
* **E. Names of files.** As `ADR-0037` Decision G; where the first extent is
  in an extension record, `-x<record>` follows the sequence number, since an
  attribute's number is unique only within its record.
* **F. Still not assessed.** An encrypted stream: its key is not in the
  volume in a form that can be used. A stream held elsewhere behind a
  `$REPARSE_POINT` (Windows' system compression, deduplication, files kept
  online): only Windows writes one, and no volume with a known truth was
  available to prove a decoder on. Its named streams are recovered as they
  are stored. A record with an `$ATTRIBUTE_LIST` and no `$DATA` left in any
  record. Each is counted as before.

## 3. Alternatives

* **Follow the list.** Rejected: section 1. It would be a second parser that
  refuses files whose extents are all present.
* **Accept a chunk that gives less than 4096 bytes anywhere.** Rejected: the
  writers seen fill every chunk but the last, and the check is what tells a
  unit that was overwritten.
* **Write what decompressed up to the bad unit.** Rejected: a partial file
  that looks whole.

## 4. Implementation

The decoder is one new module, `src/ntfs_lznt1.rs`, of pure functions over
byte slices. The rest is in `src/ntfs_recovery.rs`. No dependency is added.

## 5. Acceptance

1. The worked example of [MS-XCA] section 3.3 decompresses to its text.
2. NIST's 24 images: every file written before is written with the same
   bytes, and each file newly written equals The Sleuth Kit's `icat`.
3. Volumes made with ntfs-3g by a generator written apart from the code, with
   compressed files and files in many records, some overwritten: no written
   file is wrong against the generator's truth, and each one not written has
   its reason.
4. The 27 volumes and 24 images of `ADR-0037` give no wrong file they did not
   give before; the 106 images of the comparison set and the sixteen cards
   do not change.
5. Every test and gate passes, the fuzz target reaches both, and each refusal
   is shown to be needed by removing it.

## 6. Limits

A name that was in an extension record is not listed.

A unit of a compressed file that was overwritten by another compressed unit
of the same shape decompresses, and nothing here can tell.

ntfs-3g made the volumes with files in many records; how Windows leaves the
extents of one it deletes was not measured.

---

## Appendix A: Acceptance (2026-12-25)

Measured on the release build of the tree this record is committed with,
each written file judged by `scripts/experiments/ntfs-recover-check.py`.

1. The worked example decompresses to its text (`src/ntfs_lznt1.rs`).
2. NIST's 24 images: 680 files are written, each equal to `icat`'s, against
   677 before. The three new ones are `dfr-11-compress`'s compressed files.
   No file written before changed.
3. Fourteen volumes a generator wrote through ntfs-3g, with clusters of 4096
   and 512 bytes, not in the repository. Eleven are read: every compressed
   file that is written is right, among them 3477 on one volume, and so is
   each of the two files spread over records. As worded, this condition is
   not met: 294 written files are wrong. They all lie on
   one volume, are neither compressed nor spread, and are written the same by
   the build before this change: later files took their clusters, and no
   record names those any more (`KNOWN_ISSUES.md`). The other three volumes
   are refused whole, before and after, because the `$MFT` itself has an
   `$ATTRIBUTE_LIST`.
4. The 27 volumes of `ADR-0037`: 1052 files are written and all are right,
   against 1046 before; none written before changed. The 106 images and the
   sixteen cards give the same report as before.
5. Each refusal and each bound was removed in turn, and a test failed each
   time.

Files spread over records are thin evidence: one on each of four volumes, two
of the fourteen and two of the 27.

The review of the code added two things to this record. The runs that the
streams of one deleted record join are bounded by the bound on claims; past
it a stream is not assessed. And a limit: a named stream deleted while its
file lived on, whose run list lay in an extension record, carries the file's
later change time, so where another file took its clusters in between and was
deleted before the first, the stream is recovered with that file's bytes.
