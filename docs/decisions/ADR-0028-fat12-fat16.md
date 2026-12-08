# ADR-0028: FAT12 and FAT16 Volumes Are Read and Their Deleted Files Assessed as FAT32's Are

* **Status:** Accepted (Appendix A, 2026-12-09)
* **Date:** 2026-12-08
* **Decision owners:** Taphonomy project; decided by the planning session
  under the decision-making the author delegated on 2026-11-13 and
  restated on 2026-12-08
* **Scope:** Reading FAT12 and FAT16 volumes, in an MBR or GPT partition
  or at sector 0, listing their directories, and assessing and recovering
  their deleted files
* **Related:** `ADR-0002`; `ADR-0006`; `ADR-0010`; `ADR-0016`; `ADR-0017`;
  `ADR-0024`; `ADR-0026`; `ADR-0027`; EXP-0008

---

## 1. Context

Taphonomy identifies FAT12 and FAT16 by cluster count (`src/fat.rs:217`)
and analyses only FAT32 and exFAT: every other identified volume is
counted as `filesystems not analysed` (`src/analysis.rs:1438`). FAT12 and
FAT16 are what small cards, floppy images and older devices carry; the
author's first target is the FAT family and exFAT complete (tracker row
F1). `EXP-0008` Appendix A found that ten of the eleven deleted files
Taphonomy did not reach on CFReDS' three FAT images lie on their FAT12
and FAT16 partitions.

The FAT32 code assumes FAT32 in 24 places, listed with line numbers in
the research of 2026-12-07 (`~/taphonomy-work/audit/f1/FINDINGS.md`
section 2.2, at `fe59097`). Everything above the FAT and the root
directory is shared: the 32-byte entry, long names, deletion marks,
deleted-directory tests, the contiguity rule and the shared-run rule of
`ADR-0026`, which takes `(first, last, owner)` triples and reads no
evidence.

## 2. Sources

* Microsoft, *FAT32 File System Specification*, version 1.03, 2000
  (`fatgen103`): "FAT Type Determination", "FAT Data Structure", "FAT
  Directory Structure" and the BPB tables. Saved with its digest in the
  research.
* Linux `fs/fat/` (`fatent.c`, `inode.c`), GPL-2.0-only; dosfstools
  (`boot.c`, `fat.c`, `check.c`), GPL-3.0-or-later; The Sleuth Kit
  (`fatfs.cpp`, `fatfs_meta.cpp`, `fatxxfs.cpp`), CPL-1.0. Read for
  behaviour; no code is taken.
* Evidence: the six FAT12/16 partitions of CFReDS `dfr-01`, `dfr-02` and
  `dfr-11` (one FAT12, five FAT16; `dfr-11` partition 1 has 4,080
  clusters, inside the specification's warning zone at the boundary);
  volumes made by `mkfs.vfat` 4.2 and mtools 4.0.43.

## 3. Decisions

* **A. Type.** The type is decided by cluster count alone, as the
  specification states and The Sleuth Kit does: fewer than 4,085 clusters
  is FAT12, fewer than 65,525 FAT16. A volume within 16 clusters of a
  boundary is read by the count like any other; no tool or document read
  gives a better rule, and Linux and dosfstools use the same boundaries.
* **B. Malformed FAT12/16 boot sectors are not analysed.** A volume typed
  FAT12 or FAT16 whose `BPB_RootEntCnt` is 0 or whose `BPB_FATSz16` is 0
  is refused as a boot sector that does not parse, as Linux and
  dosfstools refuse it. Today a FAT12 volume made by `mkfs.vfat` with
  `BPB_RootEntCnt` set to 0 is reported as FAT16 (observed 2026-12-07;
  the likely cause, a count that takes the missing root region as data,
  is inferred); this decision makes it a refusal instead. A
  `BPB_RootEntCnt` that does not fill whole sectors is accepted, and the
  region is rounded up as the specification's `RootDirSectors` formula
  does. The FAT must hold an entry for every
  cluster: 1.5, 2 or 4 bytes per entry by type, as `src/fat32.rs:349`
  checks for FAT32.
* **C. FAT entries.** An entry is read at `N + N/2` (FAT12), `N * 2`
  (FAT16) or `N * 4` (FAT32) bytes, a FAT12 entry from the two bytes
  there, shifted right four bits for an odd `N` and masked to 12 bits. A
  FAT12 entry may span two sectors; it is read as two bytes wherever they
  lie. End of chain is `>= 0xFF8`, `>= 0xFFF8` or `>= 0x0FFFFFF8`; bad is
  `0xFF7`, `0xFFF7` or `0x0FFFFFF7`. A link above the last cluster and
  below the bad mark is the existing out-of-range error, which ends the
  walk and is reported, not The Sleuth Kit's reset of such a value to
  free, which would let a damaged FAT make allocated clusters look free.
* **D. Which FAT.** FAT12 and FAT16 have no `BPB_ExtFlags`; every FAT is
  meant to be a copy. FAT 0 is read, as it is on FAT32 with mirroring on.
  Copies that disagree are not detected; that stays a known limitation,
  as it is for FAT32.
* **E. The fixed root region.** The root directory of FAT12 and FAT16 is
  the `RootDirSectors` sectors after the last FAT
  (`BPB_RsvdSecCnt + BPB_NumFATs * BPB_FATSz16`), read in full. Its
  listing ends at the first entry whose first byte is 0x00 or after
  `BPB_RootEntCnt` entries; non-zero bytes after the end are reported as
  residue, as a FAT32 cluster's are. It has no chain, no `.` and no `..`,
  and the region's end is not an error.
* **F. Where an entry was found.** An entry's location becomes a type with
  two forms, a cluster and slot, or the root region and slot, in place of
  `Entry::cluster: u32` and `fat_claims::Rival::cluster: u32`. A sentinel
  cluster number (The Sleuth Kit uses 1) is not used: a location that
  cannot be confused with a cluster is the type's job. The report prints
  a root-region entry as `root s<slot>` where a cluster's is
  `c<cluster> s<slot>`, and a recovered file from it is named
  `p<partition>-root-s<slot>-first-<cluster>.bin`. Every FAT32 line and
  file name stays byte for byte as it is. This changes the library API
  (`Entry`, `Rival`, the events that carry them).
* **G. `DIR_FstClusHI`.** The specification says the high word is always
  0 on FAT12 and FAT16. Linux and dosfstools ignore it there; The Sleuth
  Kit uses it. A FAT12/16 entry's first cluster is `DIR_FstClusLO` alone.
  A live entry whose high word is not 0 is listed with an observation
  naming it. A deleted entry whose high word is not 0 is refused,
  naming the field: which cluster its data began at cannot be told, and
  `ADR-0010`'s first-cluster test is the whole of the evidence for a
  deleted file. On the six CFReDS FAT12/16 partitions no entry, live or
  deleted, in the root or any subdirectory, has a non-zero high word
  (read 2026-12-08 by a reader written for the purpose and by The Sleuth
  Kit's `fls`, which agree on every entry), so the rule changes nothing
  measured and guards only the unmeasured case.
* **H. Recovery.** A deleted FAT12/16 file is assessed by `ADR-0010`'s
  contiguity rule and refused when its implied run crosses an allocated
  cluster, as on FAT32. The Sleuth Kit instead skips allocated clusters
  until the size is covered. On CFReDS that recovers two deleted FAT16
  files right that this rule refuses: the two of `dfr-02`'s FAT16
  partitions, each in two fragments around a live file, as `EXP-0008`
  found for the same image's FAT32 partition. Two files built to that one
  pattern do not show the skipping rule right in general; it guesses
  where every fragment after the first lies. Scored on `EXP-0013`'s 400
  cards (2026-12-08, FAT32, both writers, 4,504 deleted files), The
  Sleuth Kit's rule recovers 3,752 right and 744 wrong; this rule, with
  `ADR-0026`'s, 3,120 right, 128 wrong and 1,256 refused. The two never
  judge a file this rule recovers differently: every difference is a
  file this rule refuses, and there skipping is right 632 times and
  wrong 616. Skipping is a coin toss exactly where this rule refuses, so
  the rule stands (`EXP-0014`). `ADR-0026`'s shared-run rule applies
  unchanged, a root-region entry being an owner like any other. A
  recovered file is `RECONSTRUCTED`, as FAT32's is.
* **I. Sector 0.** A FAT12/16 boot record at sector 0 is read through
  `ADR-0024` Decision B like a FAT32 one. `ADR-0027` is unchanged.
* **J. Version.** Reading a new filesystem is a new capability: the
  release that carries it is 0.4.0.

## 4. Alternatives

* **The structure rule for type** (Linux and dosfstools: `FATSz16 == 0`
  means FAT32). It agrees with the count on every volume measured and
  disagrees only on a malformed one, which Decision B refuses either way.
  The specification calls the count "the one and only way". Not adopted.
* **Skipping allocated clusters** (The Sleuth Kit). Rejected in Decision H.
* **Reading the FAT copy that looks most plausible.** A choice between
  disagreeing copies is a guess about which write was the last;
  dosfstools makes it from `FAT[0]` only. Not adopted; Decision D keeps
  FAT 0 and states the limitation.
* **A sentinel cluster for the root region.** Rejected in Decision F.

## 5. Implementation, in stages

1. **No output change.** The location type of Decision F and FAT reads by
   width (Decision C), with FAT32 the only type analysed. Proved by
   `scripts/experiments/report-diff.sh` over the 106-image set: no image
   differs.
2. **Reading.** Decisions A, B, D, E and G for listing: FAT12/16 volumes
   are analysed and listed, live and deleted entries reported, no file
   assessed. The width comes from `FatWidth::of` alone. A 12-bit entry is
   read as two bytes, so the FAT-size check must hold the byte after the
   last entry inside the declared FAT. New fixtures (brief F1-FIXTURES) in
   `scripts/generate-fixtures.sh`.
3. **Recovery.** Decision H, with the shared-run rule.
4. **Acceptance** (section 6), then the release.

Each stage is its own change, reviewed, gated and landed before the next.

## 6. Acceptance

1. The six CFReDS FAT12/16 partitions: every deleted file NIST's layout
   document lists there is either recovered with the true content or
   refused with a reason; wrong recoveries are counted and named
   (`CLAUDE.md` section 26), and compared with The Sleuth Kit's
   recoveries of the same files. The layout lists ten deleted files and
   two deleted directories there; The Sleuth Kit 4.12.1 recovers all ten
   right (2026-12-08). Under Decision H as written, eight are expected
   recovered right and the two fragmented ones on `dfr-02` refused.
2. The generated fixtures: every deleted file in their truth tables is
   recovered right or refused; none wrong.
3. FAT32 and exFAT unchanged: the 106-image report-diff shows changes only
   on images holding FAT12/16 volumes.
4. A FAT12/16 benchmark of the kind of `EXP-0013` (fragmented,
   overwritten and churned cards from two writers) before the release,
   or a stated reason it is not needed.

## 7. Not decided here

* Disagreeing FAT copies, on any FAT type.
* Volumes without a BPB (DOS 1.x floppies), for which Linux keeps a table
  of defaults chosen by size.
* FAT12/16 deleted-file recovery beyond contiguous runs.
* Atari and other non-Microsoft variants of FAT12.

---

## Appendix A: acceptance (2026-12-09)

The decision was implemented in three stages, each changing nothing it
was not meant to change: `7a21f15` (an entry's place and FAT entries of
every width, no output change), `3ced29b` (FAT12 and FAT16 read and
listed) and `05bd77b` (their deleted files assessed and recovered).
Section 6's items were checked on 2026-12-08 and 2026-12-09 by the
planning session, under the decision-making the author delegated on
2026-11-13 and restated on 2026-12-08, with the release build of
`05bd77b` (sha256
`d32cb54d52f9a3984a0d035ab6c582c19ac37433c7840248faf0e4869b8690d7`).
With this appendix the decision is accepted.

**Item 1: CFReDS.** `scripts/experiments/fat1216-acceptance.sh`, with
the truth table beside it (`fat1216-cfreds-truth.tsv`: the sha256 of each
deleted file's data where NIST's layout document places it, cut from the
image and trimmed to the entry's size), judges the ten deleted files the
layout lists on the six FAT12 and FAT16 partitions of `dfr-01`, `dfr-02`
and `dfr-11`: eight right, two refused, none wrong, nothing extra. The
two refused are `dfr-02`'s, each in two fragments around a live file; The
Sleuth Kit recovers both right by skipping allocated clusters, which
`EXP-0014` measured on 4,504 files: a coin toss exactly where this
decision refuses. The release build of 0.3.1, which read neither type,
gives none right; a truth table with one digest changed gives one wrong
and exit status 1.

**Item 2: the fixtures.** The six FAT12 and FAT16 fixtures
`scripts/generate-fixtures.sh` makes have their every deleted file judged
by `tests/fat1216_recovery.rs` against content generated in the test:
each recovered with its true bytes, or, for the fragmented file of
`fat12-fragmented-deleted.img`, refused as a broken run.

**Item 3: FAT32 and exFAT unchanged.** At each stage,
`scripts/experiments/report-diff.sh` against the stage before over the
106 images of the comparison set changed nothing outside the FAT12 and
FAT16 partitions of `dfr-01`, `dfr-02` and `dfr-11`, every exit status
equal; `scripts/identity-proof.sh` over the fixtures and the three
CFReDS images changed nothing but those rows and, at stage 3, the six new
fixtures' rows (their recovered files).

**Item 4: a benchmark.** `EXP-0013` Appendix A's ten scenarios, built by
`scripts/experiments/exp-0013-mtools-cards.py --fat 16` and `--fat 12`
(two geometries each, every cluster count at least 16 from its type's
boundaries; `--fat 32` gives the appendix's cards byte for byte) and
judged by `scripts/experiments/exp-0013-score.py`, block by block:

| type | cards | right | wrong | refused |
| --- | --- | --- | --- | --- |
| FAT32 | 80 | 860 | 80 | 652 |
| FAT16 | 80 | 860 | 96 | 636 |
| FAT12 | 72 | 440 | 76 | 428 |

No file is missed and none is extra; every card reports its coverage
complete. The wrong files are in the scenarios `EXP-0013` names, where a
later file's fragment lies in a run no listed entry shares. The types
differ only in the five-fragment scenario, whose cluster numbers move by
one where the root is a region and not a cluster. The two largest
scenarios do not fit the 512-byte FAT12 cards, and the script skips their
eight cards with the reason printed.

**Decision G.** No entry, live or deleted, on the six CFReDS partitions
or the fixtures has a non-zero `DIR_FstClusHI`; the refusal is held by
`tests/fat1216_recovery.rs`, on a fixture copy with the field set.

**Not measured:** disagreeing FAT copies; a real device's allocator;
volumes without a BPB.
