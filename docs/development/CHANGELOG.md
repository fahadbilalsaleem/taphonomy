# Taphonomy Changelog

This document records notable changes to Taphonomy across releases, including
new capabilities, fixes, and breaking changes, so that the history of the
project's behavior can be reviewed without reconstructing it from commit
history.

## Unreleased

Nothing yet.

## 0.5.0 - 2026-12-25

NTFS volumes are read: live and deleted files are listed, and a deleted file
is recovered where its clusters are still free and any other record that
names one of them is known to be older, a compressed one or one in many
pieces too. With `--carve`, 8-bit baseline and extended sequential JPEG
photos that start at a sector and lie whole in one piece are found by their
content, with no filesystem. An NTFS recovery is always `UNVERIFIED`: it can
hold the bytes of a later file whose own record has been used again.
`docs/development/KNOWN_ISSUES.md` lists the known limits.

### Added

- An NTFS record with an `$ATTRIBUTE_LIST` is listed with the names, streams
  and sizes its extension records hold, live and deleted, and a folder whose
  name lies there names what is below it (`ADR-0042`). It is counted in
  `NTFS records not listed` unless it is live and nothing of it can be
  missing. With no usable `$Bitmap` nothing an extension record holds is
  listed with its record.

- A deleted NTFS file that is compressed, or whose run list is spread over
  several `$MFT` records, is recovered under the same conditions
  (`ADR-0040`): compressed with LZNT1 in units of 16 clusters, on clusters
  of at most 4096 bytes. A compressed stream is decompressed unit by unit;
  with `--recover` every unit is tried before a file is opened, and one that
  does not decompress refuses the stream. The extents of a spread stream are
  joined by their first clusters, and one missing refuses it. The file
  written for a stream whose first extent is in another record carries
  `-x<record>` in its name. `Error` gains `Undecodable`, and `Error::path`
  now returns an `Option`.

- `--carve` finds JPEG photos by their content at every 512-byte sector
  start of the image outside a photo already found, up to a bound on the
  bytes read, with no filesystem, and writes each whole one under its offset
  where `--output` is given (`ADR-0036`). Baseline and extended sequential
  8-bit JPEGs are checked through the scan data; a failed one is reported
  `NOT WHOLE` with where, other kinds `NOT CHECKED`. A whole photo is
  labelled `RECONSTRUCTED`. `--reference-digest` and `--output` now accept
  `--carve` in place of `--recover`, and an image searched in full exits 0
  though no filesystem on it was analysed. A `jpeg` fuzz target is replayed
  in CI, and `scripts/experiments/carve-score.py` judges what was written
  against an image's published truth.

- An NTFS volume whose `$MFT` is mapped by more than one record, as a full
  and fragmented volume's can be, is opened (`ADR-0041`). Each further piece
  is followed through the part already mapped and believed on its own
  evidence. Where the map breaks off, the report says why, the records after
  it are counted as not listed, and no stream with clusters of its own is
  recovered on that volume.

- Deleted NTFS files and named streams are recovered (`ADR-0037`). A value
  still inside its record is recovered; a larger one is recovered where
  `$Bitmap` calls every cluster of it free and no other record with a claim
  on one of them changed later or at the same time, or cannot be ordered.
  The clusters that a deleted file's damaged run list names before its fault
  are claims too (Appendix B). At most 8,388,608 runs are compared for one
  volume (`ntfs_recovery::MAX_CLAIM_RUNS`); past that no file with clusters
  is recovered. Each is `UNVERIFIED`; `--recover` reads it and `--output`
  writes it, under a name made of numbers. One whose clusters hold only
  zeros, as a trimmed drive returns them, is refused with `--recover` before
  a file is opened. Encrypted streams are not assessed, nor, in a record
  with a `$REPARSE_POINT`, is an unnamed stream that is not all stored. The
  gap `NTFS deleted not assessed` counts the streams not assessed, and every
  listed volume has the gap `NTFS reused records`: a record used again
  leaves no trace of its file in the `$MFT`.
  `scripts/experiments/ntfs-recover-check.py` judges every written file
  against a truth table or The Sleuth Kit's `icat`.

- An NTFS volume's deleted files are listed from its `$MFT` records that are
  not in use, each line marked `deleted`, with names, size and named streams
  (`ADR-0035`). A deleted file's folders are named as they are now. A record
  that is not in use and does not parse is counted in `NTFS records not
  listed`.
  `scripts/experiments/ntfs-list-check.py` compares the deleted records with
  The Sleuth Kit's `istat` and `ils`, and scores their paths against a truth
  table.

- An NTFS volume's live files, directories and named data streams are listed
  from its `$MFT` records, with paths built from parent references
  (`ADR-0034`). The volume is counted as analysed; records refused, not read
  or past a bound, and an unusable root, are counted as `NTFS records not
  listed`. An image whose only volume is NTFS, and whose boot sector and
  `$MFT` pass their checks, now reports `coverage incomplete` and exits 0
  where it reported `none` and exited 3.
  `scripts/experiments/ntfs-list-check.py` compares the listing with The
  Sleuth Kit's `fls`.

- NTFS volumes are identified by their boot sector, which is parsed, checked
  against the extent and reported: bytes per sector, sectors per cluster,
  cluster count, the first clusters of `$MFT` and `$MFTMirr`, the record
  sizes and the volume id (`ADR-0032`). A boot sector that fails a check is
  reported as rejected and counted. `coverage` is never `complete` for an
  NTFS volume.

- An NTFS volume's `$MFT` is read and checked (`ADR-0033`): record 0 must be
  `$MFT`'s own record, its fixups are applied and any torn sector refused,
  and its run list is decoded and checked against the volume. The report
  states the record count and size, the runs, and the data and valid bytes.
  Any record can be read by number, applying the fixups and checking the
  header; a record's attributes are walked and each non-resident run list
  decoded. A record whose header states another record's number, as a write
  to the wrong place leaves it, is refused and counted as damaged
  (`RecordError::Number`, Appendix B), and the clusters it names are still
  claimed unless it is a copy of that record; one that states 0 is not
  refused. Record 0, the pieces of `$MFT`, `$Bitmap` and the root folder,
  known by their place or name, are still used as such when they state
  another number, though they are counted as refused. A resident `$DATA`
  whose value starts inside its header or its name is refused, and any other
  such attribute is read as holding nothing (Appendix C). An end marker
  written over the type of an attribute ends the listing of the record, but
  the run lists behind it are still claims and the record is counted
  (Appendix D). An `$MFT` that fails a check is counted as `NTFS MFTs
  refused`, instead of as not analysed; one the evidence could not supply is
  counted as a partition not read. A fuzz target, `ntfs_mft`, drives the
  reader.

- A generated NTFS fixture, `ntfs-mbr.img`, made by `mkntfs`: generating the
  fixtures now needs `ntfs-3g`. The tests read every record of its `$MFT`,
  and CI replays `ntfs_mft` over a seed made from it.

## 0.4.2 - 2026-12-18

### Changed

- A deleted exFAT set, or a deleted directory read under `ADR-0022`
  Decision K, whose NoFatChain flag is 0 and whose DataLength needs one
  cluster, passes condition 4 when that cluster's FAT entry is 0, as a
  writer that frees the chain on delete leaves it, and is read as a run of
  one; every other condition is unchanged (`ADR-0030`). Any other value in
  that entry, a chain of two clusters or more whose first entry is 0, and
  a live file are refused as before.

- A GPT partition, or a whole image with no partition table, that
  reaches past 2 TiB is analysed: a volume's sectors are counted in 64
  bits, and every byte offset derived from them is checked
  (`ADR-0025` Appendix B, `ADR-0024` Appendix A). A GPT entry past
  2 TiB is no longer reported as a partition declared and not analysed,
  and a volume alone in an image past 2 TiB is no longer refused as
  larger than its extent for that reason alone.

### Fixed

- A deleted exFAT file could be recovered with another file's data on a
  card written by a writer that frees a deleted file's FAT chain, as
  exfat-fuse does: a later file that took its freed clusters, then was
  deleted, was read as claiming only its first cluster. A chain that stops
  before DataLength's count on a link that is not the end mark now claims
  the whole heap with its own times, so condition 2 refuses every set it
  may have written over, and the summary counts such claims as `claims
  judged whole-volume` (`ADR-0031`). On such cards most deleted files are
  now refused. A chain that reaches the end mark early still claims what
  it reached.

## 0.4.1 - 2026-12-10

### Added

- The sets inside a deleted exFAT directory that is read are decided as
  every deleted set is, and recovered with `--recover` (`ADR-0029`): the
  same conditions, the same report line (`c<cluster> s<slot>`, name,
  outcome) and the same artifact name, from the set's position. Where the
  entries of such a set are still marked in use, as macOS leaves them, they
  are accepted when the set is read again; for every other deleted set an
  entry in use still means the set changed. A deleted directory that is not
  read, or read in part, and a set inside that is not usable, are still
  gaps.

### Removed

- The summary line `deleted sets not examined`: no usable set read inside
  a deleted exFAT directory is left unexamined.

## 0.4.0 - 2026-12-09

### Added

- FAT12 and FAT16 volumes are analysed, and their deleted files are
  assessed and recovered as FAT32's are (`ADR-0028`). A partition or a
  sector-0 volume of those types is no longer counted as a filesystem not
  analysed: its fixed root region and every directory below it are read,
  live and deleted entries are reported, and deleted directories and
  orphans are walked as on FAT32. A deleted file is assessed by
  `ADR-0010`'s contiguity rule (a run that crosses an allocated cluster is
  refused), `ADR-0026`'s shared-run rule applies with a root-region entry
  an owner like any other, and with `--recover` a free run is written and
  reported `RECONSTRUCTED`, named
  `p<partition>-root-s<slot>-first-<cluster>.bin` for a root-region
  entry. The first cluster of a FAT12 or FAT16 entry is `DIR_FstClusLO`
  alone; a live entry whose `DIR_FstClusHI` is not zero is listed with an
  observation, and a deleted one (or a live file of an orphaned listing)
  is refused, naming the field, and counted on the `unrecovered` line as
  `high word not zero`, not as a gap. A boot sector whose root entry count
  or 16-bit FAT size is zero is refused. The report prints a FAT12 or
  FAT16 volume's `root region` where a FAT32 volume's root cluster, backup
  boot sector and FAT mirroring are, and a root-region entry's position as
  `root s<slot>`.

### Changed

- Library API (`ADR-0028` stage 1, no behaviour change): the place an
  entry was read from is a type, `fat_directory::Place`, either
  `Cluster(n)` or `Root`. `Entry::cluster` and `fat_claims::Rival::cluster`
  are replaced by `place: Place`, and so is the `cluster` of
  `extraction::Destination`, which names a recovered file. `Place` prints
  `c<n>` for a cluster and `root` for the region, so every FAT32 report
  line and recovered file name is as it was. `read_fat_entry` takes a
  `fat_directory::FatWidth`, taken from the boot sector.
- Library API (`ADR-0028` stages 2 and 3, as one change since none was
  released): `fat32::Fat32BootSector` is `FatBootSector`, with a `width`,
  a `root: RootLocation` (a cluster chain or a fixed region) and the
  FAT32-only fields in `fat32: Option<Fat32Only>` (`root_cluster()`
  replaces the field); `Fat32Error` is `FatBootError` (`NotFat32` is
  `NotFat`, and `InvalidField` names the volume's own `filesystem`, so a
  FAT32 refusal prints as it did); `Fat32Observation` is `FatObservation`.
  `fat_directory::DirectoryObservation`'s `cluster` is `place: Place`, and
  `HighWordNotZero` is new; `Directory` has a `region:
  Option<RootRegion>`; `enumerate_region` reads a fixed root;
  `FatWidth::fat_bytes` is new. `EntryKind::ShortName` and
  `DeletedKind::ShortName` have `fst_clus_hi: u16` (the stored high word
  on FAT12 and FAT16, 0 on FAT32), `fat_recovery::Ineligible::HighWordNotZero`
  is new, and `RunCounts::high_word_not_zero` counts it.

## 0.3.1 - 2026-12-08

### Changed

- A deleted FAT32 file whose implied run shares a cluster with another
  listed deleted entry's run is refused, both sides, naming the other entry
  (`ADR-0026`). Before, both were recovered and at least one was wrong.
- Library API of `taphonomy::analysis` and `taphonomy::fat_recovery`
  (`ADR-0026`): `Event::SharedRun` is a new variant, recorded where
  `Event::Recoverable` was for a run another run shares, and
  `Assessment::SharedRun` is a new variant of the assessment. Code that
  matches either enum exhaustively must handle it. `assess_claimed` and the
  new module `taphonomy::fat_claims` carry the claims; `assess` and
  `assess_listed` are unchanged and know no claims.
- A volume with more than 1,048,576 claims (`fat_claims::MAX_CLAIMS`, a
  bound the project chose to limit memory, not a specification limit) has
  no free run decided by that rule: each is refused with "not decided, the
  claims bound was reached" and counted as a coverage gap, so coverage is
  incomplete (`ADR-0026`). Library API: `Event::ClaimsBoundReached` and
  `Assessment::ClaimsBoundReached` are new variants, and
  `RunCounts::not_decided` counts them.
- A free run the first walk of its volume did not collect is refused the
  same way, with "not decided, the run was not collected in the first walk",
  counted as refused and as a coverage gap (`ADR-0026`). The two walks
  should collect the same runs; this is the guard where they do not.
  Library API: `Event::RunNotCollected` and `Assessment::RunNotCollected`
  are new variants.

### Fixed

- A volume at sector 0 whose boot sector is damaged was reported as an empty
  partition table, covered completely, with no volume analysed and exit
  status 0. Sector 0 is now reported not decided when it lists no partition
  and carries a sign of a boot record, and nothing is analysed (`ADR-0027`).
  Library API: `SectorZero::NotDecided` and `Event::SectorZeroNotDecided`
  are new variants, and `partition::BootRecordSign` is a new type; code that
  matches either enum exhaustively must handle the new variant.

## 0.3.0 - 2026-12-01

### Added

- GPT disks are read (`ADR-0025`). A protective MBR no longer ends the
  run as unsupported: the primary header is checked (signature, header
  CRC, MyLBA, entry array and its CRC), the backup header is used when the
  primary fails a check and the report says which, and each used entry is
  analysed as an MBR partition is, its artifacts named `p<N>-` by entry
  index plus one. A disk with no valid header, or with 4096-byte logical
  blocks, is still not analysed (`coverage none`, exit status 3). Nothing
  is repaired. A stale GPT behind a legacy MBR is reported and not
  honoured.

### Changed

- Library API of `taphonomy::analysis` and `taphonomy::extraction`
  (`ADR-0025`): `Event::GptDetected` is replaced by `Event::GptTable`,
  `Event::GptPartitionListed` and `Event::GptNotAnalysed`; a partition
  is named by its number, a `u16`, instead of an `MbrPartition`, in
  `Event::PartitionUnread`, `Event::PartitionIdentified` (which also
  gains `declared_type`) and `Event::ExFatIdentifiedFromBackup`; and
  `Destination::partition` is a `u16` instead of a `u8`. A sector 0 that
  is a FAT32 or exFAT boot record and also holds a `0xEE` partition type
  byte is classified as ambiguous, as a boot record listing used entries
  is.

### Fixed

- A deleted exFAT file refused under condition 2 because another
  claim on its clusters has the same time, and none a later one, is
  reported as `a claim at the same time` instead of `a later claim`;
  which files are refused does not change (`ADR-0022` Appendix G).
- A deleted exFAT file named `._` whose data is not AppleDouble is
  refused under condition 3 instead of recovered (`ADR-0022`
  Appendix H).

## 0.2.1 - 2026-11-26

### Added

- Fuzz targets in `fuzz/`, seeds made by `scripts/fuzz-seeds.sh`, four
  regression inputs, and a CI job that replays them; no campaign runs in
  CI (`ADR-0023`).

### Fixed

- A report that cannot be written stops the run with exit status 4
  instead of a panic (`ADR-0018` Appendix A). When standard output is
  closed early, for example by `| head`, or cannot be written, the run
  writes no further recovered file, and one line on standard error says
  the report is incomplete and, with `--output`, that files already
  written may be missing from it.
- A volume with no partition table is read (`ADR-0024`). Before, such a
  volume was reported as a disk with an empty partition table,
  `coverage complete`, exit status 0. Sector 0 is now classified before
  it is parsed as a table: a FAT32 or exFAT boot record that lists no
  partition is analysed as one volume over the whole image, its
  artifacts named `p0-`; a sector 0 that is neither a table nor a boot
  record, or is both, is not analysed and the run reports `coverage
  none`, exit status 3.

### Changed

- `Sink` has a second method, `stopped`, which returns `false` unless
  a sink overrides it; a sink that returns `true` stops the run
  (`ADR-0018` Decision F).

## 0.2.0 - 2026-11-19

### Added

- exFAT volumes are analysed, read-only (`ADR-0019`, `ADR-0021`):
  - the boot region, from the backup region when the main one is
    refused, found by trying each sector size when needed;
  - every directory the root reaches;
  - every live file and directory, with a live file's content readable
    through the library.

  TexFAT is identified and not analysed.
- Deleted exFAT files are decided, and with `--recover` recovered
  (`ADR-0019`, `ADR-0022`). Recovery runs in two phases: the walk
  records every deleted entry set, and only then is each decided, in
  the order of `ADR-0022` section 6 and Appendix E. A set is refused
  where its allocation is not well formed (condition 4), a cluster of
  it is in use in the allocation bitmap (condition 1), a later claim
  among every claim the walk saw shares a cluster (condition 2), or,
  with `--recover`, its content up to ValidDataLength is zeros only
  (condition 3). A recovered file is written through the same writer as
  a FAT32 artifact, named by its partition, its File entry's cluster and
  slot, and its first cluster, and classified `UNVERIFIED` (`ADR-0022`
  Decisions A and H).
- The allocation bitmap is read through its FAT chain, and is believed
  only once every cluster the walk read or located as structure, and
  every live allocation, is marked in use in it (`ADR-0022` Decision E,
  Appendix A).
- Deleted exFAT directories are read for the claims of the sets inside
  them, and nothing in them is recovered (`ADR-0022` Decision K,
  Appendix D).
- After each exFAT volume's listing, under the heading `deleted entry
  sets`, one line per deleted set names what was decided: the condition
  that refused it, no data, a deleted directory, not assessed and why,
  or the checks it passed. With `--recover` the extraction lines a FAT32
  recovery prints follow it.
- A caveat wherever an exFAT set passed or was recovered: it states the
  checks passed, and that they do not show the data is the file's
  (`ADR-0019` section 5).
- A partition of type `0x07` whose first sector identifies nothing is
  tried as exFAT from its backup boot region. It is reported as
  "filesystem exFAT, identified from its backup boot region".
- Two new coverage lines for exFAT directories: "entry sets not used"
  and "entries after end marker". Each is a gap.
- A subdirectory whose allocation exceeds its DataLength is reported as
  a directory not read. That covers a chain that goes on, a last link
  that is not end-of-chain, and a first cluster with a DataLength of 0.
- New public modules `taphonomy::exfat_boot`,
  `taphonomy::exfat_directory`, `taphonomy::exfat_claims`,
  `taphonomy::exfat_recovery` and `taphonomy::analysis::exfat`,
  `Confidence::Unverified`, and twenty `Event` variants whose names
  begin `ExFat`. No stability is promised for these yet (`ADR-0021`
  section 14).

### Fixed

- A recovered file's name now includes its partition, so two FAT32
  partitions on one image no longer collide when an entry shares the
  same directory cluster and slot in each.
- A single malformed partition table entry (zero length, or claiming
  sectors past the end of the evidence) no longer causes the entire
  table to be refused. The entry is reported as an anomaly and counted
  as a gap; every other entry on the table is still analysed.
- A repeated `--output` or `--reference-digest` flag is now an argument
  error instead of silently letting the last one given win.
- A FAT32 volume that declares no backup boot sector (`BPB_BkBootSec`
  of `0` or `0xFFFF`) or no FSInfo sector (`BPB_FSInfo` of `0xFFFF`) is
  no longer refused. `mkfs.fat` writes `0` for the backup when the
  reserved area is small, so such volumes were reported as `coverage
  none` although they were entirely readable.

### Changed

- The code that hashes and writes a recovered artifact moved from
  `taphonomy::fat_recovery` to the new public module
  `taphonomy::extraction`. `Destination`, `Extraction` and `Output` are
  still re-exported from `fat_recovery`, so existing paths keep working.
- The read-back of a written artifact reads in 64 KiB chunks and not in
  cluster-sized ones. What is written, hashed and reported is unchanged.
- An exFAT partition, previously counted as a filesystem identified and
  not analysed, is now analysed, so a run's coverage on an exFAT disk
  changes accordingly.
- The coverage block: the "deleted sets not examined" line now counts
  only the deleted sets inside deleted directories, read for their
  claims and not examined (`ADR-0022` Decision K); every other deleted
  set is decided or counted not assessed. "Deleted sets not usable",
  "claimants not followed" and "deleted directories unread" are new
  gaps (`ADR-0022` section 11). "Entries not assessed",
  "entries not extracted", "artifacts not written" and "compared", and
  the parts of the `unrecovered` line, count both filesystems.
- The `artifacts` line lists each level with a count above zero, as in
  `artifacts    2 RECONSTRUCTED, 5 UNVERIFIED`. A run with no exFAT
  artifact prints the line it printed before.
- An exFAT directory's `entries` count counts a deleted entry set once,
  however many secondaries it holds, as its documentation says
  (`ADR-0022` Appendix B). The per-directory line is now `deleted entry
  sets {n}`, its decisions listed after the volume.
- EXP-0009's images, which hold no deleted directory and no gap of any
  other kind, now report `coverage complete`.

## 0.1.0 - 2026-09-24

### Added

- Read-only evidence file access with SHA-256 hashing (ADR-0002 M1)
- CLI reporting evidence path, reported size, bytes read, and digest
- SHA-256 verification against NIST FIPS 180-4 vectors (ADR-0004 §5.5)
- Evidence immutability tests covering permissions, mtime, and contents
- MBR partition table parser with bounds validation against evidence size
  (ADR-0002 M2, ADR-0005)
- GPT protective MBR detection, reported as unsupported rather than parsed
  (ADR-0005 §4)
- Deterministic synthetic fixture generation for partition parsing
- Positional evidence reads via `EvidenceFile::read_exact_at`
- Filesystem identification from volume boot record structure (ADR-0002 M3)
- FAT variant determined by data-region cluster count per the FAT
  specification, not by the advisory type string at offset 0x52
- Detection of disagreement between declared MBR partition type and observed
  filesystem
- exFAT and NTFS recognised and reported as unsupported
- Partition anomalies and filesystem observations reported as readable
  text rather than debug-formatted structures
- FAT32 boot sector parsing validated against the partition extent
  (ADR-0002 M4)
- Detection of a volume declaring more sectors than its partition holds,
  a root directory cluster outside the data region, and a file allocation
  table too small for the clusters declared
- Reporting of a hidden sector count that records a start the volume does
  not have
- FAT32 boot sector detail reported by the CLI, including root cluster,
  backup boot sector location, FAT mirroring state, and volume label
- Rejection of an active FAT index at or beyond the declared FAT count
- FAT32 root directory enumeration by cluster chain walk (ADR-0002 M5,
  ADR-0008)
- Directory entry classification covering the volume label, 8.3 names,
  long-name components, and the attribute combination the specification
  names invalid
- Long-name entries retained in on-disk order and counted, not decoded
  (ADR-0007 §5)
- Cluster chain links read from the active FAT rather than from FAT 0
  unconditionally (ADR-0008 §4)
- Reporting of non-zero content found after a directory terminator, which
  a conformant volume does not contain (ADR-0008 §5)
- Refusal of a cyclic cluster chain, a chain link outside the data region,
  and a directory exceeding the specification's maximum size
- Root directory contents reported by the CLI, including the cluster chain
  and the position of every entry
- Deleted directory entry identification (ADR-0002 M6, ADR-0009)
- Classification of what a deleted entry was, with the fields deletion
  destroys omitted rather than computed, so that a destroyed long-name
  ordinal cannot be read as a valid one (ADR-0009 §3, EXP-0003 §4)
- Recovery of a short name's destroyed first byte from the checksum a
  surviving long-name entry carries, which determines it rather than
  narrowing it (ADR-0007 Appendix C, ADR-0009 §6.1)
- Rejection of a long-name association whose recovered byte is one a live
  entry never holds, which proves the set belongs to another entry
  (ADR-0009 §6.2)
- Entries beyond a directory terminator classified and reported separately
  from the allocated listing, rather than counted (ADR-0008 §5,
  ADR-0009 §4)
- Deleted entry count reported by the CLI alongside the short and long-name
  counts
- Fixtures carrying deleted 8.3 entries, a complete long-name set, a
  partial one left by slot reuse, a removed subdirectory, and entries past
  a terminator (ADR-0006 §5.1, ADR-0009 §8)
- Measurement of what mtools deletion destroys and leaves, and of what a
  fixture built with it can and cannot prove (EXP-0003)
- Recovery of the data of an unfragmented deleted file in the FAT32 root
  directory, extracted to memory and reported as a digest with the number
  of bytes it covers (ADR-0002 M7, ADR-0010)
- Refusal of a recovery whose implied cluster run reaches a cluster the
  active FAT reports as in use, naming the cluster that caused it
  (ADR-0010 §5)
- Eligibility reported as named refusals rather than silence, covering a
  deleted directory, a volume label, a long-name component, the invalid
  attribute pair, a zero size, a reserved first cluster, and a run
  extending past the last data cluster (ADR-0010 §6)
- Extraction streamed one cluster at a time, so memory does not scale with
  a size read from evidence; file slack is read, excluded from the digest,
  and its size reported (ADR-0010 §7)
- A project-owned incremental SHA-256 hasher, with `hash_reader` written
  over it so one implementation does the hashing (ADR-0010 §8)
- `--recover`, placing the reading of a deleted file's content behind an
  explicit request; without it the implied run and its allocation status
  are reported and no content is read (ADR-0010 §4)
- Fixtures carrying a four-cluster deleted file with its run intact, a
  single-cluster deleted file, a deleted directory, and a poked size whose
  implied run reaches a cluster a live file holds (ADR-0006 §5.1,
  ADR-0010 §10)
- Validation of recovered content against a digest the operator supplies,
  reported as a match or a difference alongside the number of bytes
  compared (ADR-0002 M8, ADR-0013)
- `--reference-digest`, accepting 64 hexadecimal characters in either case
  and rejecting everything else, including a pasted `sha256sum` line whose
  trailing filename would otherwise be discarded in silence (ADR-0013 §6.1)
- A reference that cannot be read stopping the run before any evidence is
  opened, which is the only condition M8 fails closed on (ADR-0013 §3.4)
- A reference supplied without `--recover` reported as an argument error
  rather than implying a flag that reads content (ADR-0013 Decision H)
- A differing digest reported as a finding about the evidence rather than a
  failed operation, so the run continues and the exit status is zero
  (ADR-0013 §3)
- The four conditions a differing digest is consistent with, enumerated
  without one of them being chosen (ADR-0013 Decision E)
- The limit of a match stated alongside it: byte equality with what was
  supplied, which establishes less where the content is not distinctive
  (ADR-0013 §8.2)
- `Sha256Digest::from_hex`, which reads a recorded digest and computes none
  (ADR-0013 §6.2)
- A `validation` module that compares digests, reads no evidence and names
  no filesystem structure, keeping validation separate from extraction
  (`docs/ARCHITECTURE.md` §5.6, ADR-0013 §11)
- Command-line argument handling covered by tests that run the binary,
  including that two of its checks precede opening the evidence
  (ADR-0013 §16)
- A fixture holding a deleted file whose three clusters were not adjacent,
  with the clusters between its fragments freed as well, built with
  `mtools` alone and containing no poked field (EXP-0004)
- Measurement of incorrect recovery on that fixture: three of its five
  deleted entries recover content that is not their own file's, and the
  tool reports all five identically (`CLAUDE.md` §26)
- A confidence level carried by a reconstructed artifact and reported once
  per run, the only level `ADR-0003`'s model leaves reachable for this tool
  (ADR-0002 M9, ADR-0014 Decision A)
- A coverage statement reporting what a run did not analyse, as a count per
  kind of gap and a status of complete, incomplete or none (ADR-0014
  Appendix B.5)
- A directory that was listed and not read counted as a gap, live or
  deleted, which four fixtures hold and no run previously reported
  (ADR-0014 Appendix B.2)
- Counts of the deleted entries that produced no artifact, by what stopped
  each one, so that an operator knows which questions went unanswered
  (ADR-0013 Appendix C.4)
- Artifact and comparison counts reported for the run rather than per
  entry, which `ADR-0003` §4.7 requires of a session (ADR-0014 Appendix B.8)
- `--output <directory>`, writing each recovered artifact to a file named
  from the entry's slot and first cluster, so no byte of evidence reaches
  the path (ADR-0015 Decisions A and D)
- Every directory the root reaches read: a live one along its cluster chain,
  a deleted one from its first cluster alone (ADR-0016 Decisions A and B)
- A deleted directory's first cluster read only where the FAT marks it free
  and it carries `.` naming that cluster and `..`, and reported with the
  check it failed otherwise (ADR-0016 Decision C)
- A listing that may continue beyond a deleted directory's first cluster
  counted as a coverage gap of its own kind, the thirteenth (ADR-0016
  Decision D)
- Bounds on the walk: no cluster read twice, and nothing deeper than 128
  levels below the root, each reported as a gap (ADR-0016 Decision E)
- Fixtures for a deleted subtree, a deleted directory whose clusters are not
  adjacent, 130 nested directories, a directory loop, and two deleted
  entries sharing a slot and a first cluster (EXP-0005, EXP-0006)
- Read-back verification of every written artifact: the file is re-opened,
  hashed, and reported as matching or differing from what was read, which
  states what landed rather than what was sent (ADR-0015 Decision H)
- Refusal of a destination holding the evidence, before the evidence is
  opened (ADR-0015 Decision B, corrected by its Appendix A)
- A twelfth coverage gap, for an artifact that was read and could not be
  handed to the operator (ADR-0015 section 9)
- A second fragmentation fixture, the same construction with the clusters
  between the fragments still allocated, on which the run the deleted entry
  implies reaches a live cluster and is refused rather than extracted. The
  refusal is reached with no poked field, where the existing collision
  fixture needs one (EXP-0004 Appendix A.5)
- A search, after the walk, of every data cluster the walk did not name,
  for a directory whose first entry names that cluster and whose FAT entry
  is free; each found is read under ADR-0016 Decision C and reported on its
  own with the cluster its `..` names (ADR-0017 Decisions A and B)
- The files an orphaned directory lists offered for recovery whether or not
  marked deleted, under a heading that does not call them deleted
  (ADR-0017 Decision C)
- A fourteenth coverage gap, for an orphan search an evidence error
  stopped, and a directory an orphaned listing names that the run never
  read counted as unread (ADR-0017 Decision D)
- Three fixtures: a quick-formatted DCF tree, the same volume written to
  once more, and a deleted tree deeper than the walk's bound with one dot
  entry broken (EXP-0007; ADR-0017 section 10)
- Continuous integration: on every push the fixtures are rebuilt on a clean
  runner and checked against the committed digests, then formatting, lint
  and the full test suite are run
- Validation against three NIST CFReDS deleted-file-recovery images and The
  Sleuth Kit (EXP-0008)

### Changed

- FAT BIOS parameter block parsing and variant determination moved from
  `filesystem.rs` into a dedicated `fat` module; `filesystem.rs` retains
  generic identification only
- `EntryKind::Deleted` carries what the surviving bytes establish the entry
  to have been; it previously carried nothing (ADR-0009 §3)
- `RootDirectory` carries the classified slots beyond the terminator; the
  observation reporting them is retained unchanged (ADR-0009 §4.4)
- `cluster_offset` and `read_fat_entry` widened from private to
  `pub(crate)`; neither moved (ADR-0010 §9)
- The in-memory `EvidenceReader` test double moved from `fat_directory.rs`
  into `evidence.rs`, where the trait it implements is declared, so both
  test modules share one rather than duplicating it (ADR-0010 Appendix C)
- The recovery digest line is labelled `recovered` and the comparison line
  `reference`, so the recovered-file hash and the validation hash are
  distinguishable wherever both appear (`docs/SAFETY.md` §10)
- A recovered artifact is named from the entry's own cluster as well as its
  slot and first cluster; a slot alone repeats in every directory cluster,
  so two entries could previously receive one name and the second be
  reported as a file that already existed (ADR-0016 Decision F)
- A destination that cannot be created is reported as not created; it was
  reported as a failure that had left a partial file behind, which an
  unwritable `--output` directory produced for every entry (ADR-0015
  Appendix B.1)
- A failed flush is a failed write: the file is removed and reported as not
  written, where it was reported as written and unverified (ADR-0015
  Appendix B.1)
- A partial file that survives an evidence failure is reported beside that
  failure; the removal's own failure was silent (ADR-0015 Appendix C)
- A partial file left by a failed write is removed when the evidence then
  fails too; only a file still open was removed (ADR-0015 Appendix B.1)
- Recovery caveats print once per volume rather than once per set of
  entries. On a volume holding a recoverable deleted entry past the
  directory terminator they previously appeared twice in one run
- The reporting functions take an options struct rather than a widening
  list of flags (ADR-0013 §13)
- A run that analysed nothing past the evidence digest exits 3. It
  previously exited 0 with nothing on standard output recording that
  nothing had been analysed (ADR-0014 Appendix B.10)
- Recovery caveats are computed from the run's counts rather than tracked
  separately alongside them, so the two cannot disagree (ADR-0014
  Appendix B.9)
- The free-run caveat says nothing has claimed the clusters since the entry
  lost them, where it said since deletion; an orphaned directory's files
  were never deleted
- A deleted directory's heading recovers its first character from the
  long-name component before it, as its entry in the listing already did;
  the two named one directory differently (EXP-0008)
