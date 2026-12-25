# Taphonomy Known Issues

This document tracks known limitations, defects, and unresolved failure
modes in Taphonomy that have not yet been fixed, so that users and
contributors can distinguish an untested gap from a confirmed, documented
issue.

---

## No fixture exercises FAT mirroring

Every fixture writes `BPB_ExtFlags` as `0x0000`, meaning mirroring is
enabled and all FATs are maintained. Measured 2026-08-30:

```text
xxd -s $((1048576 + 0x28)) -l 2 -p fixtures/partition/mbr-single-fat32.img
  0000
```

`mkfs.vfat` offers no option to set the field. A fixture exercising the
mirroring-disabled path must poke `ExtFlags` and additionally make the
FATs differ, because `mkfs.vfat` writes them identically and a parser
reading FAT 0 would otherwise produce the same result as one reading
FAT 1.

`parse_boot_sector` validates the active FAT index against the declared
FAT count, and that check has unit coverage. Code that acts on the index
now exists: `enumerate_root` reads the FAT named by `BPB_ExtFlags` when
mirroring is disabled, and FAT 0 otherwise. It is covered by
`the_active_fat_is_read_when_mirroring_is_disabled`, which builds a volume
in memory with `ExtFlags` set to `0x0081`, a stale chain in FAT 0 and the
maintained chain in FAT 1.

What remains untested is the path against evidence a formatting tool
produced. No fixture reaches it, and none can until the fixture described
above exists.

## Long filename patent status unverified

Microsoft held patents on the VFAT long-filename mechanism and litigated
them. Their current status has not been researched. ADR-0007 section 5.5
records this as required before long-name decoding is implemented. It
does not affect enumeration, which counts long-name entries, nor the
recovery of a deleted short name's first character, which reads only a
long-name entry's checksum (`ADR-0009` section 6); neither decodes a name.

## No fixture can exercise a zeroed first-cluster high word

Deleting a file leaves the directory entry's `DIR_FstClusHI` intact under
`mtools`. Measured 2026-09-04, EXP-0003:

```text
HIGHFILE.TXT before deletion   hi=1 lo=2055  cluster 67591
HIGHFILE.TXT after mdel        hi=1 lo=2055  cluster 67591
```

Microsoft implementations are widely reported to zero that word, so a
deleted file beginning above cluster 65,535 loses its start location
entirely on evidence from a Windows host. The FAT32 specification does
not require the behaviour either way.

No fixture can produce the case, because the tool that builds the
fixtures does not produce it. Reaching it requires poking an image under
ADR-0006 section 5.1. Until that fixture exists, any code that handles a
zeroed high word is untested against evidence a formatting tool wrote.

`mdel`, `mrd` and `mdeltree` determinism is measured and is no longer an
open issue; EXP-0003 records it.

---

## FAT-level helpers live in the directory module

`cluster_offset` computes a data cluster's byte offset and `read_fat_entry`
reads one entry from the file allocation table. Neither is about
directories. Both are declared in `src/fat_directory.rs`, where M5 put them
because it was the only caller.

M7 added `src/fat_recovery.rs` as a second caller, so both widened to
`pub(crate)`. ADR-0010 section 9 decided against moving them: the move
would edit a path M5's and M6's tests cover, for an organisational gain
rather than a measured one.

The cost shows in the error type. `RecoveryError::Directory` carries a
`DirectoryError`, and the variants reaching the recovery module through
that path are `OffsetOverflow`, `ClusterOutOfRange` and `BadCluster`. None
of those is a directory failure, so a reader of a recovery error is told
the wrong thing about where it happened. ADR-0010 Appendix B6 records the
same trade.

The fix is to move both into `src/fat.rs`, which is BIOS parameter block
parsing and variant determination and today holds no FAT-table access at
all. The trigger is a third caller, or any change that touches
`fat_directory.rs`'s FAT handling for another reason.

---

## Most fragmentation arrangements are unmeasured

Deletion zeroes the cluster chain in every FAT, measured in EXP-0003, so
nothing in the evidence says a deleted file occupied its clusters
contiguously. The recovery path computes the run the entry implies,
refuses it where any cluster is in use, and extracts where every cluster
is free.

The failure that follows is this tool's characteristic false positive: a
deleted file that was fragmented, whose clusters have since been freed,
produces a run that passes the allocation check and a digest that is
plausible and wrong.

Since M10 it also produces a **file**. With `--output` the artifact is
written whole, at the size the entry declared, and the run reports that
what landed matches what was read — which it does. Nothing about the file
on disk distinguishes it from a correct recovery: not its size, not its
name, not the verification line beside it. The operator is handed a
plausible wrong file rather than a plausible wrong digest, which is the
worse of the two, and only a reference digest they already hold can tell
them which they have.

Two arrangements are measured. Both are built with `mkfs.vfat`, `mcopy` and
`mdel` alone, with no poked field, by the technique EXP-0004 records, and
both share the generator's `build_fragmented_volume`.

`fat32-fragmented-deleted.img` holds a deleted file whose three clusters
were not adjacent, with the clusters between its fragments freed as well.
On it, three of the five deleted entries (slots 2, 4 and 6) hold content
that is not their own file's. Until `ADR-0026` the tool recovered all
five. It now refuses slots 2, 3 and 4, whose implied runs share clusters:
two wrong files and one right one (`S2.BIN`, slot 3). It still recovers
slot 6, `S5.BIN`, whose cluster holds `FRAG.BIN`'s third fragment and
which no other entry's run reaches: the false positive this entry
describes.

`fat32-fragmented-live-gap.img` is the same construction with the clusters
between the fragments still allocated to live files. The run the fragmented
entry implies reaches cluster 5, which the live `S2.BIN` holds, so the
entry is refused before any content is read. This is the arrangement the
tool handles correctly, and the refusal is reached with no byte written by
this project, where `fat32-recover-collision.img` needs a poked size to
produce one. Since `ADR-0026` slot 4 of this image is refused as well:
its run, cluster 6, lies inside the run slot 2 implies, and that cluster
holds `FRAG.BIN`'s second fragment.

The run reports both images as covered completely, which is correct and is
a statement about reach alone: everything the tool could reach was
analysed. One of the first image's two remaining recoveries is still
wrong.
Coverage is not an accuracy claim and must not be read as one.

Three arrangements this document previously listed as unmeasured are in
fact measured. The record is corrected here rather than carried forward:

* **More than two fragments.** `FRAG.BIN` occupies clusters 4, 6 and 8 in
  both images, which is three fragments and not two. EXP-0004 records the
  `mshowfat` output, and the generator asserts that arrangement on every
  run rather than assuming it.
* **An active file lying between the fragments.** That is
  `fat32-fragmented-live-gap.img`. EXP-0004 Appendix A.5 measured the
  construction and its determinism before it became a fixture.
* **Overwritten files.** `S3.BIN` and `S5.BIN` are deleted entries whose
  single cluster was reallocated to `FRAG.BIN` and never freed again, so
  both recover `FRAG.BIN`'s content rather than their own. EXP-0004
  Appendix A.2 records the digests and notes that this falsifies ADR-0010
  section 10.2. Since `ADR-0026`, `S3.BIN` is refused, its run sharing
  cluster 6 with `FRAG.BIN`'s; `S5.BIN` is still recovered wrong.
  `EXP-0013` measures this class on 320 cards.

`EXP-0013` and its Appendix A measure fragmented, overwritten and
churned arrangements on 400 cards from two writers, among them fragments
in non-sequential order and an allocation that wraps to the start of the
volume. What remains unmeasured is large files and the allocators of
real devices.

On those cards a file's fragments are out of order only where its
allocation wrapped: its first fragment lies after the clusters the rest
occupy, and the rest ascend. A file whose fragments descend throughout is
blocked rather than merely unbuilt. `mtools` starts each free-cluster
search from the FAT32 FSINFO next-free hint and, once that search has
wrapped, takes the free clusters it finds in ascending order, so such a
file has no allocation path. Both routes to one are closed: ADR-0006
section 5.2 rejects mounting, and a poked FAT chain or `mdoctorfat` falls under
section 5.1's objection to hand-built structure and outside the CFTT
specification's own testing scope, which excludes file system metadata that
has been corrupted, modified or otherwise manipulated.

NIST's CFTT deleted file recovery suite defines seventeen test cases, and
the tree now holds the equivalent of two of them, so no score across the
suite can be computed. Until more are built, item 5 of the README's
development sequence stays open.

Validation against a reference does not close the remainder. It detects a
wrong digest only where the operator already holds the right one, which is
not the case the requirement is about.

---

## Three output-path outcomes are untested end to end

With `--output`, each artifact is written, flushed, read back and compared
with the digest taken from the evidence. `ADR-0015` Appendices B and C
record what remains open.

**A failed flush and an unreadable written file.** A failed flush is
reported as not written and the file is removed. A written file that cannot
be read back is reported as `NOT VERIFIED` and left in place. Neither can be
reached without a failing device, so both are reasoned from the code rather
than measured.

**A partial file that survives an evidence failure.** When the evidence
fails part way through an artifact and the partial file cannot be removed,
the run reports both, as `ADR-0015` section 9 requires. The reporting is
tested, but not the path through the whole extraction: no single directory
can allow a file to be created and then refuse its removal without root.

**The read-back does not reach the storage medium.** It establishes what the
destination filesystem returns for the file after a successful flush, which
on Linux is normally served from the page cache. "matches what was read"
means that, and not that the medium holds the bytes. Reading past the cache
would need `unsafe` code or a new dependency, and neither is adopted.

---

## A directory the walk declines to read hides everything inside it

`ADR-0016` Decision E stops the walk at a cluster already read and 128
levels below the root, and Decision C refuses a deleted directory whose
first cluster does not identify itself. Each is reported as one gap, and the
count is of directories the walk reached, not of what they hold.

`fat32-nested-directories.img` measures it: the 129th level is refused and
counted, and the 130th is named only inside the cluster that was refused, so
it is never reached and never counted. A single gap can therefore stand for
a subtree of any size, and the report says which directory it was.

The orphan search (`ADR-0017`) reaches part of what such a gap hides, and
only part. It never reads a directory the walk declined, but it finds any
directory below one whose own first cluster still names itself and is
free. `fat32-deleted-nested.img` measures both: the 129th level stays
unread, and the 130th, named only inside it, is found by the search.

---

## Four test suites are dominated by whole-image reads

`tests/cli_arguments.rs` runs the binary rather than calling into the
crate, because argument handling and exit status are decisions `main`
makes about `argv` and are not reachable from the library. Six of its
eleven tests open a fixture, and the binary hashes the whole 64 MB image
before it reports anything.

`tests/coverage_reporting.rs` runs the binary for the same reason: coverage
and the exit status derived from it are decided once per run. Its eleven
tests spawn it twelve times, each on a fixture.

`tests/recovery_output.rs` runs the binary because the destination checks
are decisions `main` makes before the library is called. Each of its nine
tests spawns it once, naming a 64 MB fixture.

`tests/orphaned_directories.rs` no longer belongs in this list. Five of
its six tests call `taphonomy::analysis::run` directly and compute no
digest. The sixth runs the binary once, for three lines of output no
other test asserts.

On 2026-09-26 its median fell from 8.39 to 4.31 seconds over three runs
before the rewrite and three after. The runs were not interleaved and
the timings were unstable: `tests/coverage_reporting.rs`, which the
rewrite did not touch, ranged from 8.79 to 23.18 seconds in the same
session. The figures show the suite roughly halved, and no more.

`tests/fat32_recovery_fixtures.rs` is comparable, and for a different
reason. It calls into the crate and spawns no process, so the cost is not
the binary: it is opening 64 MB fixtures. Measured 2026-09-23 at `75deb58`:

```text
tests/coverage_reporting.rs      11 tests  30.20s
tests/recovery_output.rs          9 tests  19.89s
tests/cli_arguments.rs           11 tests  16.66s
tests/fat32_recovery_fixtures.rs 24 tests   8.40s
```

Every other harness in the workspace finishes in under a fifth of a second,
and the nine of them together took 0.33 seconds in that run. Wall times vary
between runs: the same day at `739d308`, `coverage_reporting` took 45.83
seconds. Reading subdirectories lengthened them again: a run over the
subtree fixture now recovers three files rather than reporting one gap.

The orphan search added to every run of the binary. `ADR-0017` section 10
condition 7 measured it on 2026-09-24, `c3278fe` against `4bd85d8`, three
rounds interleaved, medians:

```text
tests/coverage_reporting.rs      30.51s  33.45s  +2.94s
tests/recovery_output.rs         18.14s  19.42s  +1.28s
tests/cli_arguments.rs           14.50s  15.65s  +1.15s
tests/fat32_recovery_fixtures.rs  8.73s   8.56s  none
```

All nine pairs of the three suites that run the binary moved the same way;
the fourth calls the crate and never runs the search. Timing the debug
binary alone, five runs each on four fixtures, put the search at about 0.4
seconds a run: one 64-byte read for nearly every one of the 127,006
clusters a fixture volume holds. `tests/orphaned_directories.rs` took 13.76 seconds at
`3ff77f7`.

Measured 2026-09-25 at `8b08d41`, with one change: `sha2` alone built at
`opt-level = 3` in the dev profile (`Cargo.toml`). Three rounds, each
running `cargo test --workspace --no-fail-fast` without the change and
then with it; medians:

```text
                                  before    after
tests/cli_arguments.rs            20.46s     2.43s
tests/coverage_reporting.rs       41.95s     6.40s
tests/orphaned_directories.rs     17.16s     2.72s
tests/recovery_output.rs          26.14s     4.92s
tests/fat32_recovery_fixtures.rs   9.86s     0.97s
whole command                    116.67s    17.62s
```

Every suite fell by roughly five to ten times. Only `sha2` runs
optimised, so the fall is attributed to hashing. It is the same
whole-image read, done by a faster hasher, not a smaller read.

A fixture small enough for tests that only need an argument decision
would help `tests/cli_arguments.rs`, `tests/coverage_reporting.rs` and
`tests/recovery_output.rs`, not `tests/fat32_recovery_fixtures.rs` and
not `tests/orphaned_directories.rs`'s one remaining binary test, which
asserts renderings rather than an argument decision. Reaching those
decisions without a whole-image read would likewise help only the
three. Neither is needed yet, but the entry should not be read as
naming a single suite.

---

## The orphan search's cost on real media is unmeasured

The search reads the first 64 bytes of every cluster the walk did not
reach, one read at a time. A fixture volume holds 127,006 clusters; a 32 GB
card formatted with 32 KB clusters holds about a million. EXP-0008 timed a
release build on 1 GiB CFReDS images at about ten seconds each, which
includes hashing every byte, and did not separate the search's share.
Reading many cluster starts per call would cut the reads by the same
factor. `ADR-0017` promises nothing about speed, so no change is made
without a measurement that needs it.

---

## FAT12 and FAT16: what is refused, and what is not measured

EXP-0008 found ten of the fifteen deleted files on the CFReDS images on
FAT12 and FAT16 partitions the tool did not read. It reads them now
(`ADR-0028`) and recovers eight of the ten, each equal to NIST's content;
the other two, on `dfr-02`'s FAT16 partitions, are refused, each in two
fragments around a live file, as the same image's FAT32 file is (see the
entry on fragmentation below). A deleted entry whose `DIR_FstClusHI` is
not zero is refused, naming the field; no entry on the six CFReDS
partitions has one, so that rule is untested on real evidence. FAT copies
that disagree are not detected, as on FAT32. No FAT12 or FAT16 volume
written by anything but `mkfs.vfat` and mtools, apart from CFReDS's, has
been measured.

---

## A file fragmented around a live file is refused where another tool recovers it

On `dfr-02-fat.dd` the run a deleted file's entry implies crosses a live
file, and the tool refuses it (`ADR-0010` Decision C). The Sleuth Kit
passes over the allocated clusters and recovers the file, and EXP-0008
measured its recovery equal to the sectors NIST documents. Its rule is an
inference too, which that layout rewards; on the interleaved layouts of
DFR-05 the clusters it would pass over are free. Whether to adopt it,
labelled as the inference it is, is a decision for its own ADR, measured on
those images first.

---

## Fuzzing replays seeds and runs no campaign in CI

`SECURITY.md` sections 35 and 36 call for fuzzing the parsers. Four fuzz
targets exist in `fuzz/`: `analyse_image`, which runs the whole analysis
over a sparse image, and `exfat_reader`, which drives the exFAT reader
directly (both `ADR-0023`), `ntfs_mft` and `jpeg` (both below). CI replays
their seeds and the committed inputs of `fuzz/regressions/`, which shows they
still run and that a recorded input still does not crash; it runs no
campaign, so it finds nothing new.
Campaigns are run apart from it. None so far (`EXP-0012`, and those on the
NTFS stages since) found a crash; absence of a crash is not evidence that none
exists.

What remains uncovered:

* GPT has no target of its own; `analyse_image` reaches it (`ADR-0025`) from
  one seed, `gpt-protective.img`, and by mutation. NTFS has one, `ntfs_mft`
  (`ADR-0033`), reaching the boot sector, `$MFT`, records, attributes, run
  lists, the listing (`ADR-0034`, `ADR-0035`), the recovery of deleted
  streams (`ADR-0037`, `ADR-0040`) and an `$MFT` in further pieces
  (`ADR-0041`). CI's replay (`.github/workflows/ci.yml`) runs it over one
  `mkntfs` volume (`fixtures/partition/ntfs-mbr.img`), which holds only the
  system files, and the committed regression inputs; no seed from NIST's
  images is committed. `analyse_image` reaches FAT12 and FAT16
  volumes (`ADR-0028`) through the seeds of their fixtures.
* The `jpeg` target (`ADR-0036`) checks one input for a whole JPEG. Its
  seeds are two made photos of a few hundred bytes; no camera's photo is
  committed, and the sector search and second read of `src/carve.rs` are
  reached by no target.
* The command line's rendering of the report in `src/main.rs` is reached
  by no target.
* The seeds are fixtures and a few made volumes, so inputs far from them
  are reached only by mutation.

---

## Two `ParseError` variants are unreachable from the only caller

`ParseError::LengthOverflow` and `ParseError::ShortSector` are both
unreachable from `parse_mbr`'s only call site, `src/analysis.rs::run`.

`ShortSector` needs a short read from `read_exact_at`, which either
succeeds whole or fails outright and is counted as `table_unread` before
`parse_mbr` is called.

`LengthOverflow` needs `start_lba` plus `sector_count` to overflow `u64`.
Both are `u32`, so their sum as `u64` cannot reach `u64::MAX`.

`table_rejected`'s only live cause at HEAD is a missing or wrong boot
signature.

Found while drafting ADR-0014 Appendix D (2026-10-01). Not fixed, and not
blocking.

---

## The two removal paths disagree about a file that is already gone

In `src/extraction.rs`, `remove_partial`, used when the evidence fails
part way through, treats a file that is already gone as removed. The
`Broken` and failed-flush arms of `settle` use
`fs::remove_file(..).is_ok()`, so a file already gone is reported as
`Failed { removed: false }`. Reached only if the file disappears between
its creation and its removal; no test or fixture reaches it.

Found while moving the code in M13 (`ADR-0020` Decision E) and preserved
exactly. Not fixed.

---

## exFAT directory walk: worst-case memory is computed, not measured

At both of the walk's safety bounds, `MAX_DIRECTORY_CLUSTERS` and
`MAX_QUEUED_DIRECTORIES`, the memory held is about 0.67 GB, or about
0.71 GB with allocator overhead. The figure is computed from the types'
sizes and has not been measured on a running process.

Recorded in `ADR-0021` section 5.

---

## A read failure while probing a `0x07` partition is not reported

A partition of type `0x07` whose first sector identifies nothing is
probed for an exFAT backup boot region. If a read fails during that
probe, the failure is not reported, and the partition is counted as
unidentified rather than unread.

Recorded in `ADR-0021` section 3 and `ADR-0014` Appendix E.

---

## A read failure during the exFAT backup search stops the search

When the main boot region of an exFAT partition is refused, the backup
is searched for by trying each sector size. A read failure ends the
search at once: the sizes not yet tried are not tried, and the
partition is reported as unread (`search_backup` in
`src/exfat_boot.rs`).

Recorded in `ADR-0021` section 3.

---

## If the exFAT root fails part way, its subdirectories are not counted

The root is read first, and the subdirectories it names are queued. If
the root then fails, the walk of that volume stops. The subdirectories
already queued are neither read nor counted as directories not read.
The root's failure is the gap counted (`root_unread`), and the volume is
not counted as analysed (`report_volume` in `src/analysis/exfat.rs`).

The deleted sets the root showed before it failed are counted as not
assessed, since `a3448e5`
(`deleted_sets_of_a_root_not_read_whole_are_not_assessed`). The
subdirectories are still not counted.

Found while documenting M14 (2026-10-20). Not fixed.

---

## An exFAT file with a first cluster and a DataLength of 0 is accepted

exfatprogs' checker treats such an entry as an error
(`ER_FILE_FIRST_CLUS`). Taphonomy has refused it for a directory since
`780d6f0`, and still accepts it for a live file. A deleted set of that
shape is refused under condition 4 (`ADR-0022` Decision F, since
`c9f0279`).

Recorded in `ADR-0021` sections 5 and 10, and `ADR-0022` section 8.

---

## A contiguous exFAT file is read one cluster at a time

`ExFatReader::read_content` reads a file whose clusters are one
contiguous run cluster by cluster, as it reads a chain. Its speed has
not been measured, so nothing is changed.

Seen in `read_content` in `src/exfat_directory.rs`. Not fixed.

---

## `ExFatReader::read_content` leaves partial output on an evidence error

Every other error is found before the first byte is handed over. A read
failure part way through leaves the bytes already handed over, and
they stand: `read_content` itself does not undo them. Its caller is the
guard. M15 writes recovered content through `ArtifactWriter` in
`exfat_recovery::extract`, which calls `abort` on any error, so no
partial file is left
(`an_evidence_error_part_way_through_removes_the_partial_file`). Any
other caller must do the same.

Recorded in `ADR-0021` section 8, `ADR-0020` Decision C and `ADR-0022`
Decision H.

---

## exFAT NameHash is not verified

A File set's NameHash (specification section 7.6.4) is not checked.
Checking it needs the up-case table, and it proves only a mismatch.

Recorded in `ADR-0021` section 14.

---

## Allocations of exFAT benign secondaries are neither read nor counted

A benign secondary entry after a set's names is ignored. Where it
describes an allocation, as a Vendor Allocation entry does
(specification section 7.9), those clusters are neither read nor
counted as a gap.

Recorded in `ADR-0021` section 14.

---

## Most exFAT gap kinds are reached only by unit tests

EXP-0009's committed images A and B reach no exFAT gap: both report
`coverage complete` (`tests/exfat_analysis.rs`). That file reaches six
kinds on copies of image A it alters in the test:

* deleted sets not assessed (the bitmap zeroed, so it is not believed);
* deleted sets not usable, claimants not followed and deleted
  directories unread (deleted sets altered and sealed again);
* artifacts not written (a second run into the same directory).

Every other exFAT gap kind is reached only by unit tests on volumes
built in memory: entry sets not used, entries after end marker, the
exFAT cases of directories and root directories not read, and entries
not extracted. No committed command prints which gap lines the public
images reach.

Recorded in `ADR-0014` Appendix E and `ADR-0022` section 11.

---

## JPEG carving finds only whole photos at sector starts

`--carve` finds JPEG photos by their content (`ADR-0036`). Its limits:

* Only a photo that begins at a 512-byte sector start is found. One inside
  another file, or stored with its file system's small files, is not.
* A photo in pieces is not joined. It is reported `NOT WHOLE`.
* Baseline and extended sequential JPEGs of 8 bits are checked. Progressive,
  arithmetic, lossless, hierarchical and 12-bit ones, a frame that states its
  height after the first scan, and one with more than four components are
  reported `NOT CHECKED` and not written.
* What follows the end-of-image marker is not written, though a camera may
  keep a second image there.
* A whole JPEG joined from parts of two photos can pass the check.
* The bytes read for all candidates are bounded at four times the image and
  64 MiB; past it the rest is reported `NOT CHECKED` and the search
  `incomplete`.
* Nothing is compared with the file system: a carved photo may be a file
  also listed or recovered in the same run.

---

## NTFS: what deleted-file recovery does not reach

An NTFS volume's live files, directories and named data streams are
listed from its `$MFT` records (`ADR-0034`), the deleted ones from the
records that are not in use (`ADR-0035`), and their content is recovered
where its clusters are free and no later deleted file claims them
(`ADR-0037`). Every listed volume counts the gap `NTFS reused records`,
whatever its records hold.

* A file overwritten by a later one whose own record has since been used
  again is recovered with the later file's bytes: the cluster is free and
  nothing in the `$MFT` names the later file. NIST's `dfr-08` holds one.
  It need not be rare: on a made volume of 512-byte clusters filled with
  small files, where a large file was written over deleted ones, deleted,
  and its record used again, 294 of 947 recovered files held a later file's
  bytes, and no `$MFT` record named their clusters any more; with clusters of
  4096 bytes, 916 of 1268. The generator of these volumes is not in the
  repository. This is why the level is `UNVERIFIED`. `$LogFile` is not read.
* Where the log sequence number is 0, as ntfs-3g leaves it, the change
  time decides alone, and a clock set back between two files can give the
  older one the later one's clusters.
* A freed record that cannot be read may hide a rival, and so may one read only
  in part; the report counts such records (`NTFS claims`), not the files they
  put in doubt, which for one record of a large file can be many. On a volume
  whose `$MFT` is damaged a recovered file can then hold a later file's bytes,
  also where the lost run list is still in the record: nothing is read of a
  record whose header is damaged, nor past an attribute whose length is. Of a
  deleted file's run list that is refused, the runs before the fault are still
  claims, right or not, so a file whose own record is sound can be refused for
  them; a live file's claims nothing.
* A record that states another record's number is refused as damaged
  (`ADR-0033`, Appendix B); its clusters still count as taken, unless it is a
  copy of the record whose number it states, which claims them itself. If it
  is a folder's, other than the root's, what lies below it is listed as an
  orphan; its deleted files are recovered all the same. One that states 0 is
  not refused, so a copy of record 0 written over another record is not seen,
  nor that the claims of the record under it are gone.
* A stream whose clusters hold only zeros is refused with `--recover`, since
  a trimmed drive returns zeros for freed clusters. A file that was written
  with nothing but zeros is refused with them, and a file of which only some
  clusters were trimmed is recovered with zeros in their place.
* A stream judged and **refused** (`REFUSED` in the report):
  * its run list does not decode;
  * its runs hold fewer bytes than its data size;
  * two of its own runs name one cluster;
  * a cluster of it is in use;
  * another claim on one of its clusters is later, changed at the same time
    or cannot be ordered;
  * with `--recover`, its clusters hold only zeros;
  * its extents do not follow one another from its first cluster to its
    allocated size, so one is missing;
  * a unit of a compressed stream does not decompress, or has a cluster
    after a hole.
* A stream **not assessed** (`NOT ASSESSED` in the report):
  * it is encrypted;
  * its record states a compression method other than LZNT1, the only one
    NTFS uses, or it is compressed in units other than 16 clusters, or on
    clusters over 4096 bytes;
  * its record has no `$ATTRIBUTE_LIST` and it does not start at its first
    cluster, so its first extent is elsewhere;
  * its record has an `$ATTRIBUTE_LIST` and no `$DATA` is left in any record;
  * its record has more than 8192 extension records;
  * it is unnamed, has a hole or a valid length short of its data size, and
    its record holds a reparse point;
  * the volume has more than 4294967295 clusters;
  * `$Bitmap` cannot be used, which leaves only values inside their records
    recovered;
  * `$MFT` is not all mapped, which leaves the same;
  * a bound of the project's own was reached: on claims, on `$Bitmap` bytes,
    or on the bytes written for holes.
* A stream spread over extension records is put in order by the first
  cluster of each extent (`ADR-0040`); the `$ATTRIBUTE_LIST`, which a
  deletion cuts, is not read. Where an extent's record is gone, used again or
  unreadable the stream is refused. ntfs-3g made the volumes this was proved
  on; how Windows leaves the extents of a file it deletes was not measured.
  An extension record's claims carry its file's change time. So a named
  stream that was deleted while its file lived on, and whose run list lay in
  an extension record, carries the file's later time: where another file took
  its clusters in between and was deleted first, the stream is recovered with
  that file's bytes. Nothing in the records tells this apart.
* A unit of a compressed file that was overwritten by another compressed unit
  of the same shape decompresses, and nothing can tell. Without `--recover` no
  unit is read, so a stream whose unit does not decompress is reported as
  recoverable.
* An unnamed stream with a hole, or a valid length short of its data size,
  in a record that holds a `$REPARSE_POINT` is not assessed: Windows' system
  compression, deduplication and files kept online leave that shape and hold
  the content elsewhere. A file whose hole or unwritten end is its own is
  left out with them.
* A record with an `$ATTRIBUTE_LIST` is listed with the extension records
  that name it; the list itself is not read (`ADR-0042`). The report's line
  `with an $ATTRIBUTE_LIST` counts those of which something may be missing:
  every deleted one; a live one whose names are not as many as its link
  count, one of whose streams has no known size, or one of whose extension
  records does not read, parse or merge, or of which there are more than 8192;
  and every one where `$MFT` was not all passed over (a bound, or a map that
  breaks off). With no usable `$Bitmap`, or on a volume of more than
  4,294,967,295 clusters, no extension record is mapped, so the listing is that
  of the base records alone, and a folder whose name lies in another record
  leaves everything under it listed as an orphan.
* What this cannot see is an extension record that is gone. An unreadable one
  that held only a named stream leaves its file uncounted; the unreadable
  record's own line counts it.
* Every extension record that names a record counts toward the 8192 for it,
  tied to it or not, before any is read. Those of the whole volume, live and
  freed, are bounded by the bound on claims, past which nothing with clusters
  of its own is recovered.
* `$MFT`'s list is followed for its own map only (`ADR-0041`). Where the map
  breaks off, the records after it are counted as not listed, and no stream
  with clusters of its own is recovered on that volume; values inside their
  records are. At most 4096 runs of `$MFT` are held over all its pieces, a
  bound of the project's own that ends the map in the same way. A volume
  whose `$MFT` record 0 does not parse is still refused: `$MFTMirr` is not
  used.
* No directory index is read. A path is built from each name's parent
  reference; a name whose path cannot be built is printed as an orphan
  with the reason.
* NTFS keeps no checksum of a record: a bit changed in a name, or in the
  content of a small file held in its record, is listed or recovered as it
  is, and one changed in a change time, or in a run list that still decodes,
  can give an older file the clusters of a later one, and nothing says so.
  Nor does anything where both the type and the length of an attribute read
  as the end of the record; where the type alone does, the claims behind it
  are read and the record is counted, but what it held is not listed. The
  name in the folder's index is not compared.
* No time is printed, and no live file's content is read.
* A deleted file's listing line shows what its records still hold; the
  `content` line says whether it is recovered. ntfs-3g empties an extension
  record that held a name when it deletes the file, so that name is gone: a
  deleted folder named there leaves what was below it as orphans, and a
  deleted file's streams are listed without a path. How Windows leaves such
  a record was not measured. A record used again is gone from the
  listing, and a removed hard link or stream of a live file is not listed.
* A deleted file's folders are named as they are now: a folder renamed or
  moved after the deletion gives the file the folder's present name.
* A freed parent is accepted only at the sequence that one freeing leaves.
* An extension record that reads gets no lines of its own. A record with no
  name, in it or in its extension records, lists only its named streams; if
  it was deleted, its unnamed stream is still recovered, without a path.
* The runs compared on one volume, those of its deleted files and those of
  live ones in clusters `$Bitmap` calls free, are bounded at 8,388,608, a
  bound of the project's own. Past it no deleted file with clusters of its own
  is recovered on that volume; each is reported as not assessed, with the
  reason. A volume made with that many runs took about 550 MB of memory; more
  is needed where each is a file of its own.
* The bounds on records, parent records read and depth are the project's
  own; the first two end the listing and say so.
* Compared with `fls` on NIST's NTFS images and on volumes written through
  ntfs-3g. None of them holds a live orphan, a loop or a stale parent
  sequence; those are tested on built records.

---

## A sector 0 that is both a boot record and a partition table is not read

A volume with no partition table is read when sector 0 is a volume boot
record and lists no used partition entry (`ADR-0024`). Where sector 0 is
a boot record and also lists one or more used entries, the run fails
closed: it reports the sector as ambiguous, analyses nothing, and
reports `coverage none`. That case is not measured on any public image.

An NTFS volume at sector 0 is read as one in a partition is, its deleted
files listed and assessed (`ADR-0032` to `ADR-0035`, `ADR-0037`). A FAT12 or
FAT16 volume there is read as one in a partition is, its deleted files
assessed (`ADR-0028`).

Where sector 0 lists no partition and carries a sign of a boot record
that no filesystem identifies, the run fails closed in the same way
(`ADR-0027`): a volume whose boot sector is damaged is not called
covered. The same holds for a disk whose boot code begins with a jump,
as GRUB's does, and lists no partition, though it may be exactly an
empty table. No such disk was measured.

Found running the images published with Nordvik and Axelsson's study
(2026-10-29).

---

## Some GPT disks are not analysed

GPT disks are read (`ADR-0025`), including NIST's dfr-02 and dfr-05, on
which `ADR-0022` section 15 expects two wrong recoveries. Still not
analysed, each a gap with `coverage none` and exit status 3 where it
leaves nothing to analyse:

* a GPT with 4096-byte logical blocks;
* a disk on which neither the primary nor the backup header passes the
  checks of `ADR-0025` Decision C;
* an entry that starts after it ends or lies past the image, each
  reported and counted as a partition declared and not analysed. An
  entry past 2 TiB is analysed: a volume's sectors are counted in 64
  bits (`ADR-0025` Decision E recorded a 32-bit limit, since lifted).

A mismatch between a partition's type GUID and the filesystem found is
not reported (`ADR-0025` section 8), and the part of a partition that
lies inside a truncated image is not read. The Table 5.7 names of
partition types are those the code knows (EFI System Partition, a
partition containing a legacy MBR, Microsoft basic data); any other type
prints as `unknown`.

Recorded in `ADR-0022` section 14 and Appendix F.

---

## Files inside some deleted exFAT directories are not recovered

A usable set inside a deleted directory that is read is decided and, with
`--recover`, recovered as any deleted set is (`ADR-0029`). A deleted
directory is read only where its set is usable, its allocation is well
formed, every cluster of it is free in the allocation bitmap and none was
read as a directory before. What stays unseen, each counted as a gap so
the volume reports `incomplete`:

* a deleted directory that is not read, whose sets are not seen: counted
  as a deleted directory unread. This is the case of `/.Trashes/501` on
  eleven of NIST's images, whose clusters are in use again;
* a deleted directory read in part, because a read bound stopped it: the
  sets read before the stop are decided, and the directory is still
  counted as unread;
* a set inside that is not usable (a checksum that fails, a set cut by
  another entry), or past the bound on sets recorded: its claim is unseen,
  counted as a claimant not followed;
* a directory inside one past the bound on directories waiting to be
  read: counted as a deleted directory unread.

A set inside that a phase-2 bound or a claims bound leaves undecided is
counted as a deleted set not assessed. The report does not name the
deleted directory a set lay in; its position (`c<cluster> s<slot>`) does.

Recorded in `ADR-0022` Decision K and `ADR-0029`.

---

## A deleted exFAT set cut by a directory shrink is not usable

exfat-fuse frees a deleted directory's last cluster. A set whose File
entry lay in the cluster before it has its Stream and Name entries in the
freed one, so the set is not usable and is counted as a gap. Seen on
cards written by exfat-fuse with 512-byte clusters
(`scripts/experiments/exfat-writer-cards.sh`). A join by searching the
heap for a free cluster that completes the set's checksum was considered
and not adopted: it needs a search of the whole heap, and a 16-bit
checksum can be met by another directory's entries by chance.

Recorded in `ADR-0030` section 5.

---

## Overwritten exFAT directory entries leave nothing to recover

When a writer reuses a deleted set's directory slots, nothing of the set
survives, so no metadata method can recover it.

Recorded in `ADR-0030` section 5.

---

## TexFAT is identified and not analysed

The specification names only Windows CE for TexFAT, and no writer since
2015 was found. TexFAT is identified and not analysed.

Recorded in `ADR-0030` section 5.

---

## A deleted exFAT set whose checksum fails is not usable

A deleted set whose entry-set checksum fails is not usable and is counted
as a gap, wherever it lies. No published method shows when such a set can
be trusted.

Recorded in `ADR-0030` section 5.

---

## Stale exFAT data that is not zeros is recovered as the file's

A deleted set whose metadata passes every check can lie over clusters
that hold another file's data, or data never written. Condition 3
detects only zeros, so such data is recovered and labelled `UNVERIFIED`,
with a caveat that the checks do not show the data is the file's.
`ADR-0022` section 15 names two such recoveries on NIST's GPT images.

The two named are `._501` files, and a deleted set named `._` whose data
does not begin with the AppleDouble magic is now refused under condition
3: macOS names such a file for AppleDouble data, so other data in it is
stale (`ADR-0022` Appendix H). Stale data under any other name is still
recovered.

Recorded in `ADR-0022` sections 15 and 16, and `ADR-0019` section 5.
EXP-0010 is open.

---

## Condition 2 compares close times with no margin

Two claims whose times are close are ordered by those times as they
stand. The same offset byte on two sets is not proof that one clock
wrote both, so two sets can be ordered wrongly, and the earlier
recovered.

Decided in S6-6 (`ADR-0022` Appendix E); the limit is recorded in
`ADR-0022` Appendix C. Not changed.

---

## A report cut short may not list every file written

When standard output is closed early, as by `| head`, or cannot be
written, the run stops with exit status 4 (`ADR-0018` Appendix A). The
failure is seen at the first write after the reader has gone, and a run
can be ahead of its reader by what a pipe holds, so a file written in
between is on disk, complete, while the line reporting it never reached
the reader. The line on standard error says that files already written
may be missing from the report: after a run that exits 4, read the
output directory, not only the report.

Found 2026-11-19 as a panic; the panic is gone since `ADR-0018`
Appendix A. The gap between the reader's exit and the first failed
write is not closed.

---

## exFAT's "not extracted" sums are not tested through the binary

An exFAT extraction that fails part way is counted as not extracted,
and a unit test holds the count
(`an_extraction_error_is_counted_and_the_next_set_is_still_extracted`).
The two summary lines that add it to FAT32's, `entries not extracted`
and the `not extracted` part of `unrecovered`, are reached by no test
through the binary: no image file can make a read fail part way through
an extraction.

Recorded in the M15 stage 6b2 review.

---

## exFAT claims: worst-case memory is computed, and measured once outside

The claims table holds at most `MAX_CLAIMED_RUNS` (2^20) runs of 12
bytes: 12 MiB full, up to 18 MiB while it grows. Each claimant is 56
bytes, 56 MiB at `MAX_DELETED_SETS` (2^20). Deciding condition 2 holds
these, the runs sorted and merged, their boundaries, the ranges they
become, a tree of counts and the claimants grouped by offset byte. At
both bounds the peak is about 149 MiB, computed from the types' sizes;
the run and claimant sizes are held by
`claim_records_are_the_sizes_their_bounds_assume`. A single trial run
outside the repository, of 2^20 claimants and 2^20 runs, showed about
152 MiB resident. No committed command repeats that measurement.

Recorded in `ADR-0022` section 12 and the docs of `MAX_CLAIMED_RUNS` in
`src/exfat_directory.rs`.

---

## A clock that does not move refuses every overlapping deleted exFAT file

Condition 2 refuses a deleted set when another claim on its clusters has
the same time, because neither can be shown to be the later (`ADR-0019`
section 4). A device that writes one time for every file, or whose
clock was reset, gives every deleted file the same time, so each one
whose clusters another deleted file also claims is refused, the intact
one included. The report says so: such a refusal reads `a claim at the
same time` (`ADR-0022` Appendix G).

Seen on a card written with a frozen clock in the video chat's third set
of scenarios, rebuilt here byte for byte on 2026-11-26: the photo
written last, intact on the card, was refused with the two files it had
overwritten. The same card with a clock that moves recovers it. No tie
is broken by any other evidence; doing so needs research and a
benchmark first.

---

## A clock stepped back can recover a deleted exFAT file wrong

Condition 2 orders claims by their times. When a writer's clock goes
back between writes, a file written later carries an earlier time, and a
set it wrote over can be ordered after it and recovered with its data.
On the append-and-delete cards of `ADR-0031` whose clock was stepped
back, 8 files are recovered wrong. No time rule tested removes them; a
rule that does needs evidence beyond the times.

Recorded in `ADR-0031` section 5.

---

## Cards from a writer that frees chains lose most exFAT recoveries

A deleted chain cut on a freed link claims the whole heap (`ADR-0031`),
so on a card written by exfat-fuse every deleted set not newer than
every such chain is refused: on the 22 append-and-delete cards 7 files
are recovered right where the rules before recovered 163 (and 52
wrong). A cut orphan Stream Extension, which has no time, refuses every
set on its volume. A chain that reaches the end mark early still claims
only what it reached, and nothing counts it.

Recorded in `ADR-0031` section 5.
