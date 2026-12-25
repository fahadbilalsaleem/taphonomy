# Taphonomy

[![CI](https://github.com/fahadbilalsaleem/taphonomy/actions/workflows/ci.yml/badge.svg)](https://github.com/fahadbilalsaleem/taphonomy/actions/workflows/ci.yml)

Taphonomy recovers deleted files from FAT12, FAT16, FAT32, exFAT and NTFS
disk images. From FAT ones it also recovers files whose directories were lost
to a quick format, and from any image it can find JPEG photos by their content
alone. It opens evidence read-only, reports what it could not analyse, and
refuses a recovery it cannot support rather than guessing. It is written in
Rust.

Every behaviour below is recorded in a decision record and measured in an
experiment record in this repository. Where a claim rests on a measurement,
the measurement is linked.

## What it does today

* Opens a raw disk image read-only and hashes every byte with SHA-256 before
  reporting anything.
* Parses the MBR partition table, or the GPT behind a protective MBR
  (using the backup header where the primary fails its checks, and
  repairing nothing), and validates every declared extent against the
  image's true size.
* Identifies each partition's filesystem from its structure rather than its
  label: FAT12, FAT16 and FAT32 by cluster count, exFAT and NTFS by
  signature. A partition type that disagrees with the filesystem on it is
  reported as a finding.
* Reads every FAT32 directory the root reaches: a live one along its
  cluster chain, a deleted one from its first cluster
  ([ADR-0016](docs/decisions/ADR-0016-m11-subdirectory-traversal-decisions.md)).
* Reads exFAT volumes: the boot region, from its backup when the first
  sector is damaged; every directory; every live file, whose content
  the library reads
  ([ADR-0019](docs/decisions/ADR-0019-exfat-decisions.md),
  [ADR-0021](docs/decisions/ADR-0021-m14-exfat-analysis-decisions.md)).
* Recovers deleted exFAT files where their metadata allows it: the entry
  set's checksum is valid, the allocation is well formed, every cluster
  is free in the allocation bitmap, no later claim the walk saw shares a
  cluster, and with `--recover` the content is not zeros only. Each is
  labelled `UNVERIFIED`: its extent is read from surviving metadata, and
  no validator checks the data
  ([ADR-0022](docs/decisions/ADR-0022-m15-exfat-recovery-decisions.md)).
* Lists an NTFS volume's files, directories and named data streams, live and
  deleted, from its `$MFT`, and recovers a deleted one, in one piece or many,
  where every cluster is free, no other file's record that names one of them
  changed later or cannot be ordered against it, and what they hold is not
  zeros only, as a drive that has trimmed them returns. A file NTFS
  compressed, and one whose run list is spread over several `$MFT` records, is
  recovered too. Each is labelled
  `UNVERIFIED`
  ([ADR-0037](docs/decisions/ADR-0037-ntfs-deleted-recovery.md),
  [ADR-0040](docs/decisions/ADR-0040-ntfs-compressed-and-spread.md)).
* Finds directories that nothing names, such as the tree a quick format
  leaves behind, and offers the files they list for recovery
  ([ADR-0017](docs/decisions/ADR-0017-m12-orphaned-directory-decisions.md),
  [EXP-0007](docs/development/EXPERIMENTS.md)).
* Recovers an unfragmented file whose clusters are all free, and refuses
  one whose implied run reaches a cluster in use, naming the cluster
  ([ADR-0010](docs/decisions/ADR-0010-m7-implementation-decisions.md)),
  or shares a cluster with another deleted entry's run, naming that entry
  ([ADR-0026](docs/decisions/ADR-0026-fat32-shared-runs.md)).
* Writes each recovered file, reads it back and reports whether what landed
  matches what was read
  ([ADR-0015](docs/decisions/ADR-0015-m10-recovery-output-decisions.md)).
* Compares a recovery against a digest you supply, and never looks one up
  ([ADR-0013](docs/decisions/ADR-0013-m8-reference-validation-decisions.md)).
* With `--carve`, finds JPEG photos by their content, at every sector start
  of the image and with no filesystem, and writes each one that parses from
  start to end. It is labelled `RECONSTRUCTED`; a photo joined from parts
  of two can parse too
  ([ADR-0036](docs/decisions/ADR-0036-jpeg-carving.md)).
* States its own coverage: every partition, directory or listing it did not
  analyse is counted and named
  ([ADR-0014](docs/decisions/ADR-0014-m9-classification-decisions.md)).

## Evidence that it works

[EXP-0008](docs/development/EXPERIMENTS.md) ran Taphonomy against three of
NIST's [CFReDS](https://cfreds-archive.nist.gov/dfr-test-images.html)
deleted-file-recovery test images and against The Sleuth Kit 4.12.1. NIST
documents the sectors every deleted file occupied, so each recovery was
checked against the image itself rather than against either tool.

| Image | Case | Taphonomy | The Sleuth Kit |
| --- | --- | --- | --- |
| `dfr-01-fat` | one unfragmented file | recovered; equals NIST's sectors | identical bytes |
| `dfr-02-fat` | a file fragmented around a live file | **refused**: the implied run crosses the live file | recovered correctly |
| `dfr-11-fat` | a deleted directory of three files | all three recovered; each equals NIST's sectors | identical bytes |

Every file Taphonomy recovered is the file that was deleted. On `dfr-02`
the run its entry implies is half another, still-existing file; Taphonomy
refused it where The Sleuth Kit's rule for passing over allocated clusters
happened to reach the right one. Across the three images Taphonomy reached
four of the fifteen deleted files and refused that one. The other ten sit
on the FAT12 and FAT16 partitions each image carries. With FAT12 and FAT16
read (`ADR-0028`), Taphonomy recovers eight of the ten, each equal to NIST's
content by sha256, and refuses the two fragmented `dfr-02` files The
Sleuth Kit recovers; none is wrong.

For exFAT, `scripts/experiments/m15-acceptance.sh` runs Taphonomy with
`--recover` on NIST's eleven MBR exFAT deleted-file-recovery images and
on an image Linux made. It compares the decision for each deleted set
outside a deleted directory with that of EXP-0011's scripts, written
apart from the code, and judges each recovered file by the image's
ground truth: 687 sets decided, 687 agreeing, 630 recovered, 630 right
([ADR-0022](docs/decisions/ADR-0022-m15-exfat-recovery-decisions.md)
Appendix F). On EXP-0009's two images every recovered file equals, byte
for byte, what the generator wrote (`tests/exfat_analysis.rs`).

For NTFS, `scripts/experiments/ntfs-recover-check.py` judges every file
Taphonomy writes. On NIST's 24 NTFS images it wrote 680 files, each equal to
what The Sleuth Kit's `icat` reads for the same record, and on 27 volumes
written through ntfs-3g 1052, each equal to what their generator deleted.
NIST tags every block with the file it belongs to: by those tags one of the
680, on `dfr-08`, holds another file's bytes, the case the limitations below
describe ([ADR-0037](docs/decisions/ADR-0037-ntfs-deleted-recovery.md)
Appendix A).

## Quick start

Taphonomy is developed on Ubuntu 24.04 under WSL2. The toolchain is pinned
in `rust-toolchain.toml`, so [rustup](https://rustup.rs) installs the right
one on first build. The test fixtures are built from ordinary filesystem
tools:

```sh
sudo apt install fdisk gdisk dosfstools mtools ntfs-3g xz-utils
git clone https://github.com/fahadbilalsaleem/taphonomy
cd taphonomy
cargo build --release
./scripts/generate-fixtures.sh
./target/release/taphonomy fixtures/partition/fat32-formatted-tree.img --recover
```

That fixture is a card whose `DCIM/100TAPH` folder was lost to a quick
format. Part of what the run reports:

```text
    orphaned directory c4, .. names c3
      c4 s2     file          IMG_0001.JPG  13 bytes, cluster 5
      c4 s3     file          IMG_0002.JPG  13 bytes, cluster 6
      c4 s4     file          IMG_0003.JPG  1300 bytes, cluster 7
      orphaned content
        c4 s2     run 5-5, 13 bytes, 499 slack, every cluster free
                  recovered sha256 86a773f90bcf220bea99ad333fdc1476de79daddba2ea7e017de7f302e394417 over 13 bytes
        ...

coverage     complete
  volumes analysed           1
artifacts    3 RECONSTRUCTED

A free run means nothing has claimed those
clusters since the entry lost them. It is not
evidence that the content there is this file's.
No reference supplied. Nothing was validated.
```

`./scripts/verify-fixtures.sh` builds every fixture twice and confirms they
are byte-identical; `cargo test --workspace --no-fail-fast` runs the suite
against them.

## Usage

```text
taphonomy <evidence-image> [--recover] [--carve] [--output <directory>] [--reference-digest <hex>]
```

| Option | Effect |
| --- | --- |
| *(none)* | Report what the evidence states. No file content is read. |
| `--recover` | Read and hash the content of each eligible file. |
| `--carve` | Search the whole image for JPEG photos by their content and hash each whole one (`ADR-0036`). |
| `--output <directory>` | Also write each recovered or carved file there, then read it back and verify it. Requires `--recover` or `--carve`. The directory may not hold the evidence. |
| `--reference-digest <hex>` | Compare each recovery against the SHA-256 of the file you are looking for. Requires `--recover` or `--carve`. |

| Exit status | Meaning |
| --- | --- |
| 0 | The evidence was analysed, completely or in part |
| 1 | The evidence could not be opened or hashed |
| 2 | An argument error; no evidence was opened |
| 3 | Nothing past the evidence digest was analysed (with `--carve`, an image searched in full exits 0) |
| 4 | The report could not be written (standard output was closed or failed); the run stopped, and files already written may be missing from the report |

A gap in coverage does not by itself change the status: it is reported on
standard output. A digest that differs from the reference is a finding
about the evidence and also exits 0.

## Scope and limitations

Taphonomy is early, and deliberately narrow.

* FAT12, FAT16, FAT32, exFAT and NTFS are analysed and recovered from. On
  NTFS the files, directories and named data streams are listed from the
  `$MFT`, live (`ADR-0034`) and deleted (`ADR-0035`), and deleted ones are
  recovered (`ADR-0037`, `ADR-0040`). Among what is left out: encrypted
  streams, content held elsewhere behind a reparse point, as Windows' system
  compression and deduplication hold it, and, with `--recover`, clusters that
  hold only zeros; [KNOWN_ISSUES.md](docs/development/KNOWN_ISSUES.md) lists
  every case. A record used again leaves no trace, so an NTFS volume's
  `coverage` is never `complete`. An `$MFT` whose map lies in more than one record is followed
  (`ADR-0041`); where the map breaks off, the records after it are counted
  as not listed, and no stream with clusters of its own is recovered on that
  volume. TexFAT is identified and reported as unsupported.
* It reads disk images, not physical devices, and only MBR and GPT
  partition tables with 512-byte sectors. A volume with no partition table
  is read when sector 0 is a FAT12, FAT16, FAT32, exFAT or NTFS boot record
  that lists no partition, as util-linux's libblkid decides; a sector 0 that is
  neither a table nor a boot record, or is both, is not analysed, nor is one that
  lists no partition but carries a sign of a boot record no filesystem
  identifies, which may be a damaged volume (`ADR-0027`). A GPT with
  4096-byte logical blocks, or with no valid header, is not analysed.
  On NIST's nine GPT exFAT images the binary decides 49 of 51 deleted
  sets as EXP-0011's scripts do; the other two, `/.Trashes/._501` on
  dfr-02 and dfr-05, are refused (`ADR-0022` Appendix H), and each of
  the 26 files recovered is right (`ADR-0025` Appendix A).
* A FAT32 recovery assumes a file's clusters were contiguous. Deletion
  erases the cluster chain, so for a fragmented file whose clusters have
  since been freed, the run its entry implies can hold content that is
  not the file's. Where another deleted entry's run shares those
  clusters, the file is refused (`ADR-0026`); where none does, Taphonomy
  cannot detect the case, and every recovery carries a caveat saying so.
  Only a reference digest establishes that content is the file's.
* An exFAT recovery reads the extent its metadata states, and that
  metadata can pass every check while the clusters hold stale data that
  is not zeros. Such data is recovered as if it were the file's; every
  exFAT recovery carries a caveat saying so.
* An NTFS recovery cannot see a file written over the deleted one if that
  file's own record has since been used again; every NTFS recovery carries a
  caveat saying so. Nor can it see one whose record is damaged beyond
  reading; the report counts such records. Nor can it tell that a unit of a
  compressed file was overwritten by another compressed unit of the same
  shape.
* An NTFS file whose attributes do not fit one record is listed with what its
  extension records hold (`ADR-0042`). Where something of it may be missing,
  and for every deleted one, it is also counted as not listed.
* A deleted FAT32 directory is read from its first cluster only; a
  listing that may continue past it is reported as a gap.
* A directory nothing names is found only while its first cluster still
  identifies itself. On a card written to after a format, none does.
* FAT32 long file names are not assembled: every FAT32 name is shown in
  its 8.3 form.
* Carving finds only baseline and extended sequential JPEGs that begin at a
  sector start and lie in one piece. Progressive ones are reported and not
  checked, and nothing is joined.

The full list, each with the measurement behind it, is in
[KNOWN_ISSUES.md](docs/development/KNOWN_ISSUES.md).

## How it is built

A recovery result that appears plausible but is incorrect is treated as a
failure, not a partial success. The project is organised around that.

* **Decisions before code.** Every capability starts as an Architecture
  Decision Record in [docs/decisions](docs/decisions), stating what will be
  built, what will not, and the measured conditions it must meet.
* **Measurements before decisions.** Experiments in
  [EXPERIMENTS.md](docs/development/EXPERIMENTS.md) record a hypothesis
  before the measurement, the method, and the result, including the
  predictions that were wrong.
* **Reproducible evidence.** Every test image is generated from ordinary
  filesystem tools by `scripts/generate-fixtures.sh`, byte-identical on
  every build, with its digest committed in
  `fixtures/partition/MANIFEST.sha256`. The exception is two exFAT
  images that Windows made, which no tool here can regenerate: they are
  committed compressed in `fixtures/exfat/`, expanded by the same script
  and checked against the digests EXP-0009 recorded. They hold only
  synthetic files. No real personal evidence is ever committed.
* **Tested boundaries.** Read-only access, bounds checks on what is
  parsed, each refusal, and every kind of coverage gap have tests.

Evidence preservation, correctness, security and reproducibility come
first; performance and breadth come after. The project's contracts are in
[PROJECT.md](docs/PROJECT.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md),
[SAFETY.md](docs/SAFETY.md) and [SECURITY.md](SECURITY.md); the build
environment in
[DEVELOPMENT_ENVIRONMENT.md](docs/development/DEVELOPMENT_ENVIRONMENT.md);
research in [RESEARCH_LOG.md](docs/development/RESEARCH_LOG.md); changes in
[CHANGELOG.md](docs/development/CHANGELOG.md).

## Planned

Not yet implemented, in this order:

1. Progressive JPEG photos, and PNG images, by their content.
2. Long file names on FAT.

Each gets its own decision record, with the measurements it must meet,
before it is released.

## Contributing

External code contributions are not accepted; see
[CONTRIBUTING.md](CONTRIBUTING.md) for why.

## License

Copyright (c) 2026 Fahad Bilal Saleem.

Taphonomy is distributed under the GNU General Public License, version 3 or
later. See [LICENSE](LICENSE).
