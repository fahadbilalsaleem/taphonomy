# ADR-0032: NTFS Volumes Are Identified by a Checked Boot Sector, and Stay a Gap

* **Status:** Accepted (Appendix A, 2026-12-18)
* **Date:** 2026-12-18
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-18 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-08
* **Scope:** What Taphonomy reads of a volume identified as NTFS: its boot
  sector, checked against the volume's extent; and what the report says
  of it
* **Related:** `ADR-0002`; `ADR-0018` section 5; `ADR-0019`; `ADR-0024`;
  `ADR-0025` Appendix B

---

## 1. Context

Taphonomy identifies an NTFS volume by its boot sector (`src/filesystem.rs`:
a jump instruction, the OEM name `NTFS    `, the signature `55 AA`) and
analyses nothing else: the volume is counted under `filesystems not
analysed`. NTFS is the next capability. Recovering deleted NTFS files needs
the MFT reader, the record lists and the recovery conditions; each is a
stage that must be testable alone, and the run must stay honest after each,
a stage not yet written leaving the volume a counted gap.

No complete public specification of NTFS's on-disk structures was found.
Microsoft documents attribute values and control codes (`[MS-FSCC]`); the
boot sector, MFT records and data runs are documented by reverse
engineering (libfsntfs) and by the open implementations: The Sleuth Kit,
Linux's ntfs3 and ntfs-3g. Their boot-sector checks were read at the lines
`RESEARCH_LOG.md` records for this decision. They agree on the field layout
and differ on the allowed values:

* bytes per sector: ntfs3 and The Sleuth Kit refuse 256; ntfs-3g and
  libfsntfs accept it;
* sectors per cluster: three accept an encoded form for clusters above
  64 KiB (a byte above `0x80` meaning `2^(256 - value)` sectors), The
  Sleuth Kit does not; two cap the cluster at 2 MiB;
* six boot-parameter fields that NTFS leaves zero: only ntfs-3g refuses a
  non-zero one;
* the volume's length against the device: The Sleuth Kit clamps it,
  ntfs3 mounts read-only, ntfs-3g refuses where the last sector cannot be
  read, libfsntfs does not compare;
* `$MFT` and `$MFTMirr` at the same cluster: only ntfs-3g refuses.

The volume holds one more sector than its boot sector counts: its last
sector is a copy of the boot sector (NIST's `dfr-01-ntfs`: the field holds
586,880 sectors, the partition 586,881, and the last sector equals the
first).

## 2. Decision

* **A. The boot sector is parsed and checked.** For a volume identified
  as NTFS, Taphonomy parses the boot sector it already read and refuses
  the volume, naming the first check that failed, unless: the OEM name is
  `NTFS    `; bytes per sector are 512, 1024, 2048 or 4096; sectors per
  cluster are a power of two from 1 to 128, or the encoded form with a
  shift of at most 12, and the cluster is at most 2 MiB; the total sector
  count is not 0; the volume's bytes (total sectors times bytes per
  sector) do not exceed its extent; the first clusters of `$MFT` and
  `$MFTMirr` each lie inside the volume (above cluster 0, below the
  cluster count); and the MFT and index record sizes, positive in
  clusters or negative as a power of two, decode to a power of two from
  512 to 4096 bytes. Each limit chosen by the project and not by the
  format (the 4096-byte record cap, ntfs3's) is a named constant.
* **B. Nothing else is checked here.** The zero fields, the checksum, the
  media byte, `$MFT` and `$MFTMirr` being equal, and the backup boot
  sector are not checked: nothing in this stage reads through them. The
  backup boot sector is not read and no volume is read from it.
* **C. Report.** A parsed volume prints its geometry (bytes per sector,
  sectors per cluster, cluster count, the `$MFT` and `$MFTMirr` first
  clusters, the record sizes, the volume serial number) and the line
  `NTFS: volume not analysed, only its boot sector is read`. A refused
  volume prints `BOOT SECTOR REJECTED:` and the reason, as FAT's does.
* **D. The volume stays a gap.** A parsed volume is counted under
  `filesystems not analysed`, a refused one under `boot sectors
  rejected`, as today; no run with an NTFS volume reports `coverage
  complete`. A later stage that reads the volume replaces the count.
* **E. Version.** Identification is not a recovery capability: this
  stage is a patch. The minor version waits for NTFS recovery.

## 3. Alternatives

* **Take every implementation's strictest check.** Rejected: a volume
  that three of four tools read would be refused for a field this stage
  does not use, and the refusal would hide its geometry.
* **Accept everything any implementation accepts.** Rejected: a
  256-byte sector or an unbounded cluster lets later arithmetic on the
  geometry reach values no writer produces.
* **Read the backup boot sector when the first is refused.** Deferred: it
  is a recovery of metadata with its own checks, for a later stage.
* **Wait and build NTFS whole.** Rejected: one stage that changes no
  volume's coverage, proved alone, is the factory's way (`ADR-0028`'s
  stages).

## 4. Implementation

One stage: a new module `src/ntfs_boot.rs` (the parser, one error variant
per check), an NTFS arm in `analysis.rs` where volumes are reported, two
events and one print function. Unit tests build their sectors in code,
each shown to fail with its check removed. A committed script,
`scripts/experiments/ntfs-boot-check.sh`, compares the printed geometry
with The Sleuth Kit's `fsstat` on each image, and, for a whole-image
volume whose clusters exceed 128 sectors, which `fsstat` refuses, with
ntfs-3g's `ntfsinfo`.

## 5. Acceptance

1. `scripts/experiments/report-diff.sh` between 0.4.2 and this change over
   the 106 images of the comparison set and the sixteen cards of
   `ADR-0030`: no image changes (none holds an NTFS volume).
2. `scripts/experiments/ntfs-boot-check.sh` on NIST's 24 DFR NTFS images
   and on volumes made by `mkntfs` at every sector size of Decision A and
   cluster sizes from 512 bytes to 2 MiB: the binary's geometry equals
   the reference tool's on every one, and the script is shown able to
   fail.
3. Every test and gate passes.

---

## Appendix A: acceptance (2026-12-18)

The decision was implemented in one stage, in the same commit as this
appendix. Section 5's items were checked on 2026-12-18 by the planning
session, under the decision-making the author delegated on 2026-11-13
and restated on 2026-12-08, with the release build of the change (sha256
`a6f0331c096a54b0f55fd17e2e095c462f14cf456c9782dbd252568cc3013dea`)
against the release build of 0.4.2's commit `683bcf1` (sha256
`bdbd00785f19ed1d019cb560fc097c8d6d1078d563db018760a64c81510cb9ac`).
With this appendix the decision is accepted.

**Item 1.** `scripts/experiments/report-diff.sh` over the 106 images of
the comparison set: no image differs. Over the sixteen cards of
`ADR-0030`: no image differs. None of them holds an NTFS volume.

**Item 2.** `scripts/experiments/ntfs-boot-check.sh` on NIST's 24 DFR
NTFS images (each image's SHA-256 checked against its record first):
the binary's geometry equals `fsstat`'s on all 24. On 46 volumes made by
`mkntfs` (ntfs-3g 2022.10.3) at 512, 1024, 2048 and 4096 bytes a sector
and every cluster size from one sector to 2 MiB: equal on all 46, 32 of
them against `fsstat` and 14, whose clusters exceed 128 sectors, against
`ntfsinfo`. The planning session's own run of the script on
`dfr-01-ntfs` and on six volumes it made (sector sizes 512 to 4096,
clusters from 4 KiB to 2 MiB) gave the same result. With one value of
`fsstat`'s output altered, the script reports the image as failing and
exits 1.

**Item 3.** Formatting, lints, documentation and every test pass.

**Not measured:** an NTFS volume in a GPT partition (the script and the
images hold MBR partitions and whole images only); a boot sector that
only the backup copy holds.
