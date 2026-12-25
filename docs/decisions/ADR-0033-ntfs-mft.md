# ADR-0033: The NTFS MFT Is Read and Checked Record by Record, and the Volume Stays a Gap

* **Status:** Accepted (Appendix A, 2026-12-18)
* **Date:** 2026-12-18
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-18 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-08
* **Scope:** How Taphonomy reads an NTFS volume's master file table
  (`$MFT`): its first record, its run list, any record mapped through
  it, each record's fixups and header, the attribute walk and the
  run-list decoder; and what the report says
* **Related:** `ADR-0032`; `ADR-0018` section 5; `RESEARCH_LOG.md`
  2026-12-18

---

## 1. Context

`ADR-0032` reads an NTFS volume's boot sector and nothing else. Every
later stage (listing live files, listing deleted ones, recovering them)
reads MFT records: the record header, the fixups that make a record
whole across its sectors, the attributes inside it, and data runs, the
compressed lists of cluster extents a non-resident attribute holds. The
published NTFS parser vulnerabilities sit in exactly these structures.

No complete public specification exists. The Sleuth Kit, Linux's ntfs3,
ntfs-3g and libfsntfs were read at the files and lines the research log
records. They agree on the layouts and differ on how strict to be. For
a fixup value that does not match, The Sleuth Kit and ntfs-3g refuse the
record, ntfs3 replaces the values and flags it, and libfsntfs accepts it.
Taphonomy follows the two that refuse (Decision A).

## 2. Decision

* **A. Record.** A record must carry `FILE`; an all-zero record is
  reported as unused; `BAAD` is refused as such. The update sequence
  array must lie at `0x2A` or later, hold exactly one value per 512 bytes
  of the record plus one, and end by byte 510; every sector's last two
  bytes must equal the sequence value, or the record is refused. The
  attribute walk is bounded by the record's bytes in use.
* **B. Attributes.** Attributes must come in ascending type order; type 0
  is refused, an unknown type is passed over; a missing end marker, a
  field reaching past its attribute, or an attribute past the bytes in
  use is refused. The header's record number is returned, not enforced:
  a record that leaves it 0 is not, by that, damaged.
* **C. Runs.** Length and offset fields of at most eight bytes; a
  zero-length run, a negative cluster number, a list that does not end,
  and a run total that differs from the attribute's last VCN plus one are
  refused. A zero first delta is cluster 0 (`$Boot`); a zero delta on a
  later run is refused.
* **D. `$MFT`.** Record 0 is read at the boot sector's `$MFT` cluster,
  checked as above, and its unnamed `$DATA` run list decoded; its runs
  must lie inside the volume and not overlap. Record *n* is read through
  those runs, across a run boundary where it falls on one. Each bound the
  project chose (the most runs `$MFT` may hold) is a named constant.
* **E. Report.** A read `$MFT` prints its record count, its runs and its
  data size, and the line `NTFS: volume not analysed, the MFT is read, no
  file is listed`. A refused `$MFT` prints `MFT REFUSED:` and the reason,
  and is counted as its own gap, `NTFS MFTs refused`: damaged metadata is
  a different finding from a filesystem not yet analysed (`CLAUDE.md`
  section 14). An unreadable one is a partition not read.
* **F. The volume stays a gap**, as in `ADR-0032` Decision D. A patch.

## 3. Alternatives

* **Repair a mismatched fixup, as ntfs3 does.** Rejected: a torn record
  is not evidence of its content.
* **Accept what libfsntfs accepts.** Rejected: it accepts a fixup
  mismatch and too few fixup values, which leaves sectors unrepaired.
* **Follow `$ATTRIBUTE_LIST` and decompress now.** Deferred: each is a
  stage of its own; until then such a record's attribute is refused and
  counted, never guessed.

## 4. Implementation

Three modules: `ntfs_record.rs` (header, fixups, attribute walk),
`ntfs_runs.rs` (the run-list decoder, pure), `ntfs_mft.rs` (`$MFT` and
reading record *n*); the NTFS arm in `analysis.rs` calls the last after
the boot sector; a fuzz target, `ntfs_mft`, with an NTFS reseal so
mutated records pass their fixups. Unit tests hold each check alone,
each shown to fail with the check removed.
`scripts/experiments/ntfs-boot-check.sh` also compares the printed MFT
lines with The Sleuth Kit's `istat` of record 0.

## 5. Acceptance

1. `scripts/experiments/report-diff.sh` between the build of `ADR-0032`'s
   commit and this change, over the 106 images of the comparison set and
   the sixteen cards of `ADR-0030`: no image changes.
2. `scripts/experiments/ntfs-boot-check.sh` on NIST's 24 NTFS images and
   on volumes made by `mkntfs`: the MFT lines equal `istat`'s on every
   one, and the script is shown able to fail.
3. Every test and gate passes, and the fuzz crate builds.

---

## Appendix A: acceptance (2026-12-18)

The decision was implemented in one stage, in the same commit as this
appendix. Section 5's items were checked on 2026-12-18 by the planning
session, under the decision-making the author delegated on 2026-11-13
and restated on 2026-12-08, with the release build of the change (sha256
`debb1e67f3a30cfb7eac2ddca311a30b9221d3cff93db69fe81ceeb58afa159d`)
against the release build of `ADR-0032`'s commit `acd25df` (sha256
`a6f0331c096a54b0f55fd17e2e095c462f14cf456c9782dbd252568cc3013dea`).
With this appendix the decision is accepted.

**Item 1.** `scripts/experiments/report-diff.sh` over the 106 images of
the comparison set: no image differs. Over the sixteen cards of
`ADR-0030`: no image differs.

**Item 2.** `scripts/experiments/ntfs-boot-check.sh` compares the printed
MFT lines (record count, run count, the first run's cluster and length,
data and valid bytes) with The Sleuth Kit's `istat` of record 0, and,
where The Sleuth Kit refuses a cluster of more than 128 sectors, with
ntfs-3g's `ntfsinfo`. On NIST's 24 NTFS images (each image's SHA-256
checked against its record first): equal on all 24. On `dfr-01-ntfs`:
67 records of 1,024 bytes, one run of 19 clusters at cluster 4, 68,608
bytes. On volumes made by `mkntfs` at 512 to 4096 bytes a sector and
clusters of 512 bytes to 2 MiB, six of them made by the planning session
itself: equal on every one. With one value of either reference tool's
output altered, the script reports the volume as failing and exits 1.

**Item 3.** Formatting, lints, documentation and every test pass, and
the fuzz crate builds.

**Not measured:** a record spanning two runs, a fragmented `$MFT`, an
`$ATTRIBUTE_LIST` and a compressed `$MFT` on a real volume (held by unit
tests on built records); an NTFS volume in a GPT partition.

## Appendix B: the record's own number is compared (2026-12-25)

Amends Decision B's last sentence, under the decision-making the author
delegated on 2026-11-13 and restated on 2026-12-25. A record whose header
has the field at `0x2C` and states there a number that is neither 0 nor its
own is refused as damaged (`RecordError::Number`). One that states 0 is
read as before.

**Why.** On made volumes in which some records were replaced by the bytes of
others, as a write to the wrong place leaves them, the program read each as
the record it lay in place of. What the lost record had claimed was gone and
nothing said so, and a deleted file could be written with a later file's
bytes. The lost record is now counted as refused in the listing and as one
that could not be read in `NTFS claims`. A deleted file is still written
where nothing readable names a later one; the report says that not every
claim was read.

**Measured** with a separate reader that is not in the repository, on
NIST's 24 NTFS images and 51 volumes made with ntfs-3g: every record that
is in use, has a name or belongs to another record states its own number.
The records that do not are unused, without a name, and state 0.

**Alternatives.** Refusing 0 as well, where the record is in use, would
also find a copy of record 0 written over another record. It is left out:
Decision B does not call a field left 0 damage, and no volume measured
settles whether every writer fills it.

**Corrected the same day.** The refusal as first made hid what the refused
record itself names: with four bytes changed in one record, 200 older files
were written with its file's bytes. The record is still no file and is still
counted, but its clusters are claimed, with its own keys, unless it is a copy
of the record whose number it states, which claims them itself. Record 0 is
read whatever number it states: its run list is already checked to start
where the boot sector says `$MFT` does. So is record 6, if it has the name
`$Bitmap`, the root folder, if it has the name `.`, and a record with a
further piece of `$MFT`, which is believed on its own evidence (`ADR-0041`).
Any other folder has no such evidence: what lies below it is listed as an
orphan, with the reason, and is recovered as before.

**Unchanged by it:** what is listed and recovered on those 75 images.

**Not measured:** a volume made by Windows 2000 and used by a later
Windows, on which some headers may lack the field; there it is not
compared.

## Appendix C: a resident value inside its header (2026-12-25)

Decision B refuses a field that reaches past its attribute. A resident value
that starts before the end of the header, or of the name, is now refused as
well, as a run list there already was. One flipped bit, the flag that says an
attribute is not resident, had turned the `$DATA` of a deleted file into a
resident one of no bytes at offset 0, and an empty file was recovered.
Decided by the planning session under the decision-making the author
delegated on 2026-11-13 and restated on 2026-12-25.

**Measured** with a separate reader that is not in the repository: no
attribute of any record on NIST's 24 NTFS images or on 51 volumes made with
ntfs-3g has its value or its run list there.

**Corrected the same day.** The refusal as first made ended the walk over the
record's attributes, so one bit in another attribute of `$MFT`'s or
`$Bitmap`'s own record cost the whole volume. Only a `$DATA` is refused now;
any other attribute whose value starts there is read as holding nothing. A
change time in one is then unknown, which orders nothing.

## Appendix D: an end marker before an attribute (2026-12-25)

The walk ends at the first end marker, wherever it stands. One written over
the type of an attribute hid that attribute and every one after it, and the
record counted as read whole: an older deleted file whose clusters a hidden
run list names was recovered with the later file's bytes, and nothing said
so. Where the marker has a length after it that is an attribute's, and fits
in the bytes in use, the run lists behind it are now claims (`ADR-0037`
Appendix B) and the record counts as one whose claims were not all read. The
listing and the recovery of the record's own streams still end there:
refusing the record would leave everything below a folder without its path.
Decided by the planning session under the decision-making the author
delegated on 2026-11-13 and restated on 2026-12-25.

**Measured** with a separate reader that is not in the repository: in every
record of 14 of NIST's NTFS images and of 14 volumes made with ntfs-3g the
marker stands in the last 8 bytes in use, where no attribute fits after it.
A marker whose place alone is odd is still believed, since the bytes in use
may be what is damaged.
