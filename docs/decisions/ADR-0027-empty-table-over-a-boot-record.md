# ADR-0027: An Empty Table Over Signs of a Boot Record Is Not Decided

* **Status:** Accepted
* **Date:** 2026-12-07
* **Decision owners:** Taphonomy project; decided by the planning session
  under the decision-making the author delegated on 2026-11-13 and
  restated on 2026-12-01
* **Scope:** What the run reports when sector 0 parses as a partition
  table listing no partition but carries signs of a volume boot record
* **Amends:** `ADR-0024` Decision E; narrows `ADR-0014` Appendix A.6
* **Related:** `ADR-0005`; `ADR-0014` Appendix B.10; `ADR-0024`;
  `CLAUDE.md` section 39

---

## 1. Context

`ADR-0024` Decision A reads sector 0 as a volume boot record when
`filesystem::identify` identifies one and no entry is used. When
`identify` does not, and every boot indicator is 0 or 0x80, sector 0 is
read as a table. The formatters `ADR-0024` measured (`mkfs.vfat`,
`mkfs.exfat`, FatFs, relan's exfat) leave the entry area zero, so a
volume they wrote at sector 0 whose boot sector is damaged is read as a
table that lists no partition. `ADR-0014` Appendix A.6 calls such a
table covered completely: nothing was declared, so nothing was missed.
The run then reports `coverage complete`, `volumes analysed 0` and exits
0 over a volume it never read.

The report's claim is the fault. Linux, libblkid and The Sleuth Kit also
read such a sector as an empty table; none of them states that nothing
was missed.

## 2. Measurement

`scripts/experiments/sector-zero-damage.sh` formats FAT12, FAT16, FAT32
and exFAT volumes with no partition table and writes one copy per
single-field damage of the boot sector, beside an undamaged control of
each: 30 FAT copies, reproducible byte for byte, one of them a FAT32
copy whose damage (`BPB_FATSz16` set to 0) changes nothing, and 11
exFAT copies, whose volume serial `mkfs.exfat` sets from the clock.
`scripts/experiments/sector-zero-binary.py` runs a binary over them.
The release build of v0.3.0 and the build of `5411f14` each report 29
of the 41 as a table listing no partition, `coverage complete`,
`volumes analysed 0`, exit 0, the FAT32 volume among them under nine
different damages. Of the other 12, the 9 exFAT copies whose damage
spares the jump and the name are read from the backup boot region, the
FAT12 and FAT16 copies with no root entries are still identified, and
the FAT32 copy that changes nothing is read as before.

`scripts/experiments/sector-zero-rules.py` scores three candidate rules,
each applied only to a table listing no partition:

* **zero440**: not decided unless bytes 0 to 439 are all zero;
* **sigOR**: not decided if sector 0 carries any sign of a boot record:
  a jump (`0xEB ?? 0x90` or `0xE9`) at offset 0; a sector size of 512,
  1024, 2048 or 4096 at offset 11; the text `EXFAT   `, `NTFS    ` or
  `FAT` at offset 3, 0x36 or 0x52;
* **jumpOnly**: not decided if a jump is at offset 0.

Over the 106 images of the project's comparison set, no rule changes any
classification: the one table listing no partition there,
`mbr-empty.img`, has bytes 0 to 439 zero. Over the damaged copies,
zero440 and sigOR leave none as a table listing no partition; jumpOnly
leaves those whose damage is the jump. Over copies of `mbr-empty.img`
carrying the boot code of two evidence images, a Microsoft-style loader
in both, sigOR and jumpOnly keep the table and zero440 does not.
`scripts/experiments/sector-zero-code.sh` makes those copies.

## 3. Decision

* **A.** Where `ADR-0024` Decision A reads sector 0 as a table and no
  entry is used, the run looks for the signs of rule sigOR, in the order
  listed. If one is present, sector 0 is not decided: it may be a
  table listing nothing or a damaged boot record, and neither is
  assumed.
* **B.** A sector 0 not decided is reported in one line, `partition
  table  ambiguous: no partition listed, and sector 0 carries <sign>
  that no filesystem identifies; not analysed`, where `<sign>` names the
  first sign found. Nothing is analysed: coverage `none`, exit status 3,
  as `ADR-0024` Decision D. Its count is the `sector 0 not analysed`
  gap.
* **C.** A table listing no partition and carrying none of the signs is
  reported as before: `mbr-empty.img` remains the control of `ADR-0014`
  Appendix A.6, covered completely.
* **D.** `ADR-0024` Decision E ("Every image whose sector 0 is a table
  is reported exactly as before") holds for every table but those of
  Decision A.

## 4. Alternatives

* **zero440.** It catches every damage measured and any damage still to
  be found, but it also refuses the two measured empty tables that carry
  real boot code, so it contradicts `ADR-0014` Appendix A.6 for a table
  that is exactly what it says. Rejected.
* **jumpOnly.** It misses a damaged jump, the commonest one-byte damage
  measured. Rejected.
* **A finer test of the boot parameter block.** Taking more fields would
  call fewer sectors damaged boot records; the cost of a sector wrongly
  not decided is a refusal to claim completeness, which section 39 of
  `CLAUDE.md` prefers to a wrong claim. Not adopted.
* **Reading the volume despite the damage.** Guessing the geometry of a
  boot sector `identify` refused is the hand-built structure the project
  does not trust. Not adopted; `ADR-0024` section 8 leaves backup boot
  regions at sector 0 open, and so does this.

## 5. Reasoning

The rule asks a narrower question than `identify`: not whether sector 0
is a readable boot record, but whether it shows anything a boot record
would put there that a partition table would not. A jump at offset 0, a
sector size at offset 11 and a file system name at its offsets are
where `identify` and the specification look first, so a damage that
removes all of them is a damage to most of the sector. A table listing
no partition that carries such a sign may be either thing, and
`ADR-0024` already decides that ambiguity fails closed.

## 6. Consequences

* A volume at sector 0 with a damaged boot sector is reported as not
  analysed instead of covered completely.
* An empty table carrying boot code that begins with a jump, as GRUB's
  does, is reported as not decided. No such image was measured; the
  report is then true (no partition, a jump that no filesystem
  identifies) and fails closed.
* A boot sector damaged in every sign the rule reads is still read as a
  table listing no partition. None was measured.

## 7. Not decided here

* Reading a volume at sector 0 from its backup boot region, as `ADR-0024`
  section 8 leaves it.
* FAT12 and FAT16 analysis, and the FAT12 volume with no root entries
  that is identified as FAT16.
