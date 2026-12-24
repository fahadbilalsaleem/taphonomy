# ADR-0035: An NTFS Volume's Deleted Files Are Listed from Its MFT Records That Are Not in Use, and Stay a Gap

* **Status:** Accepted (Appendix A, 2026-12-24)
* **Date:** 2026-12-23
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-23 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-08
* **Scope:** Which records that are not in use are listed, how their paths
  are built, and what the report and the coverage say of them
* **Related:** `ADR-0033`; `ADR-0034`

---

## 1. Context

`ADR-0034` lists an NTFS volume's live files and counts its records that
are not in use. Freeing a record clears its in-use flag and leaves its
attributes, so until the record is used again it still holds the file's
names, parent references, size and data streams. ntfs-3g adds one to the
record's sequence number when it frees it, turns 65535 into 1 and leaves
0 as 0 (`libntfs-3g/mft.c` of 2022.10.3). A deleted directory therefore
no longer carries the sequence number its children's references name.

## 2. Decision

* **A. Source.** `$MFT` base records that are not in use, and nothing else:
  no directory index, no `$LogFile`.
* **B. What is listed.** As for a live record (`ADR-0034` Decision A), each
  line marked deleted: its names, its size from its unnamed `$DATA`, and its
  named streams. A record with no name and no named stream gives no line.
* **C. Paths.** At every level of a deleted record's path, the parent is a
  directory record that is either in use with the sequence number the
  reference names, or not in use with the sequence number that freeing a
  record of the referenced one would leave (one more; 65535 becomes 1; 0
  stays 0). The root must be in use. A path that cannot be built makes the
  line an orphan, with the reason. A live record's path is built as before:
  a freed parent orphans it.
* **D. A path names folders as they are now.** A folder renamed or moved
  after a file in it was deleted gives the file the folder's present name.
  The report says so on every NTFS volume it lists.
* **E. Records not listed.** A record that is not in use and whose
  attributes do not parse, and one with an `$ATTRIBUTE_LIST`, are counted
  in `NTFS records not listed`, as live ones are; what the base record holds
  of the second is listed.
* **F. Coverage.** `NTFS deleted not assessed` stays, one for each volume:
  no content is read or judged, and a record used again leaves no trace
  here. No NTFS volume reports `coverage complete`.
* **G. Version.** Listing is not recovery: a patch.

## 3. Alternatives

* **Take only a live parent with the reference's sequence number.**
  Rejected: it orphans every file of a deleted directory.
* **Ignore the sequence number.** Rejected: a record used again as another
  directory gives its old children that directory's name.
* **Read directory index slack and `$LogFile` for names.** Deferred: each is
  a second structure to parse; `$LogFile` is a lead for after recovery.
* **Mark the run complete when no record looks reused.** Rejected: reuse
  cannot be excluded from the records.

## 4. Implementation

`src/ntfs_list.rs` extended; no new module. `src/main.rs` marks the lines.
`scripts/experiments/ntfs-list-check.py` keeps comparing the live lines with
`fls`, compares the deleted records' names, sizes and streams with `istat`,
and scores deleted paths against a truth table when given one.

## 5. Acceptance

1. Against `ADR-0034`'s build, on NIST's 24 NTFS images and the 27 volumes:
   every live line unchanged; the only differences are added deleted lines,
   the changed closing line, and, on a volume where Decision E counts a
   record, that record's line and the two counts it raises.
2. NIST: every deleted record that holds a name is listed, and the two
   streams of `dfr-14` that only free records hold.
3. The 27 volumes, against their truth: no path is given that is neither a
   deleted file's path nor the present name of its folder, except files the
   writer renamed to `.fuse_hidden` before freeing them.
4. A deleted record with an `$ATTRIBUTE_LIST` and no name is counted.
5. Every NIST image and every one of the 27 volumes reports `coverage
   incomplete`.
6. The 106 images of the comparison set and the sixteen cards of `ADR-0030`:
   no image changes.
7. Every test and gate passes, the fuzz crate builds, and the script is
   shown able to fail.

## 6. Limits

A removed hard link and a removed stream of a live file are not listed. A
record used again is not listed. NIST's deleted records have no true path to
compare with. A freed parent is exercised by one scenario of the made
volumes and by NIST's references, and no parent freed more than once on
them.

---

## Appendix A: acceptance (2026-12-24)

The decision was implemented in one stage, in the same commit as this
appendix. Section 5's items were checked on 2026-12-23 and 2026-12-24 by the
planning session, under the decision-making the author delegated on
2026-11-13 and restated on 2026-12-08, with the release build of the change
(sha256
`34a419142f92d5b9182640d0c0002e8794b085387fd0cc71409d8e291956953b`)
against `ADR-0034`'s (sha256
`cef4204d01ba81432da56895c70f1b1cf1424fa75ca70ce86c9ed98e325a87d3`), and
with The Sleuth Kit 4.12.1. With this appendix the decision is accepted.

**Item 1.** On NIST's 24 images (each image's SHA-256 checked against its
record first) and 25 of the 27 volumes the reports differ only by the added
deleted lines and the closing line. On the other two, the two builds of one
scenario, a deleted record with an `$ATTRIBUTE_LIST` and no name is counted
(Decision E): its line is added, and the two counts it raises go from 1 to 2.

**Item 2.** `scripts/experiments/ntfs-list-check.py` reports OK on all 24:
the live lines against `fls`, and each deleted record's names, size and
streams against `istat`, with every record `ils` lists and `istat` names in
the report. It prints ten DOS names that only `istat` gives, all on
`dfr-14`, whose streams `Nile.txt` and `Volga.txt` are listed as deleted.

**Item 3.** The script reports OK on the 27 volumes, whose generator is not
in this repository. Scored against the generator's truth, eight paths are
neither a deleted file's path nor the present name of its folder. Four are
files the writer renamed to `.fuse_hidden`. **The other four are not among
the item's exceptions:** `/pc2/cc1` and `/pc2/cc2` on the two builds of one
scenario, files deleted from `/pc` before it was renamed `/pc2` and then
deleted too. The truth table gives no present name for a folder that is gone,
and the path uses the last name its record holds. This is Decision D's effect
on a deleted folder: a folder's name in a deleted path is the one its record
holds now, whether or not the folder still exists.

**Item 4.** Held by the two volumes of item 1 and by a unit test.

**Item 5.** All 24 images and all 27 volumes report `coverage incomplete`
and exit 0.

**Item 6.** `scripts/experiments/report-diff.sh`: no image of the 106
differs, and none of the sixteen cards.

**Item 7.** Formatting, lints, documentation and every test pass, and the
fuzz crate builds. The script reports a volume as failing when a name or a
size in `istat`'s output is altered, when `ils` lists one more record that
`istat` names, and when a row of `fls`'s output is removed; with one path of
the truth table altered, the score counts one more wrong path.

**Not measured:** a volume whose files Windows deleted, other than NIST's;
a parent freed more than once; a freed record that does not parse on a real
volume (held by unit tests on built records).
