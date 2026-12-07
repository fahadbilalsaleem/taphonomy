# ADR-0026: A Deleted FAT32 File Whose Implied Run Another Deleted Entry Also Claims Is Refused

* **Status:** Proposed
* **Date:** 2026-12-07
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-01 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-01
* **Scope:** Which deleted FAT32 files the run recovers when the runs
  their entries imply share clusters
* **Related:** `ADR-0010` Decisions B and C; `ADR-0017` section 7
  (Decision E, which left this open); `ADR-0022` sections 5 and 6 and the
  OffsetValid requirement; `EXP-0013`

---

## 1. Context

A deleted FAT32 entry keeps its first cluster and its size; deletion
zeroes its chain. `ADR-0010` Decision C recovers the run the entry
implies when the FAT shows every cluster of it free, and refuses it when
a cluster is allocated. Nothing compares one deleted entry's run with
another's. `ADR-0017` section 7 left that question open: "An orphaned
listing can claim clusters a deleted entry also claims, so the question
becomes likelier here."

Two deleted entries whose implied runs share a cluster cannot both be
right about it. Either one file was written over the other after the
other's deletion, or a fragmented file's guessed run crosses a file
written into its gap. Today the run recovers both, and at least one is
wrong. The video chat's third set of scenarios measured it (scenario 3:
4 right, 10 wrong, the same as The Sleuth Kit), and so does the fixture
`fat32-fragmented-deleted.img` (3 of 5 wrong).

## 2. How others decide

The Sleuth Kit (`tsk/fs/fatfs_meta.cpp`, `fatfs_make_data_runs`, read
2026-11-21): a deleted file's run is built from its first cluster,
skipping clusters the FAT marks allocated, with no check against other
deleted entries. It returns every overlap case of the third set wrong.
No published FAT recovery evaluation that scores overlapping deleted
entries was found; NIST's DFR test images (layout document, opened)
include overwritten files (cases 07, 08, 10), but of the FAT images
Taphonomy analyses (dfr-01, 02 and 11, FAT32; `EXP-0008`) none holds two
deleted entries whose runs share a cluster (measured 2026-12-01).

## 3. What was measured (EXP-0013)

`EXP-0013` (`aa646e6`) built 320 FatFs cards whose every block names its
own file, scored the binary of `641e272` on them, and applied two
candidate rules to the same entries. On FAT32 (both allocators): today
2420 right and 304 wrong; refusing every run another listed run shares
(P) leaves 2260 right and 48 wrong; ordering the claimants by creation
time (T) leaves 2304 right and 104 wrong. With a clock that moves
forward with every write T keeps more right files than P (253 against
215, first-fit allocator) for two more wrong ones (14 against 12); with
the clock set back once it keeps 62 wrong files to P's 12. A writer that
continues after its last allocation leaves 32 wrong files today and none
under P. CFReDS dfr-01, 02 and 11 hold no two deleted entries whose runs
share a cluster. `scripts/experiments/report-diff.sh` over the 106-image
set, with the binary this decision describes: exactly three fixtures
change (`fat32-fragmented-deleted.img`, `fat32-fragmented-live-gap.img`,
`fat32-slot-collision.img`), and only their refused entries' lines and
counts.

## 4. Decisions

**Decision A: every implied run is a claim.** Before any deleted entry
of a volume is decided, the run collects the implied run of every entry
`ADR-0010` and `ADR-0017` Decision C would assess: deleted short-name
files in the walked listings and their residue, and the files of
orphaned listings. A run the FAT shows broken is still a claim: its
entry still says where its file began. Live files are not collected:
the FAT already marks their clusters, and Decision C of `ADR-0010`
refuses any run that reaches them.

**Decision B: a shared cluster refuses both.** A deleted file whose
implied run reads free is refused when any other collected run shares a
cluster with it. The report names the first shared cluster and the
other entry. Every entry sharing the cluster is refused; none is
preferred.

**Decision C: no timestamp decides.** FAT32 directory times are local
times with no zone. `ADR-0022` refuses to compare exFAT times whose
OffsetValid is clear because "comparing two such times would trust that
their writers shared one"; a FAT32 time never says. Ordering by them
would also fail where a clock was set back (EXP-0013).

**Decision D: counted as refused.** A file refused under Decision B is
counted with the other refusals; coverage is unchanged, since the entry
was examined.

**Decision E: two passes, the same output order.** The claims are
collected by a first pass over the same walk and orphan search, which
reports nothing and reads or writes no file content; the second pass
reports as today, so only the refused entries' lines and the counts
change. The cost is a second walk, orphan search included: on CFReDS'
three 1 GiB FAT32 images the median run took about a quarter longer
(three runs each, noisy). Keeping the first walk's orphan-search result
for the second would remove most of it; that is left for later,
correctness first.

**Decision F: a bound on the claims, and refusal past it.** One claim
is kept per collected entry, and a hostile volume could hold an entry in
every 32 bytes of its data. The project bounds the claims of one volume
at 1,048,576 (`fat_claims::MAX_CLAIMS`), a bound chosen to limit memory,
not a specification limit, and a parameter tests make small. A volume
past it has no free run decided by Decision B: each is refused, "not
decided", and counted as a coverage gap, because recovering without the
check could hand over a wrong file and refusing cannot. A free run whose
entry the first pass did not collect, which only a read that fails in
one pass and not the other could cause, is refused with its own reason,
"not decided, the run was not collected in the first walk", and counted
the same way.

## 5. Reasoning

A recovered file is a claim about the evidence. Where two entries claim
the same clusters, the evidence supports at most one, and directory
metadata cannot say which: two entries that begin on one cluster read
the same bytes whichever was written later. A refusal that names both
entries and the cluster tells the examiner where to look; a wrong file
labelled `RECONSTRUCTED` misleads. The cost is stated in section 3: on
`EXP-0013`'s cards 160 right files of 2420 are refused to remove 256 of
304 wrong ones. T would refuse fewer right files where the clock can be
trusted, but nothing on a card says whether it can, and a FAT32 time
carries no zone at all.

## 6. Acceptance (to be run when the code exists)

1. EXP-0013's scorer, with the new binary, gives on D's cards exactly
   the figures rule P-all gave from the old binary's reports.
2. CFReDS dfr-01, 02 and 11: identical output (no shared run).
3. `scripts/experiments/report-diff.sh` over the 106-image set: only the
   images with shared runs change, and only their refused lines and
   counts.
4. The third set's write-order cards and the two fixtures: every shared
   run refused, every other line unchanged.

## 7. Not decided here

A format check that could tell which of two entries is intact (the
second set's S8); FAT12 and FAT16; exFAT, whose condition 2 already
refuses claims it cannot order.

---

## Appendix A: acceptance (2026-12-07)

The decision was implemented by `fe59097`, on top of `aa646e6`, which
adds `EXP-0013` and its scripts. Section 6's items were checked on
2026-12-07 by the planning session, under the decision-making the author
delegated on 2026-11-13 and restated on 2026-12-01, with the release
build of `fe59097`. With this appendix the decision is accepted.

**Item 1: `EXP-0013`'s cards.** `scripts/experiments/exp-0013-score.py`,
with the new binary, on the 320 cards `exp-0013-run.sh` builds: on FAT32,
2260 right, 48 wrong and 604 refused, the figures rule P-all gave from
the binary of `641e272` (EXP-0013's table). Its expectation lines, which
describe the earlier binary, differ in exactly 24 places: the three
entries of scenarios D02d and D07 that share a cluster are refused, at
both cluster sizes, under all four clocks. No file is missed and no
failure line is printed.

**Items 2 and 3: CFReDS and the 106-image set.**
`scripts/experiments/report-diff.sh` against the build of `641e272`
(`aa646e6` changes no code):
every exit status is equal, and exactly three images differ,
`fat32-fragmented-deleted.img`, `fat32-fragmented-live-gap.img` and
`fat32-slot-collision.img`, in their refused entries' lines and their
counts. CFReDS dfr-01, 02 and 11 are identical.

**Item 4: the third set's write-order cards.** On the four cards, every
entry whose run shares a cluster is refused, fourteen in all, ten of
them wrong files the earlier binary recovered and four right ones; the
exit statuses are equal. The cards are built outside this repository,
by the third set's script, so this item cannot be run from the
repository alone.

**Not measured:** the claims bound on a volume that reaches it, other
than the tests that set it small; a real device's allocator.
