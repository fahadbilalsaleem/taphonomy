# ADR-0031: A Deleted exFAT Chain Cut on a Freed Link Claims the Whole Heap

* **Status:** Accepted (Appendix A, 2026-12-17)
* **Date:** 2026-12-17
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-14 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-08
* **Scope:** What a deleted exFAT set or orphan Stream Extension claims
  under condition 2 when its FAT chain stops before DataLength's count
* **Related:** `ADR-0019` section 4 and Appendix C; `ADR-0022` section 5,
  Decision D and Appendix C; `ADR-0029`; `ADR-0030`

---

## 1. Context

Condition 2 refuses a deleted set when a later claim shares one of its
clusters. A deleted set held by a FAT chain claims the clusters its chain
reaches, followed for the clusters DataLength needs (`ADR-0022` section
5). Until this decision, a chain that stopped early on any link that was
not a next cluster claimed only the clusters it had reached, as complete.

exfat-fuse frees a deleted file's chain: every FAT entry becomes 0
(`ADR-0030` section 1). A file R that was appended into the freed
clusters of an older deleted set S, then deleted, leaves a chain that
stops at its first cluster. R's claim was read as that one cluster, so
S, whose clusters R had written over, passed condition 2 and was
recovered with R's data.

The case was found by a benchmark built for the time rule (CLOUD-AD1,
2026-12-14): 32-MiB cards written by the Linux kernel driver and by
exfat-fuse, files created in batches, appended after others were
created and deleted, deleted in two passes, some with times set by hand
and some with the clock stepped back; every 512-byte block tagged with
its file's path and block number. On the 22 exfat-fuse cards rebuilt on
the planning machine (families f1, f3a, f3b, f4a and f4b at 512 and 4096
bytes a cluster), Taphonomy's rules before this decision (0.4.1 and
`ADR-0030`) recovered 163 files right and 52 wrong. Of the 52, 44 are
this case; the other 8 are on cards whose clock was stepped back
(section 5).

A chain can also end in the end-of-chain mark before DataLength's count.
NIST's CFReDS image `exfat-dfr-13` holds eight such chains; refusing them
as cut would refuse 55 files that NIST's truth calls right (section 3).

## 2. Decision

* **A. A chain cut on a link that is not the end mark claims the whole
  heap.** For a deleted set, or an orphan Stream Extension, whose
  NoFatChain flag is 0, when the chain stops before DataLength's count
  on a FAT entry of 0, any other value that is not a cluster of the heap,
  the bad-cluster mark, or an entry beyond the FAT, the claim is clusters
  2 to ClusterCount + 1, with the claimant's own times. Condition 2 then
  orders it against every set as it orders any rival: a set created after
  both of the claimant's times still passes.
* **B. A chain that reaches the end mark early keeps what it reached.**
  It is not cut: the writer ended it there.
* **C. Orphans are included.** An orphan has no time, so a cut orphan
  makes every set it meets, every set, unordered.
* **D. Report.** A count, `claims judged whole-volume N`, printed in the
  summary only when N is above 0. It is not a gap: what such a claim
  covers is accounted for, so it can refuse a set but never hide a claim.
* **E. Version.** A wrong result in a released capability fixed: a patch.

## 3. Alternatives

* **(a) Count the early end mark as a cut too.** Measured with a trial
  build that was not committed: it removes the same 44 wrong files and
  refuses 55 files on `exfat-dfr-13` that NIST's truth calls right
  (`scripts/experiments/m15-acceptance.py`). Rejected.
* **(a) with an escape when the rival was last modified before the set.**
  Measured with a trial build on the 22 cards: it leaves more wrong files
  than A. Rejected.
* **Only where the set's clusters lie near the claimant's first
  cluster.** The distance follows one writer's allocation policy, not
  the format. Rejected.
* **Count the cut claim as a gap and change nothing else.** The 44 are
  still recovered, only reported incomplete. Rejected.
* **Refuse every set on a volume holding a cut chain.** Stronger than A
  and no better on the 44: a set created after the claimant cannot hold
  its data. Rejected.
* **Search the heap for clusters that complete the chain.** A guess, as
  `ADR-0030` section 5 item 1 found for directories. Not adopted.

## 4. Implementation

One stage in `src/exfat_directory.rs`, `claim()`: the arm that stopped
on any non-next link is split; the end mark breaks as before, every
other link replaces the clusters reached with one run of the whole heap
and counts it. The count is carried to the summary through `RunCounts`.
`exfat_claims::decide` is unchanged. Unit tests hold each path alone,
each shown to fail with its rule removed. The card builder is committed
as `scripts/experiments/exfat-append-cards.py`, so the acceptance
figures are printed by committed commands.

## 5. Limits

1. **A clock stepped back.** When a writer's clock goes back between
   writes, a later file carries an earlier time, and condition 2 can
   order it before the set it wrote over. 8 files on the cards whose
   clock was stepped back are still recovered wrong; no time rule tested
   removes them (`ADR-0030` section 6).
2. **Cards from a writer that frees chains lose recoveries.** Every set
   not newer than every cut claimant on its volume is refused: on the 22
   cards 7 files are recovered right where the rules before recovered
   163.
3. **An early end mark is trusted.** A chain a writer ended early, whose
   rest lies in another set's clusters, still claims only what it
   reached, and nothing counts it.
4. **A cut orphan refuses every set.** Its fields are not checked, so a
   stray orphan can cost every recovery on its volume.

## 6. Acceptance

1. `scripts/experiments/report-diff.sh` between the build of `69d4e02`
   and this change over the 106 images of the
   comparison set: no image changes.
2. The same over the sixteen cards of `ADR-0030`: only count lines are
   added; no decision line changes. `exfat-writer-judge.py`: 44 right,
   none wrong, as before.
3. On the 22 exfat-fuse append-and-delete cards, with `--recover`,
   every written file judged by its tags: no wrong file outside the
   cards whose clock was stepped back.
4. `scripts/identity-proof.sh` over `fixtures/partition`: unchanged.

---

## Appendix A: acceptance (2026-12-17)

The decision was implemented in one stage, in the same commit as this
record. Section 6's items were checked on 2026-12-17 by the planning
session, under the decision-making the author delegated on 2026-11-13
and restated on 2026-12-08, with the release build of the change (sha256
`11a8652a31392f04b8305e4a83d8c4cd7fba21b28df4922b90f7a63745ac3190`)
against the release build of `6145918`, whose source is that of
`69d4e02` (sha256
`00d4c4b5379b17f5a4ec5d64748883444ea87dd7eea1473ed6e320b9b645ee0c`).
With this appendix the decision is accepted.

The 22 cards were built on 2026-12-14 on the planning machine by
`scripts/experiments/exfat-append-cards.py` with writer `fuse`, families
f1, f3a, f3b, f4a and f4b, seeds 1 and 2 (f1 also 3), and cluster sizes
512 and 4096, on WSL2 kernel 6.18.58 with exfatprogs 1.2.2, exfat-fuse
1.4.0-2 and libfaketime 0.9.10. They carry the writer's clock, so a
rebuild gives other digests; they are judged, not compared by digest.
Family f2 is left out: no deleted file survives on it.

**Item 1.** `scripts/experiments/report-diff.sh` over the 106 images of
the comparison set: no image differs. NIST's `exfat-dfr-13`, whose eight
short chains end in the end mark, is unchanged.

**Item 2.** Over the sixteen cards of `ADR-0030`: two images differ,
`fuse-c512-s3` and `fuse-c4096-s3`, by one added line each, `claims
judged whole-volume 1`; every exit status equal, no decision line
changed. `scripts/experiments/exfat-writer-judge.py`: 44 recovered right,
none wrong.

**Item 3.** `scripts/experiments/exfat-writer-judge.py` over the 22
cards: 7 recovered right and 8 wrong (the build of `69d4e02`: 163 right,
52 wrong). The 8 are on the three cards whose clock was stepped back
(`fuse-c4096-f4a-s2` 4, `fuse-c512-f4a-s1` 2, `fuse-c512-f4b-s1` 2):
limit 1 of section 5. No file is wrong on the other nineteen.

**Item 4.** `scripts/identity-proof.sh` over the 40 images of
`fixtures/partition`, in its three modes: the same table as the build of
`69d4e02` (120 rows).

**Not measured:** chains cut on a link other than 0 on any public image
or card (unit tests hold each kind); a cut orphan on any image.
