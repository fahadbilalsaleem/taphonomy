# ADR-0030: A Deleted exFAT Allocation of One Cluster Needs No Link, and the Limits of exFAT Recovery

* **Status:** Accepted (Appendix A, 2026-12-14)
* **Date:** 2026-12-14
* **Decision owners:** Taphonomy project; decided by the planning session
  under the decision-making the author delegated on 2026-11-13 and
  restated on 2026-12-08
* **Scope:** Condition 4 for a deleted exFAT set, and the reading of a
  deleted exFAT directory (`ADR-0022` Decision K), when the allocation is
  one cluster held by a FAT chain whose entry is 0; and the exFAT cases
  Taphonomy does not recover, recorded as limits
* **Related:** `ADR-0021` section 8; `ADR-0022` sections 6 and 13;
  `ADR-0029`

---

## 1. Context

A deleted exFAT set whose NoFatChain flag is 0 is held by a FAT chain.
Condition 4 follows that chain from FirstCluster for exactly the
clusters DataLength needs and requires the last entry to be the end of
the chain, `FFFFFFFFh`, which the specification makes "the only valid
value for the last FatEntry of any given cluster chain" (section 4.1.3).
Decision K reads a deleted directory only when its allocation passes the
same test.

Writers differ in what they leave in the FAT when they delete. By a
survey of their source and of published experiments (2026-12-10), the
Linux kernel driver, Samsung's sdfat, FatFs and Windows 10 keep the
chain; exfat-fuse (relan's FUSE driver) frees it to 0. On exFAT cards
written by each of the first and the last on the planning machine
(WSL2 kernel 6.18.58, exfatprogs 1.2.2, exfat-fuse 1.4.0-2; sixteen
cards, every block tagged with its file's name and block number),
exfat-fuse left one deleted directory of one
cluster, `/D` on the card `fuse-c512-s2`, with NoFatChain 0 and its FAT
entry 0: it had held two clusters, and the delete shrank it to one. The
same scenario written by the kernel driver keeps the end of the chain.
Taphonomy 0.4.1 does not read `/D`, so the seven files in it are never
decided; the volume's coverage is incomplete.

Reading one cluster needs no link: the cluster is FirstCluster. What
makes the reading safe is unchanged by the FAT entry: the cluster must
lie in the heap, be free in the bitmap (condition 1), not be claimed
later by another deleted set (condition 2), and hold data that is not
zeros (condition 3); a directory's cluster must also not have been read
before. An entry of 0 says the cluster is free, which the bitmap already
says. The end-of-chain mark was never evidence that the cluster is still
the set's: a later file written contiguous (NoFatChain 1) reuses a
cluster without writing its FAT entry, whatever value it holds. So
accepting 0 removes no protection; conditions 1 and 2 carry it, as they
did.

How often the shape occurs is shown by section 7: of the 106 images of
the comparison set and the sixteen cards, the decision changes only
`fuse-c512-s2`. Whether a one-cluster FAT entry that links on to another
cluster signals reuse is not measured here.

## 2. Decision

* **A. One cluster, entry 0.** For a deleted set, and for a deleted
  directory read under Decision K, whose NoFatChain flag is 0 and whose
  DataLength needs exactly one cluster, a FAT entry of 0 for that
  cluster passes condition 4 as the end of the chain does. The cluster
  is then read as a run of one. Every other condition and check is
  unchanged.
* **B. Nothing else is relaxed.** Any other value in that entry (1, a
  value past the heap, a link to a next cluster, the bad-cluster mark)
  is refused as now. A chain needing two clusters or more whose first
  entry is 0 is refused as now: there the zero is a missing piece of the
  chain. A live file or directory is held to section 4.1.3 as before.
* **C. Claims.** The claim of a one-cluster allocation was already that
  cluster, read without its link; it does not change.
* **D. Report.** No new line. A set decided under Decision A is reported
  as any deleted set is; a directory read under it is counted as read.
* **E. Version.** A gap closed in an existing capability: a patch.

## 3. Alternatives

* **Keep the refusal.** Rejected: the files of a deleted directory stay
  undecided where every check that protects a reading can be made.
* **Accept any freed chain by reading clusters in order from
  FirstCluster.** Rejected: for a set of more than one cluster the next
  cluster is a guess; exfat-fuse's fragmented file (`fuse-c*-s3`, `/a`)
  would be read from the wrong clusters.
* **Accept a one-cluster link to another cluster.** Not adopted: never
  seen, and a link that goes on is not the shape a freed chain leaves.

## 4. Implementation

One stage in `src/exfat_directory.rs`: condition 4 of phase 2 accepts
the link-out-of-range finding with target 0 when one cluster is needed;
`read_deleted_directory` reads such a directory as a run of one. Unit
tests for each path alone (a deleted file; a deleted directory and a
set inside it), each shown to fail with its rule removed, and tests that
a two-cluster chain starting at 0, a one-cluster link of 1, and a live
file of one cluster with entry 0 are still refused. The card builder,
inspector and judge of the sixteen cards are committed under
`scripts/experiments/`, so the acceptance figures are printed by a
committed command.

## 5. Limits: what Taphonomy does not recover on exFAT

Recorded with this decision, each with its evidence, and listed in
`KNOWN_ISSUES.md`:

1. **A set cut by a directory shrink.** exfat-fuse frees a deleted
   directory's last cluster; a set whose File entry was in the cluster
   before it has its Stream and Name entries in the freed one. The set is
   not usable and counted as a gap. On the sixteen cards the judge reports
   such a gap on the exfat-fuse cards with 512-byte clusters. A join by
   searching the heap for a free cluster that completes the set's
   checksum was considered and not adopted: it needs a search of the
   whole heap, and a 16-bit checksum can be met by another directory's
   entries by chance.
2. **Clusters in use again.** A deleted set or directory whose clusters
   another file now holds is refused, or not read, and counted. No
   metadata method recovers it.
3. **Overwritten directory entries.** When a writer reuses a deleted
   set's slots, nothing of the set survives to recover from.
4. **TexFAT.** Identified, not analysed: the specification names only
   Windows CE, and no writer since 2015 was found.
5. **Damaged deleted sets.** A deleted set whose checksum fails is not
   usable and counted as a gap; no published method shows when such a
   set can be trusted.
6. **Stale data under intact metadata.** A recovered file's clusters may
   hold older data while every record is intact; no general test exists
   in the literature, so every exFAT recovery stays `UNVERIFIED` with its
   caveat.

## 6. Not decided here

* The time rule's candidate V3 (a set whose rivals were all created and
  last modified before the set's last modification passes condition 2).
  It waits for a benchmark built to break it (exFAT cards from the kernel
  driver and exfat-fuse, files appended after others were created and
  deleted in passes, times set by hand and clocks stepped back), and gets
  its own record.
* Joining a cut set (limit 1).

## 7. Acceptance

1. `scripts/experiments/report-diff.sh` between 0.4.1 and this change,
   over the 106 images of the comparison set: no image changes.
2. The same over the sixteen cards: only `fuse-c512-s2` changes, by its
   directory `/D` read and the sets inside it decided; every exit status
   equal.
3. On the sixteen cards with `--recover`, every written file judged by
   its tags: none wrong; the six files of `/D` whose sets are usable
   recovered right.
4. `scripts/identity-proof.sh` over `fixtures/partition`: unchanged.

---

## Appendix A: acceptance (2026-12-14)

The decision was implemented in one stage, in the same commit as this
appendix. Section 7's items were checked on 2026-12-14 by the planning
session, under the decision-making the author delegated on 2026-11-13
and restated on 2026-12-08, with the release build of the change (sha256
`bb97262fac924d233aba49e2f9a5cd2e724e21025ac1756864d0a1641a01100e`)
against the release build of 0.4.1's commit `4ef0a67` (sha256
`6683b34fbe269ac03d7b14a1513193b1a88db7d470b4fb2b2c63ccddc6e3a32f`).
With this appendix the decision is accepted.

The sixteen cards were built on the planning machine by
`scripts/experiments/exfat-writer-cards.sh`, once with each writer, on
WSL2 kernel 6.18.58 with its exfat module, exfatprogs 1.2.2 and
exfat-fuse 1.4.0-2. They carry the writers' clocks, so a rebuild gives
other digests; they are judged, not compared by digest.

**Items 1 and 2.** `scripts/experiments/report-diff.sh` over the 106
images of the comparison set: no image differs. Over the sixteen cards:
one image differs, `fuse-c512-s2`, by seventeen lines, every exit status
equal. One line goes, `deleted directories unread 1`; seven decision
lines are added (the deleted directory `E` inside `/D`, and `d1` to
`d4`, `e1` and `e2`), with the coverage lines that follow them. No
decision line of 0.4.1 is removed or altered.

**Item 3.** `scripts/experiments/exfat-writer-judge.py` runs the build
with `--recover --output` on each card and judges every written file by
its tags: 44 recovered right, none wrong (0.4.1: 38, none wrong). The six
more are `/D/d1` to `/D/d4`, `/D/E/e1` and `/D/E/e2` on `fuse-c512-s2`.
`d5`, the set cut by the shrink, is counted as a gap, and the card's
coverage stays incomplete. exfat-fuse's fragmented file (`fuse-c512-s3`
and `fuse-c4096-s3`, `/a`, two clusters and more) is still refused
under condition 4. The judge was shown able to fail: with one file's size
in a truth table changed by one byte, it reports that file wrong and
exits 1.

**Item 4.** `scripts/identity-proof.sh` over the 40 images of
`fixtures/partition`, in its three modes: the same table as 0.4.1.

**Not measured:** a one-cluster FAT entry that links on to another
cluster (it stays refused); deleted directories made by other writers
that free chains.
