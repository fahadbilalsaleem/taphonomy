# ADR-0029: Sets Inside Deleted exFAT Directories Are Decided as Every Deleted Set Is

* **Status:** Accepted (Appendix A, 2026-12-10)
* **Date:** 2026-12-09
* **Decision owners:** Taphonomy project; decided by the planning session
  under the decision-making the author delegated on 2026-11-13 and
  restated on 2026-12-08
* **Scope:** Deciding, and with `--recover` recovering, the usable entry
  sets inside the deleted exFAT directories that `ADR-0022` Decision K
  reads (M16)
* **Related:** `ADR-0014` Appendix F; `ADR-0019` section 4 and Appendix
  C; `ADR-0022` Decisions A, C, D, H, J, K and Appendix D; EXP-0011

---

## 1. Context

`ADR-0022` Decision K reads a deleted exFAT directory when its set is
usable, its allocation well formed, every cluster free in the bitmap and
none read before. The sets inside it are taken as deleted sets, whatever
their InUse bits say (macOS leaves them marked in use), and their
allocations are claims that condition 2 sees. None of them is decided:
each usable one is counted as a deleted set not examined, a gap, so that
M15 stayed one capability. Recovering them was named M16.

On the release build of 0.4.0, NIST's twenty exFAT images hold 27 such
sets and the Linux-made image of `ADR-0022` Appendix F holds 18; every
one of those 18 lies inside one of the image's four deleted directories,
so 0.4.0 recovers no deleted file from that image. The counts were taken
twice on 2026-12-09, from the binary's summary and from EXP-0011's
reference scan, and agree on all 21 images.

EXP-0011's reference scripts, which read deleted directories as Decision
K does and treat the sets inside as rivals, decide those 27 sets under
the rules `ADR-0022` adopted: 23 recovered right and 4 refused under
condition 2 (three of the four hold their own data), none recovered
wrong. On the Linux image the 18 files equal the published originals by
SHA-256. The reference omits the bitmap gate, the bounds and the
hand-back rule (EXP-0011, limitation 6), so it does not replace scoring
the binary (section 6).

The code keeps a set inside a deleted directory in a separate, smaller
record that carries no position and no list of the clusters its entries
lie in, so it cannot be re-read or named; it is read by a second reader
that differs from the deleted-set reader only in accepting entries marked
in use (audit of 2026-12-09 at `55943f4`).

## 2. Decisions

* **A. One path.** A usable set inside a read deleted directory is
  recorded as the deleted set every other is, with its position and its
  clusters, and decided by the same second phase (`ADR-0022` Decision C):
  conditions 4, 1, 2 and 3, the two shapes of Decision F, the bounds of
  Decision J. No second decision path and no second record type exist:
  the separate record and its reader are removed, the two readers become
  one.
* **B. In use is accepted inside, and only inside.** The second phase
  re-reads every set before deciding it and refuses one that changed
  since the walk. For a set inside a deleted directory, entries marked in
  use are accepted on the re-read as on the first read; for every other
  deleted set an entry marked in use still means the set changed, and is
  refused as now.
* **C. Condition 2 is unchanged.** The sets inside were already rivals
  with their two keys; now each also receives a verdict, judged over the
  same claims seen (`ADR-0022` Decision D). No other set's verdict
  changes.
* **D. A deleted directory read in part.** The sets read before the read
  stopped are decided like the rest; the directory stays counted as a
  deleted directory not read whole, a gap, so the volume cannot report
  its coverage complete. This is Decision D's rule (judge over the claims
  seen, count the unseen as gaps), applied as it is to a deleted
  directory that cannot be read at all. No public image measured has a
  deleted directory read in part; the case is held by a unit test.
* **E. Gaps that stay.** A deleted directory not read, or read in part;
  a set inside that is not usable, or past `Limits::deleted_sets`; a
  claim a bound left unseen: each is counted as before. A set inside
  that a bound or a change between the phases leaves undecided is
  counted as not assessed, as any deleted set is. The count "deleted sets
  not examined" no longer exists: no usable set read is left unexamined.
* **F. Names and label.** A set inside is reported and named by its
  position, as every deleted set is (`ADR-0022` Decision H:
  `p<partition>-c<cluster>-s<slot>-first-<cluster>.bin`). A position is
  unique, because no cluster is read as two directories. A recovered file
  is `UNVERIFIED` (`ADR-0022` Decision A). The report does not name the
  deleted directory a set lay in; its cluster does.
* **G. Version.** Recovering files from inside deleted directories is a
  recovery the project has not made before: the release that carries it
  is 0.5.0.

This ADR supersedes, from its acceptance, the sentences of `ADR-0022`
section 13 (Decision K) and Appendix D that say a set inside a deleted
directory is not decided and is counted as a deleted set not examined,
and `ADR-0014` Appendix F's kind for those sets. Their bodies are not
edited.

## 3. Alternatives

* **Leave M15 as it is.** Rejected: 41 deleted files on the public sets
  (23 on NIST, 18 on the Linux image) that the rules already decide right
  would stay unrecovered, and the Linux image would recover nothing.
* **A separate decision for sets inside, with their own rules.** Rejected:
  no measurement shows they need a different rule, and a second path
  could drift from the first.
* **Accept entries marked in use on every re-read.** Rejected: it would
  weaken the check that a deleted set outside a deleted directory has not
  been reused since the walk.
* **Refuse every set inside a deleted directory read in part.** Not
  adopted: it would treat the unseen remainder differently from an unread
  directory's, which Decision D already counts as a gap.

## 4. Implementation

One stage: the separate record and its reader removed, the deleted-set
reader taking a flag for a set inside, the re-read rule of Decision B,
the counters and the summary line, the documents, and
`scripts/experiments/m15-acceptance.py` and `.sh` given an optional rule
under which every set is compared, inside ones included. FAT12, FAT16
and FAT32 output is unchanged.

## 5. Not decided here

* Naming the deleted directory a set lay in, in the report.
* Deleted directories whose clusters are in use again (`/.Trashes/501`
  on eleven NIST images): they stay unread.

## 6. Acceptance

1. NIST's twenty exFAT images, with `--recover`: every file recovered
   from inside a deleted directory judged by NIST's tags, or by its
   format where NIST wrote none (`EXP-0011`'s judgement); none wrong. The
   expected figures are EXP-0011's: 23 more right, the four refused under
   condition 2.
2. The Linux image, with `--recover`: the 18 files equal the published
   originals by SHA-256, judged by a committed command against a
   committed truth table.
3. `scripts/experiments/report-diff.sh` over the 106-image set: only
   images holding a usable set inside a read deleted directory change;
   every FAT image and every exFAT image without one is unchanged.
4. `ADR-0022`'s own acceptance figures on images A and B still hold.

---

## Appendix A: acceptance (2026-12-10)

The decision was implemented in one stage, `136f734`. Section 6's items
were checked on 2026-12-10 by the planning session, under the
decision-making the author delegated on 2026-11-13 and restated on
2026-12-08, with the release build of `136f734` (sha256
`a8eca32fc4931801aa29fa228af10eceddc751d7c246e4bb5a29eda173116499`).
With this appendix the decision is accepted.

**Items 1 and 2: NIST and the Linux image.**
`scripts/experiments/m15-acceptance.sh` with its rule `moe` runs the
binary with `--recover --output` on all twenty of NIST's exFAT images and
the Linux image, and for every deleted set the scripts decide, those
inside deleted directories included, compares the binary's decision with
`exp-0011-score-nist.py`'s under rule `moe`, to which the script adds
`ADR-0022` Appendix H (the scorer predates it). Every recovered file must
equal the clusters the scanner lists and be right by ground truth:
NIST's block tags, or the format of macOS's own files; for the Linux
image, the published originals of the same directory and name.

| Images | Sets decided | Agree | Recovered | Right |
| --- | --- | --- | --- | --- |
| NIST, twenty | 761 | 761 | 679 | 679 |
| Linux | 22 | 22 | 18 | 18 |

No image fails and no recovery is wrong. `EXP-0011`'s table gives 656
recovered right on NIST under rule `moec`, which decides nothing inside
a deleted directory; the 23 more are the sets inside, and the four other
sets inside are refused under condition 2, as section 1 expected. On the
Linux image every one of the 18 files inside its four deleted directories
is recovered and equals its original by SHA-256. The originals are
forensics-samples' published files, not a committed table, as for
`ADR-0022` Appendix F. The check was shown able to fail: without Appendix
H in the script, the two `/.Trashes/._501` sets of `dfr-02` and `dfr-05`
are reported as disagreements; one changed byte of a written file, and
one decision line rewritten, each make `dfr-04` fail.

**Item 3: nothing else changes.** `scripts/experiments/report-diff.sh`
between the release build of 0.4.0 and this one, over the 106 images of
the comparison set, changes 13 images, every exit status equal: the nine
NIST images and the Linux image, one of Nordvik and Axelsson's images and
two exFAT cards made for the set's findings (`folder-deleted`, bare and
in an MBR partition), each an image whose 0.4.0 report
printed `deleted sets not examined`. On each, that line goes, new
decision lines are added, and the coverage and summary lines follow; no
decision line of 0.4.0 is removed or altered, and every FAT image is
unchanged. `scripts/identity-proof.sh` over the 40 images of
`fixtures/partition`, in its three modes, gives the same table as 0.4.0.

**Item 4: images A and B.** `tests/exfat_analysis.rs` holds `ADR-0022`
Appendix F's figures on images A and B and passes unchanged.

**Decision G revised.** The author decided on 2026-12-10 that the
release is 0.4.1, a patch: no filesystem or recovery method is added,
the sets inside were already found and reported as a gap, and the minor
version is kept for a new filesystem capability.

**Not measured:** a deleted directory read in part (held by a unit test);
deleted directories made by Windows.
