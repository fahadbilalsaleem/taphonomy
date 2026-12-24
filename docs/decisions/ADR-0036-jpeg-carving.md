# ADR-0036: JPEG Photos Are Recovered by Their Content, Without a Filesystem

* **Status:** Accepted (Appendix A, 2026-12-24)
* **Date:** 2026-12-23
* **Decision owners:** Taphonomy project; decided by the planning session
  on 2026-12-23 under the decision-making the author delegated on
  2026-11-13 and restated on 2026-12-08
* **Scope:** `--carve`: which bytes are taken for a JPEG, what is written,
  its level, and what the report, the coverage and the exit status say
* **Related:** `ADR-0003` sections 3 and 4; `ADR-0010` Decision B;
  `ADR-0014` Decision A and Appendix B; `ADR-0015` Decisions D and E

---

## 1. Context

Every recovery so far starts from a filesystem's own records. Where those
are gone (a card written to after a format, a damaged or unknown
filesystem) nothing is recovered, although the photos may be there. A JPEG
states its own structure (ITU-T T.81), so one can be found and checked by
its content alone.

A search for a header and a footer cannot tell a whole photo from one that
runs into other data. Decoding the entropy-coded data can, in most cases:
every code must be valid and the blocks must number what the frame header
requires. It is not proof: parts of two photos of one size and one set of
tables can decode as one.

## 2. Decision

* **A. Search.** With `--carve`, every 512-byte sector start of the whole
  image is tried for `FF D8 FF`, after the filesystem analysis and whatever
  it found. No filesystem is consulted.
* **B. Whole.** A candidate is whole if its marker segments parse, its
  Huffman tables are valid, every component's scan decodes to exactly the
  blocks its frame requires, restart markers come in order, and EOI
  follows. It ends at EOI; anything a camera appends after is not included.
* **C. Baseline and extended sequential, 8-bit, only.** Any other process
  is found and counted as not checked, never written.
* **D. Written.** With `--output`, a whole photo is written under its image
  offset and read back (`ADR-0015`). A candidate that is not whole is listed
  with the reason and where it failed, and is not written. No fragments are
  joined.
* **E. Level.** `RECONSTRUCTED`: the extent is inferred, no metadata states
  it. That it parses as a whole JPEG is printed beside the level, as
  `ADR-0003` section 4.5 keeps the two apart. The report says that parts of
  two photos can parse as one.
* **F. Coverage.** The filesystem's coverage is unchanged by carving, which
  has its own line, `incomplete` where a sector was unreadable or a bound
  was reached.
* **G. Exit status.** 0 where the whole image was searched, though no
  filesystem was analysed; otherwise as before (amends `ADR-0014`
  Appendix B.10).
* **H. Bounds.** The header bytes, the bytes of one candidate and the bytes
  read for all candidates are bounded by named constants the project chose;
  no dimension the evidence states sizes memory.
* **I. Inside a photo.** Sector starts inside a whole photo are not tried. A
  whole JPEG inside the header of one that is not whole is written and
  labelled so, because it is a thumbnail and not that photo.

## 3. Alternatives

* **Header and footer only.** Rejected: it writes photos joined to other
  files without saying so.
* **`STRUCTURALLY_VALID`.** Its definition is met, but so is
  `RECONSTRUCTED`'s, and the check cannot always tell one photo from two.
* **Write what is not whole.** Deferred: it needs its own label and a
  measure of how much of the photo is right.
* **Join fragments; progressive photos; other types.** Later stages on the
  same search.
* **Skip clusters a live file holds.** Deferred: it ties the search to a
  filesystem it exists to do without. The report says a photo may also be a
  file listed above.

## 4. Implementation

`src/jpeg.rs` (the check, no files and no filesystem), `src/carve.rs` (the
search and the writing), `--carve` in `src/main.rs`, a fuzz target.

## 5. Acceptance

1. On NIST's six CFReDS graphic carving images and Digital Forensics Tool
   Testing's images 8 and 11, judged by their published truth: every
   baseline JPEG in one piece at a sector start is written, equal to it; no
   file is written that is not one of theirs.
2. On made cards of real photos with known digests: the same, with each
   photo missed or wrong listed.
3. Without `--carve`, `scripts/identity-proof.sh` shows no change but the
   usage line.
4. Every test and gate passes, the fuzz target is replayed in CI, and the
   scoring is shown able to fail.

---

## Appendix A: acceptance (2026-12-24)

The decision was implemented in one stage, in the same commit as this
appendix. Section 5's items were checked on 2026-12-24 by the planning
session, under the decision-making the author delegated on 2026-11-13 and
restated on 2026-12-08, with the release build of the change (sha256
`a4b61f7b3abcaf0958cc1f73fbddf585b00aae570bd1cbcf37f5450f4c617df2`). Every
score is printed by `scripts/experiments/carve-score.py`. With this appendix
the decision is accepted.

**Item 1.** Expected photos are baseline, in one piece and at a sector start.

| Image | Expected | Right | Wrong | Missed |
| --- | --- | --- | --- | --- |
| CFReDS `L0_Graphic` | 1 | 1 | 0 | 0 |
| CFReDS `L1_Graphic` | 1 | 1 | 0 | 0 |
| CFReDS `L4_Graphic` | 1 | 1 | 0 | 0 |
| CFReDS `L2`, `L3` and `L5_Graphic`, each | 0 | 0 | 0 | 0 |
| DFTT 8 | 4 | 4 | 0 | 0 |
| DFTT 11 | 4 | 3 | 0 | 1 |

The photos of `L2`, `L3` and `L5` lie in pieces and are listed as not whole.
**The item is not met on DFTT 11:** `haxor2.jpg` has a damaged byte in its
header, put there by the image's author, and is listed as not whole. It is
not a baseline JPEG that parses, and the check was not changed to take it.

**Item 2, a real card.** The item asks for made cards. A card a camera wrote
was used as well: the six generations of `nps-2009-canon2` (Digital Corpora),
a 32 MB card from a Canon PowerShot SD800IS, photographed on, partly erased
and imaged six times. Its truth is each photo of the published
`files-gen6.zip` and each live photo of any generation, at every place where
all its bytes lie in one run.

| Generation | Expected | Right | Missed | Thumbnails written |
| --- | --- | --- | --- | --- |
| 1 | 36 | 36 | 0 | 0 |
| 2 | 30 | 30 | 0 | 4 |
| 3 | 29 | 29 | 0 | 4 |
| 4 | 28 | 28 | 0 | 5 |
| 5 | 25 | 25 | 0 | 6 |
| 6 | 30 | 30 | 0 | 8 |

The script counts the thumbnails as wrong, since the truth lists photos only.
Each is, byte for byte, the thumbnail inside a known photo's header. Of the 27,
24 are labelled as inside the header of a photo that is not whole (Decision
I). **Three carry no such label:** in generations 4, 5 and 6 the start of
`IMG_0001.JPG` has been overwritten and its thumbnail has not, so nothing at
the thumbnail's place says that it is one. Their size, 160x120, is printed.

**Item 2, made cards.** Two cards hold nine photos each, with gaps and back to
back: 9 of 9 right on both, none wrong. On one whose eight photos start 256
bytes into a sector none is found, as Decision A says. The cards were made
from the photos of DFTT 8, DFTT 11 and CFReDS by a generator that is not in
this repository, so they test the search and not more kinds of photo.

**Item 3.** `scripts/identity-proof.sh` over the 39 images of
`fixtures/partition` prints the same table for this build and for the one
before it (sha256
`34a419142f92d5b9182640d0c0002e8794b085387fd0cc71409d8e291956953b`), and
`scripts/experiments/report-diff.sh` finds no differing line on the 106 images
of the comparison set.

**Item 4.** Formatting, lints, documentation and every test pass, CI replays
the fuzz target, and the score counts one wrong and one missed when one digest
of a truth table is altered.

**Corrected before acceptance.** A header longer than its bound was counted as
not checked, and the search was still reported complete, against Decision F. It
now counts as a bound reached, and a test holds it.

**Not measured:** progressive photos and photos in pieces, which are found and
not written; photos of many cameras and phones; a fuzz campaign for the new
target, which so far is only replayed; speed on a large image.
