#!/usr/bin/env python3
"""exp-0014-compare.py: EXP-0014, ADR-0028 Decision H.

Joins Taphonomy's per-entry judgements (exp-0013-score.py's own functions)
with The Sleuth Kit's (exp-0014-skip-rule.py's TSV) and prints the tables.

Usage: python3 -I exp-0014-compare.py SCORER BINARY LABEL CARDS_DIR TAPHONOMY_DIR SKIP_TSV [LABEL ...]
  SCORER         scripts/experiments/exp-0013-score.py; executed with its final
                 `main()` call cut off, so its parse_report / map_entries / judge /
                 score_card are the repository's own
  BINARY         the Taphonomy binary the scorer ran
  LABEL          "FatFs" or "mtools" (the label decides the writer column), then
  CARDS_DIR      the cards (only .img names containing "fat32" are joined)
  TAPHONOMY_DIR  the OUTDIR exp-0013-score.py wrote for those cards
  SKIP_TSV       the OUT_TSV exp-0014-skip-rule.py wrote for those cards
  The last four may repeat, one group per card set.
Standard library only. Prints the tables to standard output; writes no file.
"""
import collections
import csv
import os
import re
import sys

if len(sys.argv) < 7 or (len(sys.argv) - 3) % 4:
    sys.exit(__doc__)
SCORER, BIN = sys.argv[1], sys.argv[2]
SETS = [tuple(sys.argv[i:i + 4]) for i in range(3, len(sys.argv), 4)]  # label, cards dir, taphonomy outdir, TSK tsv
src = open(SCORER).read()
assert src.rstrip().endswith("\nmain()")
ns = {"__name__": "scorer"}
exec(compile(src.rstrip()[:-len("main()")], SCORER, "exec"), ns)
score_card = ns["score_card"]


def tsk_rows(tsv):
    d = {}
    for r in csv.DictReader(open(tsv, newline=""), delimiter="\t"):
        m = re.search(r"\[(.*)\]$", r["path"])
        if m:
            d[(r["card"], m.group(1))] = r
    return d


def main():
    rows = []  # one per truth-deleted row
    for label, cdir, tdir, tsv in SETS:
        tsk = tsk_rows(tsv)
        names = sorted(f[:-4] for f in os.listdir(cdir) if f.endswith(".img") and "fat32" in f)
        for n in names:
            r = score_card(BIN, cdir, tdir, n)
            for path, v, _reason in r["rows"]:  # judged entries, then the truth rows the report missed
                rows.append((label, n, path, v, tsk.get((n, path))))
            if r["res"]["today"]["extra"]:
                print("NOTE %s: %d extra entries (listed by Taphonomy, matching no truth row)" % (n, r["res"]["today"]["extra"]), file=sys.stderr)
    return rows


def writer_of(label, card):
    if label == "mtools":
        return "mtools"
    return "FatFs " + card.split("-")[4]


def table(title, subset):
    t = collections.Counter(); k = collections.Counter()
    for label, card, path, v, tr in subset:
        t["right" if v == "right" else "wrong" if v == "wrong" else "refused/nothing"] += 1
        tv = tr["tsk_verdict"] if tr else "nothing"
        k["right" if tv == "right" else "wrong" if tv == "wrong" else "refused/nothing"] += 1
    out = [title, "", "| rule | right | wrong | refused or nothing | total |", "| --- | --- | --- | --- | --- |"]
    out.append("| Taphonomy 0.3.1 | %d | %d | %d | %d |" % (t["right"], t["wrong"], t["refused/nothing"], sum(t.values())))
    out.append("| The Sleuth Kit `icat -r` | %d | %d | %d | %d |" % (k["right"], k["wrong"], k["refused/nothing"], sum(k.values())))
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    rows = main()
    print(len(rows), "truth-deleted rows joined")
    out = []
    for w in ["FatFs first", "FatFs next", "mtools"]:
        out.append(table("### " + w, [x for x in rows if writer_of(x[0], x[1]) == w]))
    out.append(table("### Total", rows))
    dis = [x for x in rows if (x[3] == "right") != ((x[4]["tsk_verdict"] if x[4] else "nothing") == "right") or (x[3] == "wrong") != ((x[4]["tsk_verdict"] if x[4] else "nothing") == "wrong")]
    g = collections.Counter()
    for label, card, path, v, tr in dis:
        g[(card.split("-")[0], writer_of(label, card), v, tr["tsk_verdict"] if tr else "nothing")] += 1
    out.append("### Entries the two judge differently, by scenario\n\n| scenario | writer | Taphonomy | The Sleuth Kit | entries |\n| --- | --- | --- | --- | --- |")
    for (s, w, v, tv), c in sorted(g.items()):
        out.append("| %s | %s | %s | %s | %d |" % (s, w, v, tv, c))
    out.append("")
    out.append("(%d entries differ in all.)" % len(dis))
    # The same entries summed over scenarios and writers, by each side's
    # verdict, so the record's totals are printed and not added by hand.
    both = collections.Counter((v, tr["tsk_verdict"] if tr else "nothing") for _, _, _, v, tr in dis)
    out.append("")
    out.append("Differing entries by verdict (Taphonomy / The Sleuth Kit):")
    for (v, tv), c in sorted(both.items()):
        out.append("  %s / %s: %d" % (v, tv, c))
    text = "\n".join(out)
    print(text)
