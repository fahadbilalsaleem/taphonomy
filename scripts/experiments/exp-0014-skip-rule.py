#!/usr/bin/env python3
"""exp-0014-skip-rule.py: EXP-0014, ADR-0028 Decision H.

Writes down The Sleuth Kit's deleted-file rule for FAT32, checks it against
`icat -r` and `istat`, and judges `icat -r` on every card.

Usage: python3 -I exp-0014-skip-rule.py CARDS_DIR OUT_TSV WRONG_DIR
  CARDS_DIR  holds <card>.img and <card>.truth.tsv (the cards of
             exp-0013-cards.py or exp-0013-mtools-cards.py); every .img is scored
  OUT_TSV    one row per deleted file entry; OUT_TSV.problems lists every
             disagreement between the reader and `fls -d`, and every unmapped entry
  WRONG_DIR  created if absent; receives the bytes of each file `icat -r` gets wrong
Standard library only. Cards are opened read-only. For every deleted file entry
of a card:

  rule    the run the rule takes, from the card's final FAT: the first cluster
          free, then free clusters onward are taken, allocated ones skipped,
          until the size is covered; if the first cluster is allocated, that
          one cluster only (observed on `icat -r`, not read from its source);
          the bytes it reads, trimmed to size
  tsk     `icat -r` bytes and `istat` sectors at the partition offset: 0 when
          sector 0 is a FAT boot sector (the mtools cards), else the one MBR
          partition (the FatFs cards, sector 63)
  truth   judged as exp-0013-score.py judges: right iff bytes equal the file's
          own tagged content generated from card name, tagname and size
"""
import csv
import hashlib
import os
import re
import struct
import subprocess
import sys

SECTOR = 512


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def tag_block(card, tag, n):
    return f"TAG {card} {tag} {n:06d}".ljust(512, ".").encode("ascii")


def expected_bytes(card, tag, size):
    return b"".join(tag_block(card, tag, b) for b in range(size // 512))


class Fat32:
    def __init__(self, path, start=0):
        self.f = open(path, "rb")  # read-only
        self.base = start * SECTOR
        bs = self.read_bytes(0, 512)
        if bs[510:512] != b"\x55\xaa" or u16(bs, 17) != 0 or u16(bs, 22) != 0:
            raise ValueError("not FAT32")
        self.bps = u16(bs, 11)
        self.spc = bs[13]
        self.rsvd = u16(bs, 14)
        self.nfats = bs[16]
        self.fatsz = u32(bs, 36)
        self.root = u32(bs, 44)
        self.totsec = u32(bs, 32)
        assert self.bps == SECTOR
        self.data_start = self.rsvd + self.nfats * self.fatsz
        self.clusters = (self.totsec - self.data_start) // self.spc
        fat = self.read_bytes(self.rsvd * SECTOR, self.fatsz * SECTOR)
        self.fat = struct.unpack("<%dI" % (len(fat) // 4), fat)
        self.csize = self.spc * SECTOR

    def read_bytes(self, off, n):
        self.f.seek(self.base + off)
        d = self.f.read(n)
        if len(d) != n:
            raise IOError("short read")
        return d

    def clus_off(self, c):
        return (self.data_start + (c - 2) * self.spc) * SECTOR

    def read_cluster(self, c):
        return self.read_bytes(self.clus_off(c), self.csize)

    def get(self, c):
        return self.fat[c] & 0x0FFFFFFF

    def valid(self, c):
        return 2 <= c < self.clusters + 2

    def chain(self, first):
        out, seen, c = [], set(), first
        while self.valid(c) and c not in seen:
            seen.add(c)
            out.append(c)
            c = self.get(c)
            if c >= 0x0FFFFFF8:
                break
        return out


def rule_run(fs, first, size):
    """The rule: first cluster free, then free clusters onward, skipping allocated, until size is covered."""
    need = (size + fs.csize - 1) // fs.csize
    if need == 0:
        return []
    if not fs.valid(first):
        return None
    if fs.get(first) != 0:
        # Observed, not read from the source: when the first cluster is allocated (to
        # another file), icat -r returns that one cluster and the run ends (16 entries, D07m).
        return [first]
    run, c = [], first
    while len(run) < need and c < fs.clusters + 2:
        if fs.get(c) == 0:
            run.append(c)
        c += 1
    return run


def entries_of(fs):
    """Every deleted 8.3 file entry, with TSK's inode number computed from its position."""
    out = []
    work = [("/", fs.chain(fs.root), False)]
    seen = set()
    notes = []
    while work:
        path, chain, deleted_dir = work.pop(0)
        for ci, c in enumerate(chain):
            data = fs.read_cluster(c)
            for slot in range(len(data) // 32):
                e = data[slot * 32:slot * 32 + 32]
                b0, attr = e[0], e[11]
                if b0 == 0x00 or attr == 0x0F or b0 == 0x2E:
                    continue
                sect = fs.data_start + (c - 2) * fs.spc + slot // 16
                inum = (sect - fs.data_start) * 16 + (slot % 16) + 3
                first = (u16(e, 20) << 16) | u16(e, 26)
                size = u32(e, 28)
                deleted = b0 == 0xE5
                name = bytes([0x5F if deleted else (0xE5 if b0 == 5 else b0)]) + e[1:8]
                base = name.decode("cp437").rstrip(" ")
                ext = e[8:11].decode("cp437").rstrip(" ")
                short = base + ("." + ext if ext else "")
                if attr & 0x08:
                    continue
                if attr & 0x10:
                    if first in seen or not fs.valid(first):
                        continue
                    seen.add(first)
                    if deleted:
                        if fs.get(first) != 0:
                            notes.append("deleted dir %s%s: first cluster %d allocated, not descended" % (path, short, first))
                            continue
                        work.append((path.rstrip("/") + "/" + short, [first], True))
                    else:
                        work.append((path.rstrip("/") + "/" + short, fs.chain(first), False))
                    continue
                if deleted:
                    out.append(dict(dir=path, short=short, slot=slot, inum=inum, first=first, size=size, in_deleted_dir=deleted_dir))
    return out, notes


def card_offset(img):
    """Partition start in sectors: 0 when sector 0 is a FAT boot sector, else the one MBR partition."""
    b = open(img, "rb").read(512)
    if b[0] in (0xEB, 0xE9):
        return 0
    parts = [struct.unpack_from("<I", b, 446 + 16 * i + 8)[0] for i in range(4) if b[446 + 16 * i + 4]]
    if len(parts) != 1 or b[510:512] != b"\x55\xaa":
        raise ValueError("%s: cannot decide the partition offset" % img)
    return parts[0]


def tsk_deleted(img, off):
    r = subprocess.run(["fls", "-r", "-d", "-p", "-o", str(off), img], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    res = {}
    for ln in r.stdout.splitlines():
        m = re.match(r"([a-zA-Z-]/[a-zA-Z-]) \* (\d+)(?:\(.*?\))?:\t(.*)$", ln)
        if m:
            res[int(m.group(2))] = (m.group(1), m.group(3))
    return res, r.stderr.strip()


def istat_sectors(img, off, inum):
    r = subprocess.run(["istat", "-o", str(off), img, str(inum)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    txt = r.stdout.split("Sectors:", 1)
    if len(txt) < 2:
        return None
    # istat can print an error line after "Sectors:" (seen on mtools cards); record it, do not crash
    toks = txt[1].split()
    return [int(x) for x in toks] if all(x.lstrip("-").isdigit() for x in toks) else None


def load_truth(path):
    with open(path, newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter="\t"))
    for r in rows:
        r["chain"] = [int(c) for c in r["chain"].split(",")] if r["chain"] else []
        r["size"] = int(r["size_bytes"])
    return rows


def wild_match(short, truth_base):
    return len(short) == len(truth_base) and short[1:] == truth_base[1:] and (short[0] == "_" or short[0] == truth_base[0])


def main():
    cards_dir, out_tsv, wrong_dir = sys.argv[1:4]
    os.makedirs(wrong_dir, exist_ok=True)
    cols = ["card", "scenario", "path", "inum", "first", "size", "truth_chain", "rule_run", "istat_clusters", "tsk_verdict", "tsk_len",
            "tsk_sha256", "rule_equals_icat", "istat_equals_rule", "tsk_listed", "notes", "first_free"]
    names = sorted(f[:-4] for f in os.listdir(cards_dir) if f.endswith(".img"))
    out = csv.writer(open(out_tsv, "w", newline=""), delimiter="\t")
    out.writerow(cols)
    problems = []
    for name in names:
        img = os.path.join(cards_dir, name + ".img")
        off = card_offset(img)
        fs = Fat32(img, off)
        mine, dnotes = entries_of(fs)
        tsk, tsk_err = tsk_deleted(img, off)
        truth = [r for r in load_truth(os.path.join(cards_dir, name + ".truth.tsv")) if r["deleted"] == "yes"]
        if tsk_err:
            problems.append("%s: fls stderr %s" % (name, tsk_err))
        for n in dnotes:
            problems.append("%s: %s" % (name, n))
        my_inums = {e["inum"] for e in mine}
        for i in sorted(set(tsk) - my_inums):
            problems.append("%s: fls lists inode %d (%s) that the reader does not: %s" % (name, i, tsk[i][0], tsk[i][1]))
        for i in sorted(my_inums - set(tsk)):
            problems.append("%s: reader finds deleted file inode %d that fls -d does not list" % (name, i))
        used = set()
        for e in mine:
            cand = [r for r in truth if r["chain"][:1] == [e["first"]] and r["size"] == e["size"]
                    and wild_match(e["short"], os.path.basename(r["path"])) and id(r) not in used]
            note = ""
            if len(cand) != 1:
                problems.append("%s: entry %s%s inode %d first %d size %d maps to %d truth rows" % (name, e["dir"], e["short"], e["inum"], e["first"], e["size"], len(cand)))
                out.writerow([name, name.split("-")[0], e["dir"].rstrip("/") + "/" + e["short"], e["inum"], e["first"], e["size"], "", "", "", "unmapped", "", "", "", "", e["inum"] in tsk, "", ""])
                continue
            r = cand[0]
            used.add(id(r))
            run = rule_run(fs, e["first"], e["size"])
            first_free = fs.valid(e["first"]) and fs.get(e["first"]) == 0
            rule_bytes = b"" if run is None else b"".join(fs.read_cluster(c) for c in run)[:e["size"]]
            p = subprocess.run(["icat", "-r", "-o", str(off), img, str(e["inum"])], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            got = p.stdout
            want = expected_bytes(name + ".img", r["tagname"], r["size"])
            if p.returncode != 0 or not got:
                verdict = "nothing"
            else:
                verdict = "right" if got == want else "wrong"
            sectors = istat_sectors(img, off, e["inum"]) if e["inum"] in tsk else None
            ist_clusters = None
            if sectors is not None:
                # istat pads the sectors of the last cluster past the file's size with 0
                ist_clusters = sorted({(s - fs.data_start) // fs.spc + 2 for s in sectors if s != 0})
            rule_eq = got == rule_bytes
            ist_eq = (ist_clusters == (run or [])) if sectors is not None else None
            if not rule_eq:
                note = "rule bytes differ from icat (rule len %d, icat len %d, rc %d)" % (len(rule_bytes), len(got), p.returncode)
            if verdict == "wrong":
                open(os.path.join(wrong_dir, "%s-inode%d.bin" % (name, e["inum"])), "wb").write(got)
            out.writerow([name, name.split("-")[0], e["dir"].rstrip("/") + "/" + e["short"] + " [" + r["path"] + "]", e["inum"], e["first"], e["size"],
                          ",".join(map(str, r["chain"])), "none" if run is None else ",".join(map(str, run)),
                          "" if ist_clusters is None else ",".join(map(str, ist_clusters)), verdict, len(got),
                          hashlib.sha256(got).hexdigest() if got else "", rule_eq, ist_eq, e["inum"] in tsk, note, first_free])
        for r in truth:
            if id(r) not in used:
                problems.append("%s: truth row deleted but no reader entry: %s" % (name, r["path"]))
    with open(out_tsv + ".problems", "w") as fh:
        fh.write("\n".join(problems) + ("\n" if problems else ""))
    print(len(names), "cards;", len(problems), "problem lines")


main()
