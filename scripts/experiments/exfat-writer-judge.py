#!/usr/bin/env python3
"""Judge Taphonomy's decisions on exfat-writer-cards.sh's cards by their tags (ADR-0030).

Usage: python3 -I exfat-writer-judge.py BINARY CARDS_DIR OUT_DIR
CARDS_DIR holds kernel/ and fuse/ with <card>.img and <card>.truth.tsv
(path, kind, size, deleted, clusters). OUT_DIR must not exist. For each
card the binary runs with --recover --output OUT_DIR/<card>; every
deleted-set line of its report is listed with its outcome; every written
file is judged: right if its size equals the truth size of the file its
first tag names and every 512-byte block holds that file's tag n in
order (the last block cut to size); wrong otherwise. Every deleted truth
file is then listed with what Taphonomy did with it. Prints one line per
decision and per deleted file, and a total; exits 1 if any file is wrong.
"""
import os, re, subprocess, sys

binary, cards, out = sys.argv[1:4]
if os.path.exists(out):
    sys.exit(f'FAIL {out} exists')
os.makedirs(out)
SET = re.compile(r'^\s+c(\d+) s(\d+)\s+(\S+)\s+(.*)$')
WRITTEN = re.compile(r'^\s+written (\S+) ')


def judge_file(path, truth):
    data = open(path, 'rb').read()
    m = re.match(rb'TAG (/\S+) 0', data[:512])
    if not m:
        return 'wrong', 'first block holds no tag 0'
    name = m.group(1).decode()
    row = truth.get(name)
    if row is None:
        return 'wrong', f'tag names {name}, not in the truth table'
    if row['deleted'] != 'yes':
        return 'wrong', f'holds {name}, a live file'
    size = row['size']
    if len(data) != size:
        return 'wrong', f'{name}: {len(data)} bytes, truth {size}'
    for n in range(-(-size // 512)):
        want = f'TAG {name} {n}'.encode().ljust(512)[:min(512, size - 512 * n)]
        if data[512 * n:512 * n + len(want)] != want:
            return 'wrong', f'{name}: block {n} is not its own'
    return 'right', name


totals = {'right': 0, 'wrong': 0}
for writer in ('kernel', 'fuse'):
    d = os.path.join(cards, writer)
    for img in sorted(f for f in os.listdir(d) if f.endswith('.img')):
        card = img[:-4]
        truth = {}
        for line in open(os.path.join(d, card + '.truth.tsv')):
            p, kind, size, dele, _ = line.rstrip('\n').split('\t')
            truth[p] = {'kind': kind, 'size': int(size), 'deleted': dele}
        o = os.path.join(out, card)
        os.makedirs(o)
        r = subprocess.run([binary, os.path.join(d, img), '--recover', '--output', o],
                           capture_output=True, text=True)
        lines = r.stdout.splitlines()
        cov = next((l.split()[-1] for l in lines if l.startswith('coverage')), '?')
        print(f'== {card} exit={r.returncode} coverage={cov}')
        decided = {}
        inside = False
        last = None
        for l in lines:
            if l.strip() == 'deleted entry sets':
                inside = True
                continue
            if inside and l.startswith('coverage'):
                inside = False
            if not inside:
                continue
            m = SET.match(l)
            if m:
                last = m.group(3)
                decided[last] = m.group(4)
                continue
            w = WRITTEN.match(l)
            if w and last:
                verdict, why = judge_file(w.group(1), truth)
                totals[verdict] += 1
                print(f'  RECOVERED {last}: {verdict} ({why})')
        gaps = [l.strip() for l in lines if re.match(r'^\s+(deleted sets not|claimants not|deleted directories unread|deleted sets not usable)', l)]
        for g in gaps:
            print(f'  GAP {g}')
        for p, row in sorted(truth.items()):
            if row['deleted'] != 'yes' or row['kind'] != 'f':
                continue
            base = p.rsplit('/', 1)[-1]
            print(f'  TRUTH {p} size={row["size"]}: {decided.get(base, "no decision line")}')
print(f'TOTAL recovered right {totals["right"]}, wrong {totals["wrong"]}')
sys.exit(1 if totals['wrong'] else 0)
