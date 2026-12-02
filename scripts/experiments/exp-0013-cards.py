#!/usr/bin/env python3
"""EXP-0013 (ADR-0026), benchmark D: builds the FatFs recovery cards and their ground truth.

Usage: exp-0013-cards.py HOST OUTDIR
  HOST    the compiled exp-0013-host.c (exp-0013-run.sh builds it)
  OUTDIR  created here; an existing OUTDIR is refused. The only place written.

For each scenario x geometry x clock variant (10 x 4 x 4 x 2 allocators = 320 cards) it writes
  <card>.img         the sparse card, made by HOST from <card>.ops
  <card>.ops         the script HOST ran (CHAIN lines included)
  <card>.truth.tsv   one row per file ever written
and, over all images, cards.sha256 (and prints that file's own digest).
The truth comes from the script and from HOST's CHAIN output, read from the
FAT structures as the card was built; never from the program under test.
Every chain is cross-checked; a mismatch is printed as a FAIL line and the
exit status is non-zero.
"""
import datetime
import hashlib
import math
import os
import random
import subprocess
import sys

HOST = None  # set from the command line in main()
# Seconds allowed for HOST on one card. The project chose this bound; it is not
# a specification. A card that exceeds it is a FAIL line. The environment
# variable exists only so a test can use a short one.
TIMEOUT = float(os.environ.get('EXP_0013_CARD_TIMEOUT', 120))
GEOMS = [('fat32', 64, 512), ('fat32', 288, 4096), ('exfat', 64, 512), ('exfat', 64, 4096)]
CLOCKS = ['mono', 'back', 'frozen', 'zero']
ALLOCS = ['first', 'next']  # FatFs allocation hint reset after DELETE, or kept
T0 = datetime.datetime(2020, 1, 1, 0, 0, 0)
SEEDS = {'D09': 20261201, 'D10': 20261202}  # fixed, printed at the start
COLUMNS = ['card', 'path', 'tagname', 'size_bytes', 'chain', 'created', 'modified',
           'deleted', 'deleted_at_step', 'intact']


def tag_block(card, tag, n):
    """The exact 512 bytes of block n of a file: the one definition of content."""
    return f'TAG {card} {tag} {n:06d}'.ljust(512, '.').encode('ascii')


def tag_of(path):
    return os.path.basename(path).split('.')[0]


# --- scenarios: a list of operations, sizes in clusters (u) -----------------
# Directories that later hold new files are made first: a new file made in a
# directory holding a deleted entry would reuse that slot and erase the entry.

def d01(u, rnd):
    return [('WRITE', '/F1.BIN', 4 * u), ('WRITE', '/F2.BIN', 6 * u),
            ('WRITE', '/F3.BIN', 5 * u), ('DELETE', '/F2.BIN')]


def d02(u, rnd):
    return [('WRITE', '/A.BIN', 4 * u), ('WRITE', '/L.BIN', 3 * u),
            ('APPEND', '/A.BIN', 4 * u), ('DELETE', '/A.BIN')]


def d02d(u, rnd):
    return d02(u, rnd) + [('DELETE', '/L.BIN')]


def d03(u, rnd):
    ops = [('WRITE', '/A.BIN', 3 * u)]
    for i in range(1, 5):
        ops += [('WRITE', f'/L{i}.BIN', 2 * u), ('APPEND', '/A.BIN', 3 * u)]
    return ops + [('DELETE', '/A.BIN')]


def d05(u, rnd):
    return [('WRITE', '/A.BIN', 3 * u), ('WRITE', '/B.BIN', 3 * u), ('WRITE', '/C.BIN', 3 * u),
            ('APPEND', '/A.BIN', 3 * u), ('APPEND', '/B.BIN', 3 * u), ('APPEND', '/C.BIN', 3 * u),
            ('APPEND', '/A.BIN', 2 * u), ('APPEND', '/B.BIN', 2 * u),
            ('DELETE', '/A.BIN'), ('DELETE', '/B.BIN'), ('DELETE', '/C.BIN')]


def d07(u, rnd):
    return [('MKDIR', '/DB'), ('MKDIR', '/DA'),
            ('WRITE', '/DB/B.BIN', 8 * u), ('DELETE', '/DB/B.BIN'),
            ('WRITE', '/DA/A.BIN', 4 * u), ('DELETE', '/DA/A.BIN')]


def d07m(u, rnd):
    # P (live) takes X's gap and the first half of B's old run, so A starts in
    # the middle of that run.
    return [('MKDIR', '/DB'), ('MKDIR', '/DA'), ('MKDIR', '/DP'),
            ('WRITE', '/X.BIN', 4 * u), ('WRITE', '/DB/B.BIN', 8 * u),
            ('DELETE', '/X.BIN'), ('DELETE', '/DB/B.BIN'),
            ('WRITE', '/DP/P.BIN', 8 * u), ('WRITE', '/DA/A.BIN', 3 * u),
            ('DELETE', '/DA/A.BIN')]


def d08(u, rnd):
    ops = [('MKDIR', '/DN'), ('WRITE', '/F1.BIN', 4 * u), ('WRITE', '/F2.BIN', 3 * u),
           ('WRITE', '/F3.BIN', 5 * u), ('WRITE', '/F4.BIN', 4 * u)]
    ops += [('DELETE', f'/F{i}.BIN') for i in (1, 2, 3, 4)]
    ops += [('WRITE', '/DN/N1.BIN', 2 * u), ('WRITE', '/DN/N2.BIN', 5 * u),
            ('WRITE', '/DN/N3.BIN', 3 * u)]
    return ops + [('DELETE', f'/DN/N{i}.BIN') for i in (1, 2, 3)]


def d09(u, rnd):
    ops = [('MKDIR', '/S')]
    sizes = [rnd.randint(1, 40) for _ in range(200)]
    ops += [('WRITE', f'/S/F{i:03d}.BIN', n) for i, n in enumerate(sizes)]
    return ops + [('DELETE', f'/S/F{i:03d}.BIN') for i in range(200) if i % 3 == 2]


def d10(u, rnd):
    ops = d09(u, rnd)
    ops.insert(1, ('MKDIR', '/N'))
    ops += [('WRITE', f'/N/G{i:02d}.BIN', rnd.randint(1, 40)) for i in range(30)]
    return ops + [('DELETE', f'/N/G{i:02d}.BIN') for i in range(30)]


# Sizes: d01..d08 give clusters (multiplied by u = blocks per cluster);
# d09, d10 give blocks directly (partial last clusters).
SCENARIOS = [('D01', d01), ('D02', d02), ('D02d', d02d), ('D03', d03), ('D05', d05),
             ('D07', d07), ('D07m', d07m), ('D08', d08), ('D09', d09), ('D10', d10)]


# --- script, clock and truth model ------------------------------------------

def clock_text(cur):
    return 'ZERO' if cur is None else cur.strftime('%Y-%m-%d %H:%M:%S')


def build_script(card, fs, mb, cluster, ops, variant):
    """Returns (script lines, files model). Files are keyed by path, in order of creation."""
    lines, files = [], {}
    cur = None if variant == 'zero' else T0
    lines += [f'CLOCK {clock_text(cur)}', f'MKFS {fs} {mb} {cluster}']
    half = len(ops) // 2
    for step, op in enumerate(ops):
        kind, path = op[0], op[1]
        if variant == 'back' and step == half:
            cur -= datetime.timedelta(days=1)
            lines.append(f'CLOCK {clock_text(cur)}')
        if kind in ('WRITE', 'APPEND') and variant in ('mono', 'back'):
            cur += datetime.timedelta(seconds=60)
            lines.append(f'CLOCK {clock_text(cur)}')
        if kind == 'MKDIR':
            lines.append(f'MKDIR {path}')
        elif kind == 'WRITE':
            files[path] = dict(tag=tag_of(path), blocks=op[2], created=clock_text(cur),
                               modified=clock_text(cur), deleted=False, step='', chain=None)
            lines.append(f'WRITE {path} {op[2]} {tag_of(path)}')
        elif kind == 'APPEND':
            files[path]['blocks'] += op[2]
            files[path]['modified'] = clock_text(cur)
            lines.append(f'APPEND {path} {op[2]} {tag_of(path)}')
        elif kind == 'DELETE':
            lines += [f'CHAIN {path}', f'DELETE {path}']
            files[path]['deleted'] = True
            files[path]['step'] = step
        else:
            raise ValueError(op)
    lines += [f'CHAIN {p}' for p, f in files.items() if not f['deleted']]
    return lines, files


def run_host(img, lines, alloc):
    try:
        r = subprocess.run([HOST, img, alloc], input='\n'.join(lines) + '\n', capture_output=True,
                           text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return 'timeout', '', f'no result after {TIMEOUT} s'  # make_card turns this into a FAIL line
    return r.returncode, r.stdout, r.stderr


def parse_host(stdout):
    geom, chains, checks = None, {}, {}
    for line in stdout.splitlines():
        w = line.split()
        if w[0] == 'GEOM':
            geom = dict(zip(w[2::2], map(int, w[3::2])))
        elif w[0] == 'CHAIN':
            chains.setdefault(w[1], []).append([int(x) for x in w[2:]])
        elif w[0] == 'CHECK':
            checks.setdefault(w[1], []).append(w[2:])
    return geom, chains, checks


def intact_on_image(img, card, geom, f):
    """True when every cluster of the file's chain still holds its own tagged blocks."""
    k = geom['csize']
    with open(img, 'rb') as fh:
        for b in range(f['blocks']):
            c = f['chain'][b // k]
            fh.seek((geom['database'] + (c - 2) * k + b % k) * 512)
            if fh.read(512) != tag_block(card, f['tag'], b):
                return False
    return True


def make_card(outdir, scen, build, geom_key, variant, alloc, rnd_seed):
    fs, mb, cluster = geom_key
    card = f'{scen}-{fs}-{cluster}-{variant}-{alloc}'
    img = os.path.join(outdir, card + '.img')
    cardname = card + '.img'
    ops = build(cluster // 512, random.Random(rnd_seed))
    lines, files = build_script(cardname, fs, mb, cluster, ops, variant)
    with open(os.path.join(outdir, card + '.ops'), 'w') as fh:
        fh.write('\n'.join(lines) + '\n')
    fails = []
    rc, out, err = run_host(img, lines, alloc)
    if rc != 0:
        return card, [f'FAIL {card}: host exit {rc}: {err.strip()}']
    geom, chains, checks = parse_host(out)
    per_path_idx = {}
    for path, f in files.items():
        # A path is written once per card, so the CHAIN seen is the only one.
        got = chains.get(path, [])
        if len(got) != 1:
            fails.append(f'FAIL {card}: {path}: {len(got)} CHAIN lines')
            f['chain'] = []
            continue
        f['chain'] = got[0]
        want_len = math.ceil(f['blocks'] * 512 / cluster)
        if len(f['chain']) != want_len:
            fails.append(f'FAIL {card}: {path}: chain has {len(f["chain"])} clusters, size needs {want_len}')
        chk = checks.get(path, [['?', '?']])[0]
        if chk[0] != f['tag'] or chk[1] != 'ok':
            fails.append(f'FAIL {card}: {path}: tag check {chk}')
    rows = []
    for path, f in files.items():
        ok = (len(f['chain']) == math.ceil(f['blocks'] * 512 / cluster)
              and intact_on_image(img, cardname, geom, f))
        rows.append([cardname, path, f['tag'], f['blocks'] * 512,
                     ','.join(map(str, f['chain'])), f['created'], f['modified'],
                     'yes' if f['deleted'] else 'no', f['step'], 'yes' if ok else 'no'])
        if not f['deleted'] and not ok:
            fails.append(f'FAIL {card}: {path}: live file is not intact')
    with open(os.path.join(outdir, card + '.truth.tsv'), 'w') as fh:
        fh.write('\t'.join(COLUMNS) + '\n')
        for r in rows:
            fh.write('\t'.join(map(str, r)) + '\n')
    return card, fails


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while chunk := fh.read(1 << 22):
            h.update(chunk)
    return h.hexdigest()


def main():
    global HOST
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    HOST, outdir = sys.argv[1], sys.argv[2]
    if os.path.exists(outdir):
        sys.exit(f'refusing: {outdir} exists')
    if not os.path.exists(HOST):
        sys.exit(f'{HOST} not built')
    os.makedirs(outdir)
    print('seeds', ' '.join(f'{k}={v}' for k, v in SEEDS.items()))
    fails, cards = [], []
    for scen, build in SCENARIOS:
        for g in GEOMS:
            for v in CLOCKS:
                for a in ALLOCS:
                    card, f = make_card(outdir, scen, build, g, v, a, SEEDS.get(scen, 0))
                    cards.append(card)
                    fails += f
    with open(os.path.join(outdir, 'cards.sha256'), 'w') as fh:
        for card in sorted(cards):
            if not os.path.exists(os.path.join(outdir, card + '.img')):
                continue  # HOST failed or timed out before creating it; its FAIL line is printed below
            fh.write(f'{sha256_file(os.path.join(outdir, card + ".img"))}  {card}.img\n')
    print(len(cards), 'cards;', len(fails), 'FAIL lines')
    for f in fails:
        print(f)
    print('cards.sha256 digest', sha256_file(os.path.join(outdir, 'cards.sha256')))
    sys.exit(1 if fails else 0)


main()
