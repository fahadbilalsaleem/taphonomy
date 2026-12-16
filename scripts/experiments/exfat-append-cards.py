#!/usr/bin/env python3
"""exfat-append-cards.py WRITER FAMILY SEED CLUSTER OUTDIR [WORKDIR]   (run as root)
The append-and-delete benchmark of ADR-0031 (CLOUD-AD1). The cards of its
acceptance were built by this script as ad1-gen.py, which differs only in its
name, these three lines and the inspector's name (inspect.py, the same code).
Builds one 32 MiB exFAT card with the kernel driver or exfat-fuse and writes, in OUTDIR:
  NAME.img  NAME.sha256  NAME.truth.tsv (path kind size deleted clusters-when-last-live)  NAME.oplog.tsv
WRITER kernel|fuse; FAMILY f1 f2 f3a f3b f4a f4b (f4* fuse only, daemon of the later steps under libfaketime).
Every 512-byte block of every file is "TAG <path> <n>" padded with spaces; the last block is cut to the size.
A path is never reused on a card. All randomness comes from SEED, so the card is a function of its arguments
(its times are not: they come from the clock)."""
import os, random, subprocess, sys, time, hashlib, datetime

W, FAM, SEED, CS, OUT = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
WORK = sys.argv[6] if len(sys.argv) > 6 else '/tmp'
HERE = os.path.dirname(os.path.abspath(__file__))
NAME = f'{W}-c{CS}-{FAM}-s{SEED}'
IMG = f'{WORK}/{NAME}.img'
MNT = f'{WORK}/{NAME}.mnt'
rng = random.Random(f'{FAM}/{SEED}/{CS}')          # same seed, same plan, for both writers
state, truth, oplog, loop = {}, {}, [], None       # state: live files path->size
FAKE = None                                        # libfaketime spec once step 8 of F4 is reached
counter = {}


def sh(*a, **k): return subprocess.run(a, check=True, capture_output=True, text=True, **k).stdout


def now(): return f'{time.time_ns() / 1e9:.9f}'


def mount():
    global loop
    loop = sh('losetup', '-f', '--show', IMG).strip()
    os.makedirs(MNT, exist_ok=True)
    if W == 'kernel': sh('mount', '-t', 'exfat', loop, MNT)
    elif FAKE:   # libfaketime preloaded into the fuse daemon (the faketime wrapper program blocks on a daemon)
        subprocess.run(['mount.exfat-fuse', loop, MNT], check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
                       env=dict(os.environ, LD_PRELOAD='/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1', FAKETIME=FAKE, FAKETIME_DONT_FAKE_MONOTONIC='1'))
    else: sh('mount.exfat-fuse', loop, MNT)


def umount():
    sh('sync')
    sh('umount', MNT) if W == 'kernel' else sh('fusermount', '-u', MNT)
    sh('losetup', '-d', loop); sh('sync')


def snapshot():
    """Unmount, read the live entries with the inspector, remember the clusters of every live file, remount."""
    umount()
    for line in sh('python3', '-I', f'{HERE}/exfat-writer-inspect.py', IMG, 'files').splitlines():
        p, kind, size, cl = line.split('\t')
        if kind == 'f' and p in truth: truth[p]['clusters'] = cl
    mount()


def newname(prefix):
    counter[prefix] = counter.get(prefix, 0) + 1
    return f'/{prefix}{counter[prefix]:03d}'


def tag(p, a, b): return b''.join(f'TAG {p} {i}'.encode().ljust(512) for i in range(a, b))


def log(op, p, blocks, t0, t1): oplog.append(f'{op}\t{p}\t{blocks}\t{t0}\t{t1}')


def create(prefix, nclusters):
    p = newname(prefix); size = nclusters * CS; t0 = now()
    with open(MNT + p, 'wb') as f: f.write(tag(p, 0, size // 512))
    log('create', p, f'0-{size // 512 - 1}', t0, now())
    state[p] = size; truth[p] = dict(size=size, deleted='no', clusters='')
    return p


def append(p, nclusters):
    a = state[p] // 512; b = a + nclusters * CS // 512; t0 = now()
    with open(MNT + p, 'ab') as f: f.write(tag(p, a, b))
    state[p] += nclusters * CS; truth[p]['size'] = state[p]
    log('append', p, f'{a}-{b - 1}', t0, now())


def shrink(p, nclusters):
    t0 = now(); os.truncate(MNT + p, nclusters * CS)
    state[p] = nclusters * CS; truth[p]['size'] = state[p]
    log('truncate', p, f'0-{nclusters * CS // 512 - 1}', t0, now())


def delete(p):
    t0 = now(); os.unlink(MNT + p)
    truth[p]['deleted'] = 'yes'; del state[p]
    log('delete', p, '-', t0, now())


def touch(p, epoch):
    t0 = now(); sh('touch', '-m', '-d', f'@{epoch}', MNT + p)
    log(f'touch-m-@{epoch}', p, '-', t0, now())


def step(wait=3):
    sh('sync'); time.sleep(wait)


def used():
    s = os.statvfs(MNT); return 1 - s.f_bfree / s.f_blocks


def fill(target, lo=8, hi=40):
    while used() < target: create('fill', rng.randint(lo, hi))


def batch(prefix, n, lo=1, hi=8): return [create(prefix, rng.randint(lo, hi)) for _ in range(n)]


def appends(files, share=0.5, lo=1, hi=2):
    for p in rng.sample(files, int(len(files) * share)): append(p, rng.randint(lo, hi))


def hand_set(files):
    """F3: a quarter of the new files get their modification time set by hand."""
    if FAM not in ('f3a', 'f3b'): return
    off = -730 * 86400 if FAM == 'f3a' else 86400
    for p in rng.sample(files, max(1, len(files) // 4)): touch(p, int(time.time()) + off)


def f1():
    global FAKE
    alpha = batch('alpha', 16); hand_set(alpha); step()                       # 1
    appends(alpha); step()                                                   # 2
    beta = batch('beta', 16); hand_set(beta); step()                         # 3
    appends(alpha); appends(beta); step()                                    # 4
    gamma = batch('gamma', 8); hand_set(gamma); step()                       # 5
    fill(0.90); step()                                                       # 6
    named = alpha + beta + gamma
    snapshot()
    for p in rng.sample(named, len(named) // 2): delete(p)                   # 7
    step()
    if FAM.startswith('f4'):                                                 # clock steps back from step 8 on
        umount(); FAKE = '-1h' if FAM == 'f4a' else '@2000-01-01 00:00:10'; mount()
    live = [p for p in named if p in state]
    appends(live, 0.5); step()                                               # 8
    delta = batch('delta', 8); step()                                        # 9
    live = [p for p in named + delta if p in state]
    appends(live, 0.5); step()                                               # 10
    live = [p for p in named + delta if p in state]
    snapshot()
    for p in rng.sample(live, max(0, len(live) - 4)): delete(p)              # 11
    step()


def f2():
    fill(0.80); step()
    for i in range(150):
        live = [p for p in state]
        kinds = ['create'] * 3 + ['append'] * 3 + ['shrink'] * 2 + ['delete'] * 2
        k = rng.choice(kinds)
        if k == 'append' and not live: k = 'create'
        big = [p for p in live if state[p] > CS]
        if k == 'shrink' and not big: k = 'append'
        if k == 'delete' and len(live) < 2: k = 'create'
        if k == 'create': create('r', rng.randint(1, 8))
        elif k == 'append': append(rng.choice(live), rng.randint(1, 3))
        elif k == 'shrink':
            p = rng.choice(big); shrink(p, rng.randint(1, state[p] // CS - 1))
        else:
            snapshot(); delete(rng.choice(live))
        step(rng.choice([0, 1, 2, 4]))


os.makedirs(OUT, exist_ok=True)
if os.path.exists(IMG): os.unlink(IMG)
sh('truncate', '-s', '32M', IMG); sh('mkfs.exfat', '-c', str(CS), IMG)
mount()
try:
    f2() if FAM == 'f2' else f1()
finally:
    try: umount()
    except Exception as e: print('umount failed', e, file=sys.stderr)
live = {}
for line in sh('python3', '-I', f'{HERE}/exfat-writer-inspect.py', IMG, 'files').splitlines():
    p, kind, size, cl = line.split('\t')
    if kind == 'f': live[p] = (int(size), cl)
with open(f'{OUT}/{NAME}.truth.tsv', 'w') as f:
    for p, t in truth.items():
        if t['deleted'] == 'no':
            assert p in live and live[p][0] == t['size'], (p, live.get(p), t)
            t['clusters'] = live[p][1]
        else:
            assert p not in live, p
        f.write(f"{p}\tf\t{t['size']}\t{t['deleted']}\t{t['clusters']}\n")
with open(f'{OUT}/{NAME}.oplog.tsv', 'w') as f:
    f.write('op\tpath\tblocks\tt_before\tt_after\n' + '\n'.join(oplog) + '\n')
h = hashlib.sha256(open(IMG, 'rb').read()).hexdigest()
open(f'{OUT}/{NAME}.sha256', 'w').write(f'{h}  {NAME}.img\n')
subprocess.run(['cp', '--sparse=always', IMG, f'{OUT}/{NAME}.img'], check=True)
os.unlink(IMG)
print(NAME, h, os.path.getsize(f'{OUT}/{NAME}.img'), 'deleted', sum(t['deleted'] == 'yes' for t in truth.values()), 'ops', len(oplog))
