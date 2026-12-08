#!/usr/bin/env python3
"""exp-0013-mtools-cards.py: benchmark D, second writer. Builds FAT32 cards with mtools and
their ground truth, for EXP-0013 Appendix A (ADR-0026).

Usage: exp-0013-mtools-cards.py [--fat 12|16|32] OUTDIR
  OUTDIR  created here; an existing OUTDIR is refused. The only place written.
  --fat   the FAT type of every card (default 32, which gives the cards this script always
          gave, byte for byte). 16 and 12 use the geometries of GEOMS_BY_FAT; a scenario that
          cannot fit a volume is skipped, with the reason printed (ADR-0028 Appendix A).

For each scenario x geometry x clock (10 x 2 x 4 = 80 cards) it writes, in the formats
of exp-0013-cards.py,
  <card>.img         the sparse card (mkfs.vfat --invariant, then mcopy, mdel, mmd)
  <card>.ops         the operations and the literal command of each
  <card>.truth.tsv   one row per file ever written
and, over all images, cards.sha256 (and prints that file's own digest).
Card names end -mtools. The writer is next-fit: it continues after its last
allocation and wraps only at the end of the volume. To make a file that the writer
fragments, a scenario writes temporary files G<n> in /T, fills every remaining
cluster with /FILLER.BIN (zeros, the one untagged file: tagged content would make
every image dense), frees the temporary files, and writes a larger file, which then
lands in the freed gaps. The temporary files stay in the truth as deleted files.
Every chain comes from mshowfat and is compared with the tagged content on the image;
creation times are read back from the directory entries. A mismatch is a FAIL line and
the exit status is non-zero. No byte of an image is written by this script.
"""
import datetime
import hashlib
import math
import os
import random
import re
import struct
import subprocess
import sys

LIB = '/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1'
TIMEOUT = 300  # seconds for one mtools or mkfs call; a chosen bound, not a specification
# (fs, MiB, cluster bytes, mkfs.vfat sectors per cluster). 4 KiB clusters need 288 MiB:
# FAT32 needs at least 65,525 clusters.
GEOMS = [(64, 512, 1), (288, 4096, 8)]
# ADR-0028 Appendix A. The specification types a volume by its cluster count: FAT12 below 4,085, FAT16
# from 4,085 to 65,524, FAT32 from 65,525. Each geometry below is kept at least MARGIN
# clusters from the boundary of its type, and its cluster count is computed from the boot
# sector after mkfs.vfat (printed, and a FAIL if outside). FAT16: 30 MiB of 512-byte
# clusters (about 61,000, under 65,524 which is 32 MiB) and 64 MiB of 4 KiB clusters
# (about 16,000). FAT12: 2 MiB of 512-byte clusters (about 4,040, the most mkfs.vfat makes
# under the boundary in whole MiB) and 15 MiB of 4 KiB clusters (about 3,800).
GEOMS_BY_FAT = {32: GEOMS, 16: [(30, 512, 1), (64, 4096, 8)], 12: [(2, 512, 1), (15, 4096, 8)]}
MARGIN = 16
FAT = 32  # set from --fat in main(); the type of every card of this run
CLOCKS = ['mono', 'back', 'frozen', 'zero']
T0 = datetime.datetime(2020, 1, 1, 0, 0, 0)
FAT_EPOCH = datetime.datetime(1980, 1, 1, 0, 0, 0)  # the earliest time FAT stores
SEEDS = {'D09': 20261201, 'D10': 20261202}  # the seeds of exp-0013-cards.py
COLUMNS = ['card', 'path', 'tagname', 'size_bytes', 'chain', 'created', 'modified',
           'deleted', 'deleted_at_step', 'intact']


def tag_block(card, tag, n):
    return f'TAG {card} {tag} {n:06d}'.ljust(512, '.').encode('ascii')


def tag_of(path):
    return os.path.basename(path).split('.')[0]


# --- scenarios: operations; sizes in clusters (times u blocks per cluster) ---
# MKDIR first (a directory made later would take a freed gap). G<n> are the temporary
# files that make a gap; FILL fills every remaining cluster so the writer must wrap.

def gap(i, n):
    return ('WRITE', f'/T/G{i}.BIN', n)


def d01(u, rnd):
    return [('WRITE', '/F1.BIN', 4 * u), ('WRITE', '/F2.BIN', 6 * u),
            ('WRITE', '/F3.BIN', 5 * u), ('DELETE', '/F2.BIN')]


def d02(u, rnd):
    return [('MKDIR', '/T'), gap(1, 4 * u), ('WRITE', '/L.BIN', 3 * u), gap(2, 4 * u), ('FILL',),
            ('DELETE', '/T/G1.BIN'), ('DELETE', '/T/G2.BIN'),
            ('WRITE', '/A.BIN', 8 * u), ('DELETE', '/A.BIN')]


def d02d(u, rnd):
    return d02(u, rnd) + [('DELETE', '/L.BIN')]


def d03(u, rnd):
    ops = [('MKDIR', '/T'), gap(1, 3 * u)]
    for i in range(1, 5):
        ops += [('WRITE', f'/L{i}.BIN', 2 * u), gap(i + 1, 3 * u)]
    ops.append(('FILL',))
    ops += [('DELETE', f'/T/G{i}.BIN') for i in range(1, 6)]
    return ops + [('WRITE', '/A.BIN', 15 * u), ('DELETE', '/A.BIN')]


def d05(u, rnd):
    # Slots p1..p8 in disk order; A takes p1, p4, p7, B p2, p5, p8, C p3, p6.
    sizes = [3, 3, 3, 3, 3, 3, 2, 2]
    ops = [('MKDIR', '/T')] + [gap(i + 1, s * u) for i, s in enumerate(sizes)] + [('FILL',)]
    for name, slots, total in (('A', (1, 4, 7), 8), ('B', (2, 5, 8), 8), ('C', (3, 6), 6)):
        ops += [('DELETE', f'/T/G{i}.BIN') for i in slots]
        ops.append(('WRITE', f'/{name}.BIN', total * u))
    return ops + [('DELETE', '/A.BIN'), ('DELETE', '/B.BIN'), ('DELETE', '/C.BIN')]


def d07(u, rnd):
    return [('MKDIR', '/DB'), ('MKDIR', '/DA'), ('WRITE', '/DB/B.BIN', 8 * u), ('FILL',),
            ('DELETE', '/DB/B.BIN'), ('WRITE', '/DA/A.BIN', 4 * u), ('DELETE', '/DA/A.BIN')]


def d07m(u, rnd):
    return [('MKDIR', '/DB'), ('MKDIR', '/DA'), ('MKDIR', '/DP'),
            ('WRITE', '/X.BIN', 4 * u), ('WRITE', '/DB/B.BIN', 8 * u), ('FILL',),
            ('DELETE', '/X.BIN'), ('DELETE', '/DB/B.BIN'),
            ('WRITE', '/DP/P.BIN', 8 * u), ('WRITE', '/DA/A.BIN', 3 * u),
            ('DELETE', '/DA/A.BIN')]


def d08(u, rnd):
    ops = [('MKDIR', '/DN'), ('WRITE', '/F1.BIN', 4 * u), ('WRITE', '/F2.BIN', 3 * u),
           ('WRITE', '/F3.BIN', 5 * u), ('WRITE', '/F4.BIN', 4 * u), ('FILL',)]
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
    ops = [('MKDIR', '/S'), ('MKDIR', '/N')]
    sizes = [rnd.randint(1, 40) for _ in range(200)]
    ops += [('WRITE', f'/S/F{i:03d}.BIN', n) for i, n in enumerate(sizes)]
    ops.append(('FILL',))
    ops += [('DELETE', f'/S/F{i:03d}.BIN') for i in range(200) if i % 3 == 2]
    ops += [('WRITE', f'/N/G{i:02d}.BIN', rnd.randint(1, 40)) for i in range(30)]
    return ops + [('DELETE', f'/N/G{i:02d}.BIN') for i in range(30)]


SCENARIOS = [('D01', d01), ('D02', d02), ('D02d', d02d), ('D03', d03), ('D05', d05),
             ('D07', d07), ('D07m', d07m), ('D08', d08), ('D09', d09), ('D10', d10)]

# The arrangement is the scenario: a file the scenario means fragmented must come out
# in that many runs, one it means contiguous in one. None means not asserted.
RUNS = {'D02': {'/A.BIN': 2}, 'D02d': {'/A.BIN': 2}, 'D03': {'/A.BIN': 5},
        'D05': {'/A.BIN': 3, '/B.BIN': 3, '/C.BIN': 2}}
ALL_ONE = {'D01', 'D07', 'D07m', 'D08', 'D09'}


def expected_runs(scen, path):
    if scen in ALL_ONE or (scen == 'D10' and path.startswith('/S/')):
        return 1
    return RUNS.get(scen, {}).get(path)


# --- running mtools -----------------------------------------------------------

class ToolError(Exception):
    pass


def tool(cmd, cur=None):
    """Runs one command; mtools commands get the clock `cur` (absolute, frozen)."""
    env = {'PATH': os.environ['PATH'], 'LC_ALL': 'C', 'TZ': 'UTC', 'MTOOLS_SKIP_CHECK': '1'}
    if cur is not None:
        env['LD_PRELOAD'] = LIB
        env['FAKETIME'] = cur.strftime('%Y-%m-%d %H:%M:%S')
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        raise ToolError(f'{" ".join(cmd)}: no result after {TIMEOUT} s')
    if r.returncode != 0:
        raise ToolError(f'{" ".join(cmd)}: exit {r.returncode}: {r.stderr.strip()}')
    return r.stdout


def parse_chain(text):
    chain = []
    for a, b in re.findall(r'<(\d+)(?:-(\d+))?>', text):
        chain += list(range(int(a), int(b or a) + 1))
    return chain


def runs_of(chain):
    return 1 + sum(1 for x, y in zip(chain, chain[1:]) if y != x + 1) if chain else 0


# --- reading the image (never writing it) -------------------------------------

class Volume:
    def __init__(self, img):
        self.img = img
        with open(img, 'rb') as fh:
            boot = fh.read(512)
            bps, self.k, res, nf = struct.unpack_from('<HBHB', boot, 11)
            rootents, = struct.unpack_from('<H', boot, 17)
            fsz, = struct.unpack_from('<H', boot, 22)
            if FAT == 32:
                fsz, = struct.unpack_from('<I', boot, 36)
                self.root, = struct.unpack_from('<I', boot, 44)
            else:
                self.root = None  # a fixed region, read by entries() as rootdata
            assert bps == 512
            rootsectors = (rootents * 32 + 511) // 512
            self.database = res + nf * fsz + rootsectors
            total, = struct.unpack_from('<H', boot, 19)
            if total == 0:
                total, = struct.unpack_from('<I', boot, 32)
            self.count = (total - self.database) // self.k
            fh.seek(res * 512)
            self.fat = fh.read(fsz * 512)
            self.rootdata = None
            if FAT != 32:  # the region after the last FAT
                fh.seek((res + nf * fsz) * 512)
                self.rootdata = fh.read(rootsectors * 512)
        self.csize = self.k * 512

    def read_cluster(self, fh, c):
        fh.seek((self.database + (c - 2) * self.k) * 512)
        return fh.read(self.csize)

    def next(self, c):
        if FAT == 32:
            return struct.unpack_from('<I', self.fat, 4 * c)[0] & 0x0FFFFFFF
        if FAT == 16:
            return struct.unpack_from('<H', self.fat, 2 * c)[0]
        v, = struct.unpack_from('<H', self.fat, c + c // 2)
        return (v >> 4) if c & 1 else (v & 0x0FFF)

    def dir_chain(self, c):
        out = []
        eoc = {32: 0x0FFFFFF8, 16: 0xFFF8, 12: 0x0FF8}[FAT]
        while 2 <= c < eoc and c not in out:
            out.append(c)
            c = self.next(c)
        return out

    def entries(self):
        """Every file entry, deleted or not: (dir, deleted, first, size, created, modified)."""
        out = []

        def walk(path, first):
            if first is None:  # the fixed root region of FAT12 and FAT16
                data = self.rootdata
            else:
                with open(self.img, 'rb') as fh:
                    data = b''.join(self.read_cluster(fh, c) for c in self.dir_chain(first))
            for i in range(0, len(data), 32):
                e = data[i:i + 32]
                if e[0] == 0:
                    break
                attr = e[11]
                if attr == 0x0F or attr & 0x08:
                    continue
                name = e[:8].rstrip(b' ').decode('latin-1')
                ext = e[8:11].rstrip(b' ').decode('latin-1')
                first_c = (struct.unpack_from('<H', e, 20)[0] << 16) | struct.unpack_from('<H', e, 26)[0]
                if attr & 0x10:
                    if e[0] != 0xE5 and name not in ('.', '..'):
                        walk(path.rstrip('/') + '/' + name, first_c)
                    continue
                size, = struct.unpack_from('<I', e, 28)
                ctime, cdate, _, _, mtime, mdate = struct.unpack_from('<HHHHHH', e, 14)
                out.append((path, e[0] == 0xE5, first_c, size, fat_time(ctime, cdate),
                            fat_time(mtime, mdate)))
        walk('/', self.root)
        return out

    def holds(self, chain, content):
        """True when the clusters of `chain` hold `content` (a bytes generator of blocks)."""
        with open(self.img, 'rb') as fh:
            for b, want in enumerate(content):
                c = chain[b // self.k]
                fh.seek((self.database + (c - 2) * self.k + b % self.k) * 512)
                if fh.read(512) != want:
                    return False
        return True


def fat_time(t, d):
    """The time a directory entry holds, as text; the earliest FAT time reads back as such."""
    if d == 0:
        return 'INVALID-DATE'
    return datetime.datetime(1980 + (d >> 9), (d >> 5) & 15, d & 31, t >> 11, (t >> 5) & 63,
                             (t & 31) * 2).strftime('%Y-%m-%d %H:%M:%S')


# --- one card -----------------------------------------------------------------

def free_clusters(img, cur, csize):
    """Free clusters. minfo prints the count for FAT32 only; for FAT12 and FAT16 it is the
    bytes free of mdir's last line (digits only: grouping is by locale) over the cluster size."""
    if FAT == 32:
        return int(re.search(r'free clusters=(\d+)', tool(['minfo', '-i', img], cur)).group(1))
    m = re.search(r'([\d ,.]+) bytes free', tool(['mdir', '-i', img, '::'], cur))
    return int(re.sub(r'\D', '', m.group(1))) // csize


def clusters_needed(ops, u, cluster):
    """The clusters the writes and directories of `ops` take if none is reused (next-fit
    reuses none before it wraps): an estimate with a directory growth allowance, used only to
    skip a scenario the volume cannot hold, with the reason printed."""
    writes = [op for op in ops if op[0] == 'WRITE']
    dirs = sum(1 for op in ops if op[0] == 'MKDIR')
    return sum(math.ceil(op[2] / u) for op in writes) + dirs + (32 * len(writes) + cluster - 1) // cluster

def clock_text(cur):
    return cur.strftime('%Y-%m-%d %H:%M:%S')


def make_card(outdir, work, scen, build, geom, variant, rnd_seed):
    mb, cluster, spc = geom
    card = f'{scen}-fat{FAT}-{cluster}-{variant}-mtools'
    cardname = card + '.img'
    img = os.path.join(outdir, cardname)
    u = cluster // 512
    ops = build(u, random.Random(rnd_seed))
    fails, lines, files = [], [], {}
    cur = FAT_EPOCH if variant == 'zero' else T0
    src, zero = os.path.join(work, 'src.bin'), os.path.join(work, 'zero.bin')

    def say(op, cmd):
        lines.append(f'{op}\t# {cmd}')

    def observe(path, f):
        """The chain mshowfat reports, checked against the tagged content on the image."""
        chain = parse_chain(tool(['mshowfat', '-i', img, '::' + path], cur))
        if f['tag'] == 'FILLER':
            ok = len(chain) == f['blocks'] // u
        else:
            ok = (len(chain) == math.ceil(f['blocks'] / u) and
                  vol.holds(chain, (tag_block(cardname, f['tag'], b) for b in range(f['blocks']))))
        if not ok:
            fails.append(f'FAIL {card}: {path}: chain {chain[:3]}... ({len(chain)} clusters) '
                         f'does not hold the tagged content')
        return chain

    try:
        with open(img, 'wb') as fh:
            fh.truncate(mb * 1024 * 1024)
        lines.append(f'CLOCK {clock_text(cur)}')
        say(f'MKFS fat{FAT} {mb} {cluster}', f'mkfs.vfat --invariant -F {FAT} -s {spc} {cardname}')
        tool(['mkfs.vfat', '--invariant', '-F', str(FAT), '-s', str(spc), img])
        vol = Volume(img)
        half = len(ops) // 2
        for step, op in enumerate(ops):
            kind = op[0]
            if variant == 'back' and step == half:
                cur -= datetime.timedelta(days=1)
                lines.append(f'CLOCK {clock_text(cur)}')
            if kind in ('WRITE', 'FILL') and variant in ('mono', 'back'):
                cur += datetime.timedelta(seconds=60)
                lines.append(f'CLOCK {clock_text(cur)}')
            if kind == 'MKDIR':
                say(f'MKDIR {op[1]}', f'mmd -i {cardname} ::{op[1]}')
                tool(['mmd', '-i', img, '::' + op[1]], cur)
            elif kind == 'WRITE':
                path, blocks = op[1], op[2]
                with open(src, 'wb') as fh:
                    fh.write(b''.join(tag_block(cardname, tag_of(path), b) for b in range(blocks)))
                say(f'WRITE {path} {blocks} {tag_of(path)}', f'mcopy -i {cardname} src ::{path}')
                tool(['mcopy', '-i', img, src, '::' + path], cur)
                files[path] = dict(tag=tag_of(path), blocks=blocks, created=clock_text(cur),
                                   modified=clock_text(cur), deleted=False, step='', chain=None)
                files[path]['first'] = observe(path, files[path])
            elif kind == 'FILL':
                n = free_clusters(img, cur, vol.csize)
                with open(zero, 'wb') as fh:
                    fh.truncate(n * cluster)
                say(f'WRITE /FILLER.BIN {n * u} FILLER', f'mcopy -i {cardname} zero ::/FILLER.BIN')
                tool(['mcopy', '-i', img, zero, '::/FILLER.BIN'], cur)
                files['/FILLER.BIN'] = dict(tag='FILLER', blocks=n * u, created=clock_text(cur),
                                            modified=clock_text(cur), deleted=False, step='', chain=None)
                files['/FILLER.BIN']['first'] = observe('/FILLER.BIN', files['/FILLER.BIN'])
                left = free_clusters(img, cur, vol.csize)
                if left != 0:
                    fails.append(f'FAIL {card}: {left} free clusters after the filler')
            elif kind == 'DELETE':
                path = op[1]
                f = files[path]
                say(f'CHAIN {path}', f'mshowfat -i {cardname} ::{path}')
                f['chain'] = observe(path, f)
                if f['chain'] != f['first']:
                    fails.append(f'FAIL {card}: {path}: chain changed between its write and its deletion')
                say(f'DELETE {path}', f'mdel -i {cardname} ::{path}')
                tool(['mdel', '-i', img, '::' + path], cur)
                f['deleted'], f['step'] = True, step
            else:
                raise ValueError(op)
        for path, f in files.items():
            if not f['deleted']:
                say(f'CHAIN {path}', f'mshowfat -i {cardname} ::{path}')
                f['chain'] = observe(path, f)
                if f['chain'] != f['first']:
                    fails.append(f'FAIL {card}: {path}: chain changed after its write')
        tool(['fallocate', '--dig-holes', img])  # same bytes, no disk used by the zero filler
    except ToolError as e:
        return card, [f'FAIL {card}: {e}'], None
    for path, f in files.items():
        want = expected_runs(scen, path)
        if want is not None and runs_of(f['chain']) != want:
            fails.append(f'FAIL {card}: {path}: {runs_of(f["chain"])} runs, the scenario needs {want}')
    # Times and presence, read back from the directory entries (independent of the clock model).
    vol = Volume(img)
    on_disk = {}
    for ent in vol.entries():
        on_disk.setdefault((ent[0], ent[2], ent[3]), []).append(ent)
    rows = []
    for path, f in files.items():
        key = (os.path.dirname(path) or '/', f['chain'][0], f['blocks'] * 512)
        hit = on_disk.get(key, [])
        if len(hit) != 1:
            fails.append(f'FAIL {card}: {path}: {len(hit)} directory entries match {key}')
            created = modified = f['created']
        else:
            _, was_deleted, _, _, created, modified = hit[0]
            if was_deleted != f['deleted']:
                fails.append(f'FAIL {card}: {path}: entry deleted={was_deleted}, expected {f["deleted"]}')
            if (created, modified) != (f['created'], f['modified']):
                fails.append(f'FAIL {card}: {path}: entry times {created} / {modified}, the clock set '
                             f'{f["created"]} / {f["modified"]}')
        if f['tag'] == 'FILLER':
            with open(img, 'rb') as fh:
                intact = all(vol.read_cluster(fh, c) == bytes(vol.csize) for c in f['chain'])
        else:
            intact = vol.holds(f['chain'], (tag_block(cardname, f['tag'], b) for b in range(f['blocks'])))
        if f['tag'] == 'FILLER':
            # Not a truth row: its chain is one field of up to 130,000 numbers, past the csv
            # reader's 131,072-character limit in the committed scorer, and it is a live,
            # untagged file that is never deleted. Its checks above still run and are in .ops.
            if not intact:
                fails.append(f'FAIL {card}: the filler is not all zero')
            lines.append(f'# FILLER clusters {f["chain"][0]}-{f["chain"][-1]} ({len(f["chain"])}), '
                         f'all zero: {intact}')
            continue
        rows.append([cardname, path, f['tag'], f['blocks'] * 512, ','.join(map(str, f['chain'])),
                     created, modified, 'yes' if f['deleted'] else 'no', f['step'],
                     'yes' if intact else 'no'])
        if not f['deleted'] and not intact:
            fails.append(f'FAIL {card}: {path}: live file is not intact')
    with open(os.path.join(outdir, card + '.ops'), 'w') as fh:
        fh.write('\n'.join(lines) + '\n')
    with open(os.path.join(outdir, card + '.truth.tsv'), 'w') as fh:
        fh.write('\t'.join(COLUMNS) + '\n')
        for r in rows:
            fh.write('\t'.join(map(str, r)) + '\n')
    return card, fails, img


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while chunk := fh.read(1 << 22):
            h.update(chunk)
    return h.hexdigest()


def geometry_count(work, g):
    """The cluster count of a volume of geometry `g`, from the boot sector mkfs.vfat wrote on
    a scratch file in the work directory (outside every card)."""
    mb, cluster, spc = g
    probe = os.path.join(work, 'geometry.img')
    with open(probe, 'wb') as fh:
        fh.truncate(mb * 1024 * 1024)
    tool(['mkfs.vfat', '--invariant', '-F', str(FAT), '-s', str(spc), probe])
    count = Volume(probe).count
    os.remove(probe)
    return count


def count_in_range(count):
    """The specification's typing by cluster count, MARGIN clusters inside the boundary."""
    if FAT == 16:
        return 4085 + MARGIN <= count <= 65524 - MARGIN
    if FAT == 12:
        return count <= 4084 - MARGIN
    return count >= 65525


def main():
    global FAT
    args = sys.argv[1:]
    if args[:1] == ['--fat'] and len(args) >= 2 and args[1] in ('12', '16', '32'):
        FAT = int(args[1])
        args = args[2:]
    if len(args) != 1:
        sys.exit(__doc__)
    outdir = args[0]
    if os.path.exists(outdir):
        sys.exit(f'refusing: {outdir} exists')
    os.makedirs(outdir)
    work = os.path.join(outdir, 'work')  # the source files mcopy reads, overwritten per write
    os.makedirs(work)
    print('seeds', ' '.join(f'{k}={v}' for k, v in SEEDS.items()))
    # mkfs.vfat has no version option; it names its version when it formats, so format a
    # 1 MiB scratch file in the work directory once, outside every card.
    probe = os.path.join(work, 'probe.img')
    with open(probe, 'wb') as fh:
        fh.truncate(1 << 20)
    mkfs_banner = tool(['mkfs.vfat', probe]).splitlines()[0]
    os.remove(probe)
    print('mtools', tool(['mcopy', '--version']).splitlines()[0], '|', mkfs_banner)
    fails, cards = [], []
    geoms = GEOMS_BY_FAT[FAT]
    counts = {}
    if FAT != 32:  # ADR-0028 Appendix A: the type of each geometry is checked, and printed
        for g in geoms:
            counts[g] = geometry_count(work, g)
            ok = count_in_range(counts[g])
            print(f'geometry fat{FAT} {g[0]} MiB, {g[1]}-byte clusters: {counts[g]} clusters '
                  f'({"inside" if ok else "OUTSIDE"} the type, {MARGIN} clusters from each boundary)')
            if not ok:
                fails.append(f'FAIL geometry fat{FAT} {g}: {counts[g]} clusters')
    for scen, build in SCENARIOS:
        for g in geoms:
            if FAT != 32:
                need = clusters_needed(build(g[1] // 512, random.Random(SEEDS.get(scen, 0))),
                                       g[1] // 512, g[1])
                if need + need // 20 + 32 > counts[g]:
                    print(f'SKIP {scen}-fat{FAT}-{g[1]}: needs about {need} clusters (and 5% + 32 '
                          f'for directories), the volume has {counts[g]}')
                    continue
            for v in CLOCKS:
                card, f, img = make_card(outdir, work, scen, build, g, v, SEEDS.get(scen, 0))
                cards.append(card)
                fails += f
    with open(os.path.join(outdir, 'cards.sha256'), 'w') as fh:
        for card in sorted(cards):
            if os.path.exists(os.path.join(outdir, card + '.img')):
                fh.write(f'{sha256_file(os.path.join(outdir, card + ".img"))}  {card}.img\n')
    print(len(cards), 'cards;', len(fails), 'FAIL lines')
    for f in fails:
        print(f)
    print('cards.sha256 digest', sha256_file(os.path.join(outdir, 'cards.sha256')))
    sys.exit(1 if fails else 0)


main()
