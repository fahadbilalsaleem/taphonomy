#!/usr/bin/env python3
"""Read-only exFAT inspector for exfat-writer-cards.sh (ADR-0030), standard library only, independent of Taphonomy.
Run: python3 -I exfat-writer-inspect.py IMG [dump|files|judge TRUTH.tsv]
dump  : boot fields, every directory (deleted directories followed), every entry set with in-use bits,
        stream fields, FAT chain, bitmap bits, and clusters with FAT/bitmap state not owned by a live entry.
files : TSV path, kind, size, clusters of live entries only (used to build truth tables).
judge : for each truth row, say right/wrong/unrecoverable by the TAG blocks, plus where own tags still sit."""
import re, struct, sys

EOC = 0xFFFFFFF8


def u16(b, o): return struct.unpack_from('<H', b, o)[0]
def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def u64(b, o): return struct.unpack_from('<Q', b, o)[0]


class Img:
    def __init__(self, path):
        with open(path, 'rb') as f:
            self.d = f.read()
        d = self.d
        if d[3:11] != b'EXFAT   ':
            raise SystemExit('not exFAT: bad FileSystemName')
        self.bps, self.spc = 1 << d[0x6C], 1 << d[0x6D]
        self.cs = self.bps * self.spc
        self.fat_off = u32(d, 0x50) * self.bps
        self.heap_off = u32(d, 0x58) * self.bps
        self.ccount = u32(d, 0x5C)
        self.root = u32(d, 0x60)
        self.nfats = d[0x6E]
        self.bmp = None          # (first, length) from root
        self.ents = []           # every entry set found
        self.other = []          # non-file entries in directories
        self.dirs_seen = {}
        self.scanned = set()     # clusters read as directory data

    def ok(self, c): return 2 <= c < self.ccount + 2
    def fat(self, c):
        o = self.fat_off + 4 * c
        return u32(self.d, o) if 0 <= o and o + 4 <= len(self.d) else None
    def cl(self, c):
        o = self.heap_off + (c - 2) * self.cs
        return self.d[o:o + self.cs]
    def bit(self, c):
        if not self.bmp or not self.ok(c): return None
        b = self.bmp_data
        i = (c - 2) >> 3
        return (b[i] >> ((c - 2) & 7)) & 1 if i < len(b) else None

    def chain(self, first, dl, nofat):
        """(clusters, end) the way the entry and the FAT describe them; bounded, never trusted."""
        if not self.ok(first): return [], 'FIRST_OUT_OF_RANGE'
        if nofat:
            n = -(-dl // self.cs)
            n = min(n, self.ccount + 2 - first)
            return list(range(first, first + n)), 'CONTIGUOUS'
        out, seen, c = [], set(), first
        while True:
            out.append(c); seen.add(c)
            nx = self.fat(c)
            if nx is None: return out, 'FAT_OUT_OF_IMAGE'
            if nx >= EOC: return out, 'EOC'
            if nx == 0: return out, 'FAT_ENTRY_ZERO'
            if nx == 0xFFFFFFF7: return out, 'BAD_CLUSTER'
            if not self.ok(nx): return out, 'NEXT_OUT_OF_RANGE'
            if nx in seen: return out, 'CYCLE'
            if len(out) > self.ccount: return out, 'TOO_LONG'
            c = nx

    def scan(self, clusters, dirpath):
        self.scanned.update(clusters)
        data = b''.join(self.cl(c) for c in clusters if self.ok(c))
        i = 0
        while i + 32 <= len(data):
            e = data[i:i + 32]
            if e[0] == 0: break                      # end-of-directory marker
            if e[0] & 0x7F == 0x05:
                n = e[1]
                sec = [data[i + 32 * (k + 1):i + 32 * (k + 2)] for k in range(n)]
                sec = [x for x in sec if len(x) == 32]   # set cut off by end of directory data
                self.add_set(dirpath, clusters, i, e, sec)
                i += 32 * (n + 1)
            else:
                self.other.append((dirpath, i, e))
                if dirpath == '/' and e[0] == 0x81:
                    self.bmp = (u32(e, 20), u64(e, 24))
                i += 32

    def add_set(self, dirpath, dclusters, off, prim, sec):
        st = next((s for s in sec if s[0] & 0x7F == 0x40), None)
        names = [s for s in sec if s[0] & 0x7F == 0x41]
        r = dict(dir=dirpath, off=off, prim=prim, sec=sec, inuse=bool(prim[0] & 0x80),
                 attr=u16(prim, 4), stream=st)
        raw = b''.join(s[2:32] for s in names)
        nl = st[3] if st else len(raw) // 2
        r['name'] = raw[:2 * nl].decode('utf-16le', 'replace')
        r['path'] = dirpath.rstrip('/') + '/' + r['name']
        r['isdir'] = bool(r['attr'] & 0x10)
        if st:
            r.update(flags=st[1], nofat=bool(st[1] & 2), alloc=bool(st[1] & 1), vdl=u64(st, 8),
                     first=u32(st, 20), dl=u64(st, 24))
            r['clusters'], r['end'] = self.chain(r['first'], r['dl'], r['nofat'])
        else:
            r.update(flags=0, nofat=False, alloc=False, vdl=0, first=0, dl=0, clusters=[], end='NO_STREAM')
        c = 0
        for k, b in enumerate(prim + b''.join(sec)):
            if k in (2, 3): continue
            c = (((c << 15) | (c >> 1)) + b) & 0xFFFF
        r['sum_stored'], r['sum_calc'] = u16(prim, 2), c
        self.ents.append(r)
        if r['isdir'] and r['clusters']:
            if r['first'] in self.dirs_seen: return
            self.dirs_seen[r['first']] = r['path']
            # a deleted directory whose FAT entry was freed: only its first cluster can be read
            self.scan(r['clusters'], r['path'])

    def load(self):
        rc, _ = self.chain(self.root, 1 << 40, False)
        self.dirs_seen[self.root] = '/'
        self.root_clusters = rc
        self.scan(rc, '/')
        if self.bmp:
            first, ln = self.bmp
            cl, _ = self.chain(first, ln, True)
            self.bmp_data = b''.join(self.cl(c) for c in cl)[:ln]
        else:
            self.bmp_data = b''

    def owned(self):
        s = set(self.root_clusters)
        for e in self.ents:
            if e['inuse']: s.update(e['clusters'])
        for _, _, e in self.other:
            if e[0] in (0x81, 0x82):
                s.update(self.chain(u32(e, 20), u64(e, 24), True)[0])
        return s


def runs(xs):
    out, xs = [], sorted(xs)
    for x in xs:
        if out and out[-1][1] == x - 1: out[-1][1] = x
        else: out.append([x, x])
    return ','.join(str(a) if a == b else f'{a}-{b}' for a, b in out)


def fatname(v): return 'EOC' if v is not None and v >= EOC else ('?' if v is None else str(v))


def dump(im):
    print(f'BOOT bytes_per_sector={im.bps} cluster_size={im.cs} fat_offset={im.fat_off} heap_offset={im.heap_off} '
          f'cluster_count={im.ccount} root_cluster={im.root} fats={im.nfats} image_bytes={len(im.d)}')
    print(f'BITMAP first={im.bmp[0] if im.bmp else None} length={im.bmp[1] if im.bmp else None}')
    for e in im.ents:
        t = lambda x: '0x%02X/%d' % (x[0], x[0] >> 7)
        print(f"SET path={e['path']} dir={e['dir']} off={e['off']} state={'INUSE' if e['inuse'] else 'DELETED'} "
              f"isdir={int(e['isdir'])} attr=0x{e['attr']:02X} entries=[{' '.join(t(x) for x in [e['prim']] + e['sec'])}] "
              f"set_checksum={'ok' if e['sum_stored'] == e['sum_calc'] else 'mismatch'}")
        print(f"  STREAM flags=0x{e['flags']:02X} AllocationPossible={int(e['alloc'])} NoFatChain={int(e['nofat'])} "
              f"FirstCluster={e['first']} ValidDataLength={e['vdl']} DataLength={e['dl']}")
        cl = e['clusters']
        print(f"  CHAIN how={'contiguous-from-FirstCluster' if e['nofat'] else 'FAT'} end={e['end']} n={len(cl)} "
              + ' '.join(f"{c}:fat={fatname(im.fat(c))}:bit={im.bit(c)}" for c in cl))
    for d, o, e in im.other:
        print(f"OTHER dir={d} off={o} type=0x{e[0]:02X}")
    own = im.owned()
    of = [c for c in range(2, im.ccount + 2) if im.fat(c) and c not in own]
    ob = [c for c in range(2, im.ccount + 2) if im.bit(c) and c not in own]
    print('NOT_OWNED_BY_LIVE_ENTRY fat_nonzero=' + (runs(of) or '-') + ' bitmap_set=' + (runs(ob) or '-'))
    strays(im)


def strays(im):
    """Directory-entry slots (primary/stream/name, in use or not) in non-empty clusters that no live entry owns
    and no traversed directory covers, e.g. directory clusters freed when a directory was shrunk."""
    own = im.owned() | im.scanned
    for c in range(2, im.ccount + 2):
        cl = im.cl(c)
        if c in own or not any(cl): continue
        for o in range(0, im.cs, 32):
            e, t = cl[o:o + 32], cl[o] & 0x7F
            if t == 0x05: print(f"STRAY cluster={c} off={o} type=0x{e[0]:02X} primary attr=0x{u16(e,4):02X} secondaries={e[1]}")
            elif t == 0x40: print(f"STRAY cluster={c} off={o} type=0x{e[0]:02X} stream flags=0x{e[1]:02X} FirstCluster={u32(e,20)} DataLength={u64(e,24)}")
            elif t == 0x41: print(f"STRAY cluster={c} off={o} type=0x{e[0]:02X} name={e[2:32].decode('utf-16le','replace').rstrip(chr(0))}")


def files(im):
    for e in im.ents:
        if e['inuse']:
            print(f"{e['path']}\t{'d' if e['isdir'] else 'f'}\t{e['dl']}\t{','.join(map(str, e['clusters']))}")


def desc(got):
    if got is None: return 'chain-too-short'
    if not got.strip(b'\x00'): return 'zeros'
    m = re.match(rb'^TAG (/\S*) (\d+)', got)
    return f'foreign-tag {m.group(1).decode()} {m.group(2).decode()}' if m else 'other-bytes'


def check(im, path, size, clusters):
    blocks = [c_[k:k + 512] for c in clusters if im.ok(c) for c_ in [im.cl(c)] for k in range(0, im.cs, 512)]
    ok, bad, first = 0, 0, None
    for n in range(-(-size // 512)):
        want = f'TAG {path} {n}'.encode().ljust(512)[:min(512, size - 512 * n)]
        got = blocks[n][:len(want)] if n < len(blocks) else None
        if got == want: ok += 1
        else:
            bad += 1
            first = first or f'block {n}: {desc(got)}'
    return ok, bad, first


def judge(im, truth):
    heap = {}
    for c in range(2, im.ccount + 2):
        cl = im.cl(c)
        for k in range(0, im.cs, 512):
            m = re.match(rb'^TAG (/\S+) (\d+) *\x00*$', cl[k:k + 512])
            if m: heap.setdefault(m.group(1).decode(), []).append((c, int(m.group(2))))
    own = im.owned()
    for line in open(truth):
        p, kind, size, dele, old = line.rstrip('\n').split('\t')
        size = int(size)
        cands = [e for e in im.ents if e['path'] == p]
        if kind == 'd':
            print(f"JUDGE path={p} kind=dir truth_deleted={dele} entries=" +
                  (';'.join(f"{'INUSE' if e['inuse'] else 'DELETED'} first={e['first']} dl={e['dl']} nofat={int(e['nofat'])}" for e in cands) or 'none'))
            continue
        if not cands:
            print(f"JUDGE path={p} truth_deleted={dele} size={size} entry=none verdict=unrecoverable "
                  f"reason=no entry set with this name survives")
        for e in cands:
            st = 'INUSE' if e['inuse'] else 'DELETED'
            if not e['stream'] or not im.ok(e['first']):
                v, why = 'unrecoverable', f"entry names no usable cluster (FirstCluster={e['first']})"
            else:
                cl, end = im.chain(e['first'], max(e['dl'], size) if e['nofat'] else e['dl'], e['nofat'])
                ok, bad, first = check(im, p, size, cl)
                v = 'right' if bad == 0 else 'wrong'
                why = f"chain {runs(cl)} end={end} own_blocks_ok={ok} bad={bad}" + (f" first_bad=({first})" if first else '')
                if not e['nofat'] and len(cl) * im.cs < size:
                    g = list(range(e['first'], e['first'] + -(-size // im.cs)))
                    gok, gbad, gf = check(im, p, size, g)
                    why += f" | contiguous_guess={'right' if gbad == 0 else 'wrong'} (ok={gok} bad={gbad})"
                if e['dl'] != size: why += f" | DataLength={e['dl']} truth={size}"
            print(f"JUDGE path={p} truth_deleted={dele} size={size} entry={st} verdict={v} reason={why}")
        pos = heap.get(p, [])
        exp = -(-size // 512)
        have = sorted({n for _, n in pos})
        print(f"SCAN path={p} own_tag_blocks_on_disk={len(have)}/{exp} clusters={runs({c for c, _ in pos}) or '-'} "
              f"in_live_owned_clusters={sum(1 for c in {c for c, _ in pos} if c in own)} truth_old_clusters={runs(map(int, old.split(','))) if old else '-'}")


if __name__ == '__main__':
    if len(sys.argv) < 2: raise SystemExit(__doc__)
    im = Img(sys.argv[1]); im.load()
    mode = sys.argv[2] if len(sys.argv) > 2 else 'dump'
    {'dump': lambda: dump(im), 'files': lambda: files(im), 'judge': lambda: judge(im, sys.argv[3])}[mode]()
