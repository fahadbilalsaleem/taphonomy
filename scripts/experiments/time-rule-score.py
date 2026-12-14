#!/usr/bin/env python3
"""Scores two versions of exFAT condition 2's rival test against ground truth.

Every deleted set S is decided against each rival R (a deleted set sharing a
cluster with S). Times are compared only when every offset byte involved is
valid and all are equal (else unordered, refused), and every comparison is
strict.
  today  S passes R if R.created < S.created and R.modified < S.created.
  v3     today's test, or (R.modified < S.modified and R.created < S.modified).
Every other check is exp-0011-score-nist.py's decide(r, 'moe') (its
definitions are executed from that file, not copied), plus ADR-0022
Appendix H: a `._` file whose data is not AppleDouble is refused.

Truth, per image:
  --nist IMAGE TABLE  NIST's own judgement of each set's data (the scorer's).
  --tags IMAGE TABLE  every 512-byte block of a file reads
                      "TAG <path> <block>" (exfat-writer-cards.sh).
  --exp9 IMAGE TABLE  EXP-0009's generator content (exp-0011-score-exp9.py).
  --log IMAGE TABLE   the write log beside the image (IMAGE minus .img plus
                      .log): of the sets sharing a cluster, the one written
                      last holds it.
TABLE is exp-0011-scan.py's output (--deleted-dirs; --bare for a volume with
no partition table). Several IMAGE TABLE pairs may be given, in any mix of
modes; each image is read, scored and released before the next.
--swap swaps the operands of v3's second test (a planted fault: a scorer that
works must then recover wrong files or lose right ones).

Usage: time-rule-score.py [--swap] (--nist|--tags|--exp9|--log IMAGE TABLE)...
Run under a memory cap: the scorer reads the whole image.
"""
import gc, os, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
SCORER = os.path.join(HERE, 'exp-0011-score-nist.py')
RULES = ('today', 'v3')


EXP9 = os.path.join(HERE, 'exp-0011-score-exp9.py')


def load(img, table, path=SCORER, stop="name = sys.argv[1]"):
    """A scorer's definitions on one image, without its report."""
    src = open(path).read().split(stop)[0]
    old, sys.argv = sys.argv, ['x', img, table]
    ns = {'__name__': 'scorer'}
    exec(compile(src, path, 'exec'), ns)
    sys.argv = old
    return ns


def exp9_truth(ns):
    """EXP-0009's generator content, as exp-0011-score-exp9.py defines it."""
    return lambda r: {'own': 'right', 'other': 'wrong', 'zeros': 'wrong'}.get(ns['truth'](r), 'unjudged')


def log_truth(ns, img):
    """Of the sets sharing a cluster, the one the write log says was written last holds it."""
    log = os.path.splitext(img)[0] + '.log'
    if not os.path.exists(log):
        sys.exit(f'--log: no write log {log} beside {img}')
    order = {}
    for i, line in enumerate(open(log)):
        p = line.rstrip('\n').split('\t')
        if p[0] == 'WROTE':
            order[p[1].lstrip('/')] = i
    # The scanner marks a deleted directory's path '[deleted]'; the log does not.
    path = lambda r: (('' if r['path'] == '/' else r['path']).replace('[deleted]', '') + '/' + r['name']).lstrip('/')

    def f(r):
        if path(r) not in order:
            return 'unjudged'
        if r['allocated_clusters']:
            return 'wrong'
        rivals = [o for o in ns['dels'] if o is not r and not r['cs'].isdisjoint(o['cs'])]
        if any(path(o) not in order for o in rivals):
            return 'unjudged'  # an unlogged rival has no known write order
        return 'wrong' if any(order[path(o)] > order[path(r)] for o in rivals) else 'right'
    return f


def nist_truth(ns):
    own = ('own', 'own~', 'format-own')
    return lambda r: 'right' if (t := ns['truth'](r)) in own else (
        'unjudged' if t in ('untagged', 'nodata') else 'wrong')


def tag_truth(ns):
    img, spc = ns['img'], ns['spc']

    def f(r):
        path = ('' if r['path'] == '/' else r['path']).replace('[deleted]', '') + '/' + r['name']
        vdl = int(r['vdl'])
        if not r['cl'] or vdl == 0 or int(r['attrs'], 16) & 0x10:
            return 'unjudged'
        for j in range(-(-vdl // 512)):
            if j // spc >= len(r['cl']):
                return 'wrong'
            o = ns['part'] + (ns['heap_off'] + (r['cl'][j // spc] - 2) * spc + j % spc) * 512
            tag = f'TAG {path} {j}'.encode()
            n = min(512, vdl - j * 512, len(tag))
            if img[o:o + n] != tag[:n]:
                return 'wrong'
        return 'right'
    return f


def passes(ns, rule, swap, s, o):
    """May S be recovered past rival O under this rule's time test?"""
    sc, sm, oc, om = (ns['key'](x[f]) for x, f in ((s, 'ctime'), (s, 'mtime'), (o, 'ctime'), (o, 'mtime')))

    def ordered(*ks):  # every offset byte valid and equal, every field in range
        offs = {x[0] for x in ks}
        return None not in offs and len(offs) == 1 and all(x[1] is not None for x in ks)

    if ordered(sc, oc, om) and oc[1] < sc[1] and om[1] < sc[1]:
        return True
    if rule != 'v3':
        return False
    if swap:
        return ordered(sm, om, sc) and sm[1] < om[1] and sc[1] < om[1]
    return ordered(sm, om, oc) and om[1] < sm[1] and oc[1] < sm[1]


def decide(ns, rule, swap, s):
    if ns['decide'](dict(s, cs=set()), 'moe') != 'recover':
        return 'refuse'
    if not all(passes(ns, rule, swap, s, o) for o in ns['dels'] if o is not s and not s['cs'].isdisjoint(o['cs'])):
        return 'refuse'
    if s['name'].startswith('._') and s['cl']:
        at = ns['part'] + (ns['heap_off'] + (s['cl'][0] - 2) * ns['spc']) * 512
        if ns['img'][at:at + 4] != b'\x00\x05\x16\x07':
            return 'refuse'
    return 'recover'


def main(argv):
    swap = '--swap' in argv
    argv = [a for a in argv if a != '--swap']
    modes = ('--nist', '--tags', '--exp9', '--log')
    if not argv or len(argv) % 3 or any(argv[i] not in modes for i in range(0, len(argv), 3)):
        sys.exit(__doc__)
    total = {r: Counter() for r in RULES}
    for mode, img, table in (argv[i:i + 3] for i in range(0, len(argv), 3)):
        ns = load(img, table, *((EXP9, "for rule in ('adr-0019'") if mode == '--exp9' else ()))
        truth = {'--nist': nist_truth, '--tags': tag_truth, '--exp9': exp9_truth,
                 '--log': lambda ns: log_truth(ns, img)}[mode](ns)
        part = {r: Counter() for r in RULES}
        for s in ns['dels']:
            t = truth(s)
            d = {r: decide(ns, r, swap, s) for r in RULES}
            # The committed scorer's own 'moe' must agree with 'today' both ways, but for the `._` rule.
            m = ns['decide'](s, 'moe')
            dot = m == 'recover' and d['today'] == 'refuse' and s['name'].startswith('._')
            assert (m == 'recover') == (d['today'] == 'recover') or dot, (img, s['name'], m, d['today'])
            for r in RULES:
                part[r][(d[r], t)] += 1
            if d['today'] != d['v3']:
                o = [(x['name'], x['ctime'], x['mtime']) for x in ns['dels']
                     if x is not s and not s['cs'].isdisjoint(x['cs'])]
                print(f"  DIFF {os.path.basename(img)} {s['path']}/{s['name']} today={d['today']} v3={d['v3']} "
                      f"truth={t} c={s['ctime']} m={s['mtime']} rivals={o}")
        print(f'{os.path.basename(img)}: {len(ns["dels"])} sets')
        for r in RULES:
            print('  ' + row(r, part[r]))
            total[r].update(part[r])
        del ns
        gc.collect()
    print('TOTAL' + (' (swapped v3)' if swap else ''))
    for r in RULES:
        print('  ' + row(r, total[r]))


def row(rule, c):
    return (f"{rule:5s} recovered right {c[('recover', 'right')]} wrong {c[('recover', 'wrong')]} | "
            f"refused right (truth wrong) {c[('refuse', 'wrong')]} lost (truth right) {c[('refuse', 'right')]} | "
            f"unjudged {c[('recover', 'unjudged')] + c[('refuse', 'unjudged')]}")


main(sys.argv[1:])
