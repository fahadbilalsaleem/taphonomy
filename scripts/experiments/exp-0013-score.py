#!/usr/bin/env python3
"""EXP-0013 (ADR-0026), benchmark D: scores a recovery binary on the cards of exp-0013-cards.py.

Usage: exp-0013-score.py BINARY CARDS_DIR OUTDIR [--card NAME --plant a|b|c]  (card names end in -first or -next)
  BINARY it runs on each card (read-only use of the cards); CARDS_DIR holds the
  cards; OUTDIR is created and receives every report, recovered file and
  scores.txt (an existing OUTDIR is refused unless --plant is given).

For every card it runs `BINARY <img> --recover --output <OUTDIR>/<card>/`
(a fresh directory per card), keeps the report as <OUTDIR>/<card>.stdout and
the exit status as <OUTDIR>/<card>.status, maps each deleted entry the report
lists to a truth row, and judges it:
  right    written, and the bytes equal the file's own tagged content exactly
           (generated again here from the tagname and size, never read from
           the card)
  wrong    written with any other bytes
  refused  listed, but the report refuses it or reports a broken run
  missed   in the truth as deleted, but not listed
  extra    listed, but matching no truth row (a FAIL line, never hidden)
Rules P and T (FAT32 only) are applied to the entries the binary recovered,
from the report's runs and the truth's creation times, as audit/f2/score_rules.py
does: P refuses every recovered entry whose run shares a cluster with another
recovered entry's run; T refuses an entry when another recovered entry's run
overlapping it has a creation time at or after its own (equal or zero times
refuse both).

--plant (with --card) shows the scorer can fail, on that one card:
  a  flips one byte of one recovered file before judging
  b  swaps the tagnames of two truth rows
  c  deletes one truth row
"""
import collections
import csv
import datetime
import os
import re
import subprocess
import sys

# Seconds allowed for BINARY on one card. The project chose this bound; it is
# not a specification. A card that exceeds it is a FAIL line. The environment
# variable exists only so a test can use a short one.
TIMEOUT = float(os.environ.get('EXP_0013_SCORE_TIMEOUT', 600))
CELLS = ['right', 'wrong', 'refused', 'missed']
RULES = ['today', 'P-rec', 'T-rec', 'P-all', 'T-all']


def tag_block(card, tag, n):
    return f'TAG {card} {tag} {n:06d}'.ljust(512, '.').encode('ascii')


def expected_bytes(card, tag, size):
    return b''.join(tag_block(card, tag, b) for b in range(size // 512))


# --- the report -------------------------------------------------------------

RE_ROOT_CLUSTER = re.compile(r'^\s+root cluster\s+(\d+)')
RE_DIR = re.compile(r'^\s+directory (/\S*)\s*$')
RE_DIRENT = re.compile(r'^\s+c(\d+) s(\d+)\s+directory\s+(\S+)\s+cluster (\d+)')
# ADR-0028 Appendix A: a FAT12 or FAT16 root-region entry is `root s<slot>`; group 1 is then None and
# its place is 0 (no directory cluster is 0), which `place()` returns.
RE_FAT_DELETED = re.compile(r'^\s+(?:c(\d+)|root) s(\d+)\s+deleted\s+file, (\d+) bytes, cluster (\d+)')
RE_FAT_OTHER = re.compile(r'^\s+(?:c(\d+)|root) s(\d+)\s+deleted\b')
RE_RUN = re.compile(r'^\s+(?:c(\d+)|root) s(\d+)\s+run (\d+)-(\d+), (\d+) bytes, (.*)$')


def place(group):
    return int(group) if group else 0
RE_EX_DELETED = re.compile(r'^\s+c(\d+) s(\d+)\s+(\S.*?)\s{2,}(REFUSED.*|cluster (\d+), (\d+) bytes, (.*))$')
RE_WRITTEN = re.compile(r'^\s+written (\S+)')
RE_COVERAGE = re.compile(r'^coverage\s+(.*)$')


def parse_report(text):
    """Returns (entries, coverage, notes). Each entry: dict(pos, dir, name, first,
    size, run, reason, written, dircluster)."""
    entries, notes = [], []
    cur_dir, root_cluster, coverage = '/', None, None
    dirmap = {}
    ex_mode = False
    last = None
    for line in text.splitlines():
        if re.match(r'^\s*root directory\s*$', line):
            cur_dir, ex_mode = '/', False
            continue
        m = RE_DIR.match(line)
        if m:
            cur_dir, ex_mode = m.group(1), False
            continue
        if re.match(r'^\s*deleted entry sets\s*$', line):
            ex_mode = True
            continue
        if (m := RE_ROOT_CLUSTER.match(line)):
            root_cluster = int(m.group(1))
        if (m := RE_COVERAGE.match(line)):
            coverage = m.group(1).strip()
        if not ex_mode and (m := re.match(r'^\s+c(\d+) s\d+\s', line)):
            dirmap.setdefault(int(m.group(1)), cur_dir)  # a cluster of this directory's chain
        if (m := RE_DIRENT.match(line)):
            if m.group(3) not in ('.', '..'):
                dirmap[int(m.group(4))] = cur_dir.rstrip('/') + '/' + m.group(3)
            continue
        if (m := RE_FAT_DELETED.match(line)):
            last = dict(pos=(place(m.group(1)), int(m.group(2))), dir=cur_dir, name=None,
                        first=int(m.group(4)), size=int(m.group(3)), run=None,
                        reason='no run line', written=None, dircluster=None)
            entries.append(last)
            continue
        if (m := RE_RUN.match(line)):
            pos = (place(m.group(1)), int(m.group(2)))
            e = next((x for x in entries if x['pos'] == pos and x['name'] is None), None)
            if e is None:
                notes.append(f'run line without an entry: {line.strip()}')
                continue
            e['run'] = (int(m.group(3)), int(m.group(4)))
            e['reason'] = m.group(6)
            last = e
            continue
        if ex_mode and (m := RE_EX_DELETED.match(line)):
            last = dict(pos=(int(m.group(1)), int(m.group(2))), dir=None, name=m.group(3).strip(),
                        first=int(m.group(5)) if m.group(5) else None,
                        size=int(m.group(6)) if m.group(6) else None, run=None,
                        reason=m.group(4), written=None, dircluster=int(m.group(1)))
            entries.append(last)
            continue
        if (m := RE_FAT_OTHER.match(line)):
            notes.append(f'deleted entry that is not a file: {line.strip()}')
            continue
        if (m := RE_WRITTEN.match(line)) and last is not None:
            last['written'] = os.path.basename(m.group(1))
    for e in entries:
        if e['dircluster'] is not None:
            e['dir'] = '/' if e['dircluster'] == root_cluster else dirmap.get(e['dircluster'])
    return entries, coverage, notes


# --- truth ------------------------------------------------------------------

def load_truth(path):
    with open(path, newline='') as fh:
        rows = list(csv.DictReader(fh, delimiter='\t'))
    for r in rows:
        r['chain'] = [int(c) for c in r['chain'].split(',')] if r['chain'] else []
        r['size'] = int(r['size_bytes'])
        r['t'] = 0 if r['created'] == 'ZERO' else datetime.datetime.strptime(
            r['created'], '%Y-%m-%d %H:%M:%S').timestamp()
        r['dir'] = os.path.dirname(r['path']) or '/'
        r['base'] = os.path.basename(r['path'])
    return rows


def map_entries(entries, truth, fails, card):
    """Pairs each listed entry with its truth row (or None)."""
    deleted = [r for r in truth if r['deleted'] == 'yes']
    used = {}
    pairs = []
    for e in entries:
        if e['name'] is None:  # FAT32: no name survives; directory, first cluster, size
            cand = [r for r in deleted if r['dir'] == e['dir'] and r['chain'][:1] == [e['first']]
                    and r['size'] == e['size']]
        else:  # exFAT keeps the name
            # Names are unique on a card; the directory is checked when the report lets us resolve it.
            cand = [r for r in deleted if r['base'] == e['name'] and e['dir'] in (None, r['dir'])]
            cand = [r for r in cand if (e['first'] is None or r['chain'][:1] == [e['first']])
                    and (e['size'] is None or r['size'] == e['size'])]
        if len(cand) != 1 or id(cand[0]) in used:
            fails.append(f'FAIL {card}: extra entry {"root" if e["pos"][0] == 0 else "c" + str(e["pos"][0])} s{e["pos"][1]} '
                         f'dir={e["dir"]} name={e["name"]} cluster={e["first"]} size={e["size"]}: '
                         f'{len(cand)} truth rows match' + (', already taken' if cand and id(cand[0]) in used else ''))
            pairs.append((e, None))
            continue
        used[id(cand[0])] = e
        pairs.append((e, cand[0]))
    missed = [r for r in deleted if id(r) not in used]
    return pairs, missed


def judge(card, e, r, outdir, plant_flip):
    """right / wrong / refused for one mapped entry."""
    if e['written'] is None:
        return 'refused'
    path = os.path.join(outdir, e['written'])
    if not os.path.isfile(path):
        return 'wrong'  # claimed written but no file: never counted as right
    with open(path, 'rb') as fh:
        data = bytearray(fh.read())
    if plant_flip[0] and data:
        data[0] ^= 1
        plant_flip[0] = False
    return 'right' if bytes(data) == expected_bytes(card, r['tagname'], r['size']) else 'wrong'


def overlap(a, b):
    return a[0] <= b[1] and b[0] <= a[1]


def score_card(binary, cards_dir, outdir, name, plant=None):
    """Returns dict with per-rule counts, fails, diffs, per-file rows."""
    card = name + '.img'
    fails = []
    odir = os.path.join(outdir, name)
    os.makedirs(odir, exist_ok=True)
    stdout_p = os.path.join(outdir, name + '.stdout')
    if not os.path.exists(stdout_p):
        try:
            p = subprocess.run([binary, os.path.join(cards_dir, card), '--recover', '--output', odir],
                               capture_output=True, text=True, timeout=TIMEOUT)
            out, code, err = p.stdout, p.returncode, p.stderr
        except subprocess.TimeoutExpired:
            # Reported as "FAIL <card>: exit status timeout" below, so the run goes on.
            out, code, err = '', 'timeout', f'no result after {TIMEOUT} s\n'
        with open(stdout_p, 'w') as fh:
            fh.write(out)
        with open(os.path.join(outdir, name + '.status'), 'w') as fh:
            fh.write(f'{code}\n{err}')
    status = open(os.path.join(outdir, name + '.status')).read().split('\n', 1)
    text = open(stdout_p).read()
    truth = load_truth(os.path.join(cards_dir, name + '.truth.tsv'))
    if plant == 'b':
        a, b = [r for r in truth if r['deleted'] == 'yes'][:1] + [r for r in truth if r['deleted'] == 'no'][:1]
        a['tagname'], b['tagname'] = b['tagname'], a['tagname']
    if plant == 'c':
        truth.remove(next(r for r in truth if r['deleted'] == 'yes'))
    entries, coverage, notes = parse_report(text)
    fs = name.split('-')[1]
    if status[0] != '0':
        fails.append(f'FAIL {name}: exit status {status[0]}')
    if fs in ('fat32', 'fat16', 'fat12') and coverage != 'complete':
        fails.append(f'FAIL {name}: coverage {coverage!r}')
    pairs, missed = map_entries(entries, truth, fails, name)
    flip = [plant == 'a']
    judged = []  # (entry, truth row, verdict)
    for e, r in pairs:
        if r is not None:
            judged.append((e, r, judge(card, e, r, odir, flip)))
    res = {k: collections.Counter() for k in RULES}
    for _, _, v in judged:
        res['today'][v] += 1
    res['today']['missed'] = len(missed)
    res['today']['extra'] = sum(1 for _, r in pairs if r is None)
    # Rules P and T. Rivals: "rec" = the recovered entries' runs (as score_rules.py);
    # "all" = every listed entry with an implied run, a refused one included. A refused
    # entry stays refused; only a recovered entry can be refused by a rule.
    rival = {'rec': [(e, r) for e, r, v in judged if e['written'] is not None and e['run']],
             'all': [(e, r) for e, r, v in judged if e['run']]}
    refused_by = {}
    for rule in RULES[1:]:
        kind, scope = rule.split('-')
        c = collections.Counter()
        for e, r, v in judged:
            refuse = False
            if fs == 'fat32' and e['written'] is not None and e['run']:
                others = [r2 for e2, r2 in rival[scope] if e2 is not e and overlap(e['run'], e2['run'])]
                refuse = bool(others) if kind == 'P' else any(r2['t'] >= r['t'] for r2 in others)
            if refuse:
                refused_by.setdefault(rule, set()).add(id(e))
                c['refused'] += 1
                c['lost' if v == 'right' else 'saved'] += 1
            else:
                c[v] += 1
        c['missed'] = len(missed)
        res[rule] = c
    for kind in ('P', 'T'):
        if not refused_by.get(f'{kind}-rec', set()) <= refused_by.get(f'{kind}-all', set()):
            fails.append(f'FAIL {name}: {kind}-all does not refuse everything {kind}-rec refuses')
    rows = [(r['path'], v, e['reason']) for e, r, v in judged] + [(r['path'], 'missed', '') for r in missed]
    return dict(name=name, res=res, fails=fails, notes=notes, rows=rows, coverage=coverage,
                status=status[0], truth=truth, judged=judged)


# --- expectations from the brief (section 4) --------------------------------

def expectations(r):
    diffs, name = [], r['name']
    scen, fs = name.split('-')[0], name.split('-')[1]
    verdict = {row[0]: row[1] for row in r['rows']}
    t = r['res']['today']
    if r['status'] != '0':
        diffs.append(f'DIFF {name}: exit status {r["status"]}')
    if t['extra']:
        diffs.append(f'DIFF {name}: {t["extra"]} extra')
    if scen in ('D01', 'D09') and (t['wrong'] or t['refused'] or t['missed']):
        diffs.append(f'DIFF {name}: every deleted file should be right, got {dict(t)}')
    if fs == 'fat32' and name.endswith('-first'):
        want = {('D02', '/A.BIN'): 'refused', ('D02d', '/A.BIN'): 'wrong',
                ('D07', '/DA/A.BIN'): 'right', ('D07', '/DB/B.BIN'): 'wrong'}
        for (s, p), v in want.items():
            if scen == s and verdict.get(p) != v:
                diffs.append(f'DIFF {name}: {p} expected {v}, got {verdict.get(p)}')
    return diffs


# --- output -----------------------------------------------------------------

def table(title, rows, cols):
    out = [title, '  ' + f'{"":20}' + ''.join(f'{c:>9}' for c in cols)]
    for k, c in rows:
        out.append('  ' + f'{k:20}' + ''.join(f'{c[x]:>9}' for x in cols))
    return '\n'.join(out)


def group(results, rule, keyf, fs_only=None):
    g = collections.defaultdict(collections.Counter)
    for r in results:
        if fs_only and r['name'].split('-')[1] != fs_only:
            continue
        for k, v in r['res'][rule].items():
            g[keyf(r['name'])][k] += v
    return sorted(g.items())


def main():
    args = sys.argv[1:]
    plant = card_only = None
    if '--plant' in args:
        i = args.index('--plant')
        plant = args[i + 1]
        del args[i:i + 2]
    if '--card' in args:
        i = args.index('--card')
        card_only = args[i + 1]
        del args[i:i + 2]
    if len(args) != 3 or (plant and not card_only):
        sys.exit(__doc__)
    binary, cards_dir, outdir = args
    if os.path.exists(outdir) and not plant:
        sys.exit(f'refusing: {outdir} exists')
    os.makedirs(outdir, exist_ok=True)
    names = sorted(f[:-4] for f in os.listdir(cards_dir) if f.endswith('.img'))
    if card_only:
        names = [card_only]
    results = [score_card(binary, cards_dir, outdir, n, plant) for n in names]
    if plant:
        base = score_card(binary, cards_dir, outdir, names[0], None)
        for label, r in (('unplanted', base), (f'plant {plant}', results[0])):
            print(f'{label}: {names[0]}')
            for rule in RULES:
                print('  ', rule, {k: r['res'][rule][k] for k in CELLS + ['extra']})
            print('  rows:', r['rows'])
            print('  fails:', r['fails'] or 'none')
        return
    lines = []
    for r in results:
        t = r['res']['today']
        lines.append(f'{r["name"]:28} right {t["right"]:3} wrong {t["wrong"]:3} refused {t["refused"]:3} '
                     f'missed {t["missed"]:3} extra {t["extra"]}  coverage {r["coverage"]}')
    lines.append('')
    for rule in RULES:
        fsf = None if rule == 'today' else 'fat32'
        label = 'TODAY (every card)' if rule == 'today' else f'RULE {rule} (FAT32)'
        cols = CELLS + (['lost', 'saved'] if rule != 'today' else [])
        for by, keyf in (('scenario', lambda n: n.split('-')[0]), ('filesystem', lambda n: n.split('-')[1]),
                         ('cluster', lambda n: n.split('-')[2]), ('clock', lambda n: n.split('-')[3]),
                         ('allocator', lambda n: n.split('-')[4]),
                         ('scenario and allocator', lambda n: n.split('-')[0] + ' ' + n.split('-')[4]),
                         ('clock and allocator', lambda n: n.split('-')[3] + ' ' + n.split('-')[4])):
            lines.append(table(f'{label} by {by}', group(results, rule, keyf, fsf), cols))
            lines.append('')
        tot = collections.Counter()
        for r in results:
            if fsf is None or r['name'].split('-')[1] == fsf:
                tot.update(r['res'][rule])
        lines.append(table(f'{label} TOTAL', [('all', tot)], cols))
        lines.append('')
    fails = [f for r in results for f in r['fails']]
    diffs = [d for r in results for d in expectations(r)]
    lines += [f'notes: {n}' for r in results for n in r['notes']]
    lines += fails + diffs
    lines.append(f'{len(results)} cards, {len(fails)} FAIL lines, {len(diffs)} DIFF lines (expectations of the brief)')
    text = '\n'.join(lines)
    print(text)
    with open(os.path.join(outdir, 'scores.txt'), 'w') as fh:
        fh.write(text + '\n')
    sys.exit(1 if fails else 0)


main()
