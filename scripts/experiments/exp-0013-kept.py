"""exp-0013-kept.py: for EXP-0013 Appendix A (ADR-0026). Tallies the wrong files rule P-all keeps (no other listed run overlaps), by gap file or scenario file. Read only.

Usage: exp-0013-kept.py exp-0013-score.py BINARY CARDS_DIR SCORES_DIR
  SCORES_DIR holds the reports exp-0013-score.py wrote for CARDS_DIR."""
import sys, os, collections
src = open(sys.argv[1]).read().rsplit('\nmain()', 1)[0]
ns = {'__name__': 'scorer'}; exec(compile(src, 'score', 'exec'), ns)
tot = collections.Counter()
for f in sorted(os.listdir(sys.argv[3])):
    if not f.endswith('.img'): continue
    name = f[:-4]
    r = ns['score_card'](sys.argv[2], sys.argv[3], sys.argv[4], name)
    for e, t, v in r['judged']:
        if v == 'wrong' and e['run'] and not any(e2 is not e and e2['run'] and ns['overlap'](e['run'], e2['run']) for e2, _, _ in r['judged']):
            tot[(name.split('-')[0], 'gap' if t['path'].startswith('/T/') else 'scenario')] += 1
for k, v in sorted(tot.items()): print(k, v)
print('total', sum(tot.values()))
