#!/usr/bin/env python3
"""sector-zero-binary.py, for ADR-0027.

Usage: sector-zero-binary.py BINARY IMAGE...
Runs BINARY on each image (no option, so nothing is written) and prints one TSV
row: image, first non-blank line after the digest block, coverage, volumes
analysed, exit status."""
import subprocess, sys, os
b = sys.argv[1]
print('image\tfirst_line\tcoverage\tvolumes_analysed\texit')
for p in sys.argv[2:]:
    try:
        r = subprocess.run([b, p], capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        print('\t'.join([os.path.basename(p), '', '?', '?', 'timeout']))
        continue
    L = r.stdout.splitlines()
    first = next((l.strip() for l in L[4:] if l.strip()), '')
    cov = next((l.split(None, 1)[1].strip() for l in L if l.startswith('coverage')), '?')
    va = next((l.split()[-1] for l in L if 'volumes analysed' in l), '?')
    print('\t'.join([os.path.basename(p), first, cov, va, str(r.returncode)]))
