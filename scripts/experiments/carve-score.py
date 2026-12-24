#!/usr/bin/env python3
"""Judges what --carve wrote against an image's published truth (ADR-0036).

usage: taphonomy IMAGE --carve --output OUTDIR | carve-score.py IMAGE TRUTH OUTDIR

TRUTH is a tab-separated table with a header row, in one of two forms:
one row a file with `start_offset`, `length` and `sha256`; or NIST's
layouts as rows of `image`, `file`, `type`, `fragment_entries` (sector
ranges), `stated_bytes` and `layout_bytes`, whose digests are taken from
IMAGE at those ranges. A photo is expected where it lies whole in one run.

Prints one line for each written file (right, or wrong: not a truth file)
and for each expected photo not written (missed, with the report's line for
its offset). Exit status 0 only where nothing is wrong or missed.
"""

import csv
import hashlib
import os
import re
import sys


def digest(data):
    return hashlib.sha256(data).hexdigest()


def layout(row, image):
    """(offset, sha256) of a NIST layout row, or None where not one run."""
    parts = []
    for entry in row["fragment_entries"].split(";"):
        name, sectors = entry.rsplit(":", 1)
        number = re.search(r"\((\d+)\)$", name.strip())
        first, last = (int(n) for n in sectors.split("-"))
        parts.append((int(number.group(1)) if number else 1, first, last))
    parts.sort()
    if any(b[1] != a[2] + 1 for a, b in zip(parts, parts[1:])):
        return None
    stated, held = row["stated_bytes"], int(row["layout_bytes"])
    if stated.isdigit() and int(stated) != held:
        return None
    image.seek(parts[0][1] * 512)
    return parts[0][1] * 512, digest(image.read(held))


def expected(image_path, truth_path):
    """sha256 -> (name, offset) of every photo that should be written, which
    is none where every photo of a layout is in pieces."""
    stem = os.path.splitext(os.path.basename(image_path))[0]
    found, rows = {}, 0
    with open(truth_path, newline="") as truth, open(image_path, "rb") as image:
        for row in csv.DictReader(truth, delimiter="\t"):
            if "sha256" in row:
                rows += 1
                found[row["sha256"]] = (row["file"], int(row["start_offset"]))
            elif row["image"] == stem and row["type"] == "jpg":
                rows += 1
                run = layout(row, image)
                if run:
                    found[run[1]] = (row["file"], run[0])
    if not rows:
        sys.exit(f"FAIL {truth_path} has no photo row for {image_path}")
    return found


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__.split("\n\n")[1])
    image, truth, out = sys.argv[1:]
    want = expected(image, truth)
    report = sys.stdin.read().splitlines()
    wrong, written = 0, set()
    for name in sorted(os.listdir(out)):
        with open(os.path.join(out, name), "rb") as handle:
            found = digest(handle.read())
        if found in want:
            written.add(found)
            print(f"right\t{name}\t{want[found][0]}")
        else:
            wrong += 1
            print(f"wrong\t{name}\tnot a truth file, sha256 {found}")
    for sha, (name, offset) in sorted(want.items(), key=lambda item: item[1][1]):
        if sha in written:
            continue
        lines = [line.strip() for line in report if line.startswith(f"  jpeg at {offset} ")]
        print(f"missed\t{offset}\t{name}\t{lines[0] if lines else 'no line reported'}")
    print(f"expected {len(want)}, right {len(written)}, wrong {wrong}, missed {len(want) - len(written)}")
    sys.exit(1 if wrong or len(written) < len(want) else 0)


if __name__ == "__main__":
    main()
