#!/usr/bin/env -S python3 -I
"""Judges every file Taphonomy writes for an NTFS volume's deleted streams.

Usage: ntfs-recover-check.py [--truth FILE]... BINARY IMAGE...

For each image: runs BINARY with --recover --output into a fresh folder under
TMPDIR, then judges each written file. With truth, given as one TSV for each
image in order (columns id kind path size sha256 state order present_path,
rows of kind file or stream and state deleted), an unnamed $DATA is right if its
size and digest are a row's. A named stream, and every file without truth, is
right if The Sleuth Kit's icat reads the same bytes for that record and
attribute.

A stream spread over records is not asked of icat, which follows the damaged
$ATTRIBUTE_LIST: with truth, every file of a record that has one is judged by
the truth, and a name with -x (its first extent is in another record) is wrong
without it, never passed unchecked.

One line per image: right, wrong and, with truth, the deleted files not
written. Each wrong file is named. Exit 1 if any file is wrong.

A report with no coverage line, or a failing icat or istat, ends the run with
an error naming the image.

ICAT and ISTAT name other programs, so a test can alter their output.
"""

import collections
import csv
import hashlib
import os
import re
import subprocess
import sys
import tempfile

TABLE = re.compile(r"partition (\d+) +type \S+ +start (\d+) ")
GPT = re.compile(r"partition (\d+) +.*?first LBA (\d+)")
WRITTEN = re.compile(r"p(\d+)-r(\d+)-s\d+(-x\d+)?-a(\d+)\.bin")
UNNAMED = re.compile(r"Type: \$DATA \(128-(\d+)\)\s+Name: (?:N/A|\$Data)\s")


def run(*command):
    return subprocess.run(command, capture_output=True, check=False).stdout


def tool(image, variable, default, *arguments):
    """The output of a Sleuth Kit program, which must succeed."""
    done = subprocess.run(
        (os.environ.get(variable, default), *arguments), capture_output=True, check=False
    )
    if done.returncode:
        sys.exit(f"{image}: {default} failed with status {done.returncode}")
    return done.stdout


def digest(data):
    return len(data), hashlib.sha256(data).hexdigest()


def deleted_files(path):
    with open(path, encoding="utf-8", newline="") as handle:
        rows = csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE)
        return collections.Counter(
            (int(r["size"]), r["sha256"])
            for r in rows
            if r["kind"] in ("file", "stream") and r["state"] == "deleted"
        )


def judge(binary, image, truth):
    with tempfile.TemporaryDirectory() as work:
        out = os.path.join(work, "out")
        os.mkdir(out)
        report = run(binary, image, "--recover", "--output", out).decode("utf-8", "replace")
        starts = {0: 0}
        # A report that stopped short would leave nothing to judge.
        if not any(line.startswith("coverage") for line in report.splitlines()):
            sys.exit(f"{image}: {binary} printed no coverage line")
        for line in report.splitlines():
            if at := TABLE.match(line) or GPT.match(line):
                starts[int(at[1])] = int(at[2])
        left = deleted_files(truth) if truth else None
        right, wrong, by_icat = 0, [], []
        for name in sorted(os.listdir(out)):
            partition, record, extension, attribute = WRITTEN.fullmatch(name).groups()
            partition, record, attribute = int(partition), int(record), int(attribute)
            with open(os.path.join(out, name), "rb") as handle:
                own = digest(handle.read())
            where = ("-o", str(starts[partition]), image)
            named = True
            if left is not None:
                istat = tool(image, "ISTAT", "istat", *where, str(record))
                unnamed = UNNAMED.findall(istat.decode("utf-8", "replace"))
                spread = b"$ATTRIBUTE_LIST" in istat
                named = not spread and str(attribute) not in unnamed
            if extension and left is None:
                good = False
            elif named:
                address = f"{record}-128-{attribute}"
                good = digest(tool(image, "ICAT", "icat", *where, address)) == own
                if good:
                    by_icat.append(own)
            else:
                good = left[own] > 0
                left[own] -= good
            right += good
            if not good:
                wrong.append(name)
        missing = None
        if left is not None:
            # A named stream icat judged takes its row too, where the truth
            # has one, after the files the truth alone judges.
            left -= collections.Counter(by_icat)
            missing = sum(left.values())
        return right, wrong, missing


def main(arguments):
    truths = []
    while arguments[:1] == ["--truth"]:
        truths.append(arguments[1])
        arguments = arguments[2:]
    if len(arguments) < 2 or (truths and len(truths) != len(arguments) - 1):
        sys.exit(__doc__)
    binary, images = arguments[0], arguments[1:]
    total = collections.Counter()
    for index, image in enumerate(images):
        right, wrong, missing = judge(binary, image, truths[index] if truths else None)
        total.update(right=right, wrong=len(wrong), missing=missing or 0)
        tail = "" if missing is None else f", {missing} not written"
        print(f"{os.path.basename(image)}: {right} right, {len(wrong)} wrong{tail}")
        for name in wrong:
            print(f"  wrong: {name}")
    tail = f", {total['missing']} not written" if truths else ""
    print(f"total: {total['right']} right, {total['wrong']} wrong{tail}")
    return 1 if total["wrong"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
