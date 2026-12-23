#!/usr/bin/env -S python3 -I
"""Compares the NTFS live listing Taphonomy prints with The Sleuth Kit's fls.

Usage: ntfs-list-check.py BINARY IMAGE...

For each image: runs BINARY, takes the first NTFS volume (a partition or the
whole image), runs `fls -l -r -p -u` on it (FLS names another, so a test can
alter its output) and compares the sets of (record, kind, size, path) and
(record, stream, size, path). Two differences are expected, recognised by rule
and printed: a file with no unnamed $DATA that fls shows only by its index
rows, and a record the report counts for its $ATTRIBUTE_LIST. One OK or FAIL
line per image; exit 1 if any image fails.
"""

import os
import re
import subprocess
import sys

KINDS = "orphan directory|orphan file|directory|stream|file"
LINE = re.compile(rf"      r(\d+) +({KINDS}) +(.*)")
SIZE = re.compile(r"(?:(\d+) bytes|(no data)|(size unknown))  (.*)")
COUNTED = re.compile(r"      r(\d+) +counted: (.*)")
FLS_ROW = re.compile(r"\S+\s+(\d+)-(\d+)-\d+:")


def unescape(text):
    """The report's \\u{XXXX} code units back as text."""
    text = re.sub(r"\\u\{([0-9A-F]{4})\}", lambda m: chr(int(m[1], 16)), text)
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def report(binary, image):
    """The start sector, rows and attribute-list records of the first volume."""
    out = subprocess.run([binary, image], capture_output=True, text=True).stdout
    starts, start, listed = {}, None, []
    lines = iter(out.splitlines())
    for line in lines:
        if m := re.match(r"partition (\d+) +type \S+ +start (\d+)", line):
            starts[m[1]] = m[2]
        if m := re.match(r"(?:partition (\d+)|whole image) +filesystem NTFS", line):
            start = starts[m[1]] if m[1] else "0"
            break
    for line in lines:
        if line.startswith("    NTFS: deleted files"):
            break
        listed.append(line)
    else:
        return None

    paths, names, streams, long_listed = {}, set(), [], set()
    for line in listed:
        if m := COUNTED.fullmatch(line):
            if m[2] == "has an $ATTRIBUTE_LIST":
                long_listed.add(m[1])
            continue
        if not (m := LINE.fullmatch(line)):
            continue
        record, kind, rest = m[1], m[2], m[3]
        size = "-"
        if s := SIZE.fullmatch(rest):
            size, rest = s[1] or s[2] or s[3], s[4]
        if kind == "stream":
            streams.append((record, size, unescape(rest)))
            continue
        if kind.startswith("orphan"):
            rest = "orphan: " + rest
        path = unescape(rest.removeprefix("/"))
        paths.setdefault(record, []).append(path)
        names.add((record, "dir" if kind == "directory" else kind, size, path))
    for record, size, name in streams:
        # Record 5 is the root, whose path is empty.
        for path in paths.get(record, [""] if record == "5" else ["<no name>"]):
            names.add((record, "stream", size, f"{path}:{name}"))
    return start, names, long_listed


def fls(image, start):
    """fls's rows, and the records it shows by index rows."""
    command = [os.environ.get("FLS", "fls"), "-l", "-r", "-p", "-u", "-o", start, image]
    out = subprocess.run(command, capture_output=True, check=True).stdout
    rows, indexed = set(), set()
    for line in out.decode("utf-8", "surrogateescape").split("\n"):
        fields = line.split("\t")
        if not (m := FLS_ROW.match(fields[0])):
            continue
        # fls shows a directory's stream again under its "." entry.
        path = fields[1].replace("/.:", ":")
        record, attribute, size = m[1], m[2], fields[-3]
        stream = ":" in path.rsplit("/", 1)[-1]
        if attribute == "128":
            rows.add((record, "stream" if stream else "file", size, path))
        elif stream:
            indexed.add(record)
        elif attribute == "144":
            rows.add((record, "dir", "-", path))
        else:
            rows.add((record, "attribute " + attribute, size, path))
    return rows, indexed


def check(binary, image):
    name = os.path.basename(image)
    ours = report(binary, image)
    if ours is None:
        print(f"FAIL {name}: no NTFS listing in the report")
        return False
    start, ours, long_listed = ours
    try:
        theirs, indexed = fls(image, start)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"FAIL {name}: fls did not run: {error}")
        return False
    shown = {row[0] for row in theirs if row[1] != "stream"}
    failures = []
    for side, row in sorted(
        [("report", r) for r in ours - theirs] + [("fls", r) for r in theirs - ours]
    ):
        record, kind, size, _ = row
        if record in long_listed:
            why = "counted for its $ATTRIBUTE_LIST"
        elif (side, kind, size) == ("report", "file", "no data") and record in indexed - shown:
            why = "no unnamed $DATA, fls shows its index rows"
        else:
            failures.append(f"only in {side}: {row!r}")
            continue
        print(f"  expected {name}: record {record} only in {side}: {why}")
    if failures or not theirs:
        first = failures[0] if failures else "fls printed no row"
        print(f"FAIL {name}: {len(failures)} differences, first {first}")
        return False
    print(f"OK {name}: {len(ours)} rows, fls {len(theirs)}")
    return True


def main():
    if len(sys.argv) < 3:
        print("usage: ntfs-list-check.py BINARY IMAGE...", file=sys.stderr)
        return 2
    results = [check(sys.argv[1], image) for image in sys.argv[2:]]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
