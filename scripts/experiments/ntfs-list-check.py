#!/usr/bin/env -S python3 -I
"""Compares the NTFS listing Taphonomy prints with The Sleuth Kit.

Usage: ntfs-list-check.py BINARY IMAGE...
       ntfs-list-check.py --truth FILE BINARY IMAGE

For each image: runs BINARY, takes the first NTFS volume (a partition or the
whole image), runs `fls -l -r -p -u` on it and compares the live lines' sets
of (record, kind, size, path) and (record, stream, size, path). Three
differences are expected, recognised by rule and printed: a file with no
unnamed $DATA that fls shows only by its index rows, a record the report
counts for its $ATTRIBUTE_LIST, and a row only fls has from a stale directory
index: one for a record that `istat` calls not allocated, or a file or
directory row whose name `istat` does not give the record, as a removed hard
link leaves.

For each record listed as deleted it compares names, unnamed size and stream
names with `istat`, and every record `ils -A` lists that `istat` gives a name
must be in the report. istat prints a DOS name without saying so: an upper
case 8.3 name that only istat has is expected where the report lists another
name of the record. Each use is printed and totalled. Records counted for an
$ATTRIBUTE_LIST are not compared.

--truth FILE scores each deleted line that has a path against a TSV with
columns id kind path size sha256 state order present_path, rows whose state
is deleted. A score is a measurement: it fails no image.

FLS, ISTAT and ILS name other programs, so a test can alter their output.
One OK or FAIL line per image; exit 1 if any image fails.
"""

import os
import re
import subprocess
import sys

KINDS = "orphan directory|orphan file|directory|stream|file"
LINE = re.compile(rf"      r(\d+) +({KINDS}) +(.*)")
SIZE = re.compile(r"(?:(\d+) bytes|(no data)|(size unknown))  (.*)")
DELETED = re.compile(rf"      r(\d+) +deleted ({KINDS}) +(.*)")
COUNTED = re.compile(r"      r(\d+) +counted: (.*)")
FLS_ROW = re.compile(r"\S+\s+(\d+)-(\d+)-\d+:")
ISTAT_DATA = re.compile(
    r"Type: \$DATA \(128-\d+\)\s+Name: (.*?)\s+(?:Non-Resident|Resident)(?:, \w+)*\s+size: (\d+)"
)
DOS_NAME = re.compile(r"[^a-z ./]{1,8}(\.[^a-z ./]{0,3})?")


def unescape(text):
    """The report's \\u{XXXX} code units back as text."""
    text = re.sub(r"\\u\{([0-9A-F]{4})\}", lambda m: chr(int(m[1], 16)), text)
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def split(kind, rest):
    """A line's size ("-" if it has none) and the rest of it."""
    if s := SIZE.fullmatch(rest):
        return s[1] or s[2] or s[3], s[4]
    return "-", rest


def deleted_lines(listed):
    """Each record listed as deleted: its names, size, streams and lines, a
    line being (path or None, size, is a stream)."""
    records = {}
    for line in listed:
        if not (m := DELETED.fullmatch(line)):
            continue
        record, kind = m[1], m[2]
        size, rest = split(kind, m[3])
        entry = records.setdefault(
            record, {"names": set(), "size": None, "streams": [], "paths": []}
        )
        if kind == "stream":
            entry["streams"].append((unescape(rest), size))
            continue
        entry["size"] = size
        if kind.startswith("orphan"):
            entry["names"].add(unescape(rest.split("  ", 1)[1]))
            entry["paths"].append((None, size))
        else:
            entry["names"].add(unescape(rest.rsplit("/", 1)[-1]))
            entry["paths"].append((unescape(rest), size))
    return records


def report(binary, image):
    """The start sector, live rows, attribute-list records and deleted records
    of the first volume."""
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
        size, rest = split(kind, rest)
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
    return start, names, long_listed, deleted_lines(listed)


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


def sleuth(tool, *args):
    """One Sleuth Kit program's output as lines."""
    command = [os.environ.get(tool.upper(), tool), *args]
    out = subprocess.run(command, capture_output=True, check=True).stdout
    return out.decode("utf-8", "surrogateescape").split("\n")


def istat(image, start, record):
    """A record's names, unnamed size (None without one), stream names, and
    whether it is not allocated."""
    names, size, streams, free = set(), None, set(), False
    for line in sleuth("istat", "-o", start, image, record):
        free = free or line.startswith("Not Allocated ")
        if line.startswith("Name: "):
            names.add(line.removeprefix("Name: "))
        elif m := ISTAT_DATA.match(line):
            if m[1] == "N/A":
                size = m[2]
            else:
                streams.add(m[1])
    return names, size, streams, free


def stale(image, start, row, asked):
    """Why a row only fls has comes from a stale directory index, or None.
    `asked` keeps istat's answer for each record."""
    record, kind, _, path = row
    if record not in asked:
        asked[record] = istat(image, start, record)
    names, _, _, free = asked[record]
    if free:
        return f"a stale index row, istat calls it not allocated: {path!r}"
    # A removed hard link: the record lives on under other names.
    if kind in ("file", "dir") and path.rsplit("/", 1)[-1] not in names:
        return f"a stale index row, istat gives the record no such name: {path!r}"
    return None


def check_deleted(name, image, start, ours, long_listed):
    """The failures among the deleted records, and the DOS names passed over."""
    failures, passed_over = [], 0
    for record, entry in sorted(ours.items(), key=lambda e: int(e[0])):
        if record in long_listed:
            print(f"  not compared {name}: record {record} is counted for its $ATTRIBUTE_LIST")
            continue
        names, size, streams, _ = istat(image, start, record)
        for extra in sorted(names - entry["names"]):
            if entry["names"] and DOS_NAME.fullmatch(extra):
                passed_over += 1
                print(f"  expected {name}: record {record} DOS name only in istat: {extra!r}")
            else:
                failures.append(f"record {record}: name only in istat: {extra!r}")
        for extra in sorted(entry["names"] - names):
            failures.append(f"record {record}: name only in report: {extra!r}")
        # A directory without an unnamed $DATA shows no size.
        wanted = {size} if size is not None else {"no data", "-"}
        if entry["size"] is not None and entry["size"] not in wanted:
            failures.append(f"record {record}: size {entry['size']}, istat {size}")
        if {s for s, _ in entry["streams"]} != streams:
            failures.append(f"record {record}: streams {entry['streams']}, istat {streams}")
    for line in sleuth("ils", "-A", "-o", start, image):
        record = line.split("|")[0]
        if record.isdigit() and record not in ours and record not in long_listed:
            if istat(image, start, record)[0]:
                failures.append(f"record {record}: named in istat, not in the report")
    return failures, passed_over


def score(truth, ours):
    """Prints how the deleted lines' paths compare with a truth table."""
    paths, present = {}, {}
    with open(truth, encoding="utf-8", errors="surrogateescape") as rows:
        for row in rows:
            fields = row.rstrip("\n").split("\t")
            if len(fields) == 8 and fields[5] == "deleted":
                paths.setdefault(fields[2], set()).add(fields[3])
                if fields[7] != "-":
                    present.setdefault(fields[7], set()).add(fields[3])
    lines = []
    for record, entry in ours.items():
        for path, size in entry["paths"]:
            lines.append((record, path, size, "names"))
        for stream, size in entry["streams"]:
            for path, _ in entry["paths"] or [(None, None)]:
                joined = None if path is None else f"{path}:{stream}"
                lines.append((record, joined, size, "streams"))
    for group in ("names", "streams"):
        true = renamed = orphans = 0
        wrong, sizes = [], []
        for record, path, size, of in sorted(lines, key=lambda x: (int(x[0]), str(x[1]))):
            if of != group:
                continue
            if path is None:
                orphans += 1
                continue
            if path in paths:
                true += 1
                wanted = paths[path]
            elif path in present:
                renamed += 1
                wanted = present[path]
            else:
                wrong.append(f"r{record} {path!r}")
                continue
            # A directory's line has no size and its row says 0.
            if size.isdigit() and size not in wanted:
                sizes.append(f"r{record} {path!r}: {size}, truth {sorted(wanted)}")
        print(
            f"  truth {group}: {true} true, {renamed} present folder name, "
            f"{len(wrong)} wrong path, {orphans} orphan, {len(sizes)} size differences"
        )
        for line in wrong:
            print(f"    wrong path {line}")
        for line in sizes:
            print(f"    size {line}")


def check(binary, image, truth=None):
    name = os.path.basename(image)
    ours = report(binary, image)
    if ours is None:
        print(f"FAIL {name}: no NTFS listing in the report")
        return False
    start, ours, long_listed, deleted = ours
    try:
        theirs, indexed = fls(image, start)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"FAIL {name}: fls did not run: {error}")
        return False
    shown = {row[0] for row in theirs if row[1] != "stream"}
    failures, asked = [], {}
    for side, row in sorted(
        [("report", r) for r in ours - theirs] + [("fls", r) for r in theirs - ours]
    ):
        record, kind, size, _ = row
        if record in long_listed:
            why = "counted for its $ATTRIBUTE_LIST"
        elif (side, kind, size) == ("report", "file", "no data") and record in indexed - shown:
            why = "no unnamed $DATA, fls shows its index rows"
        elif side == "fls" and (why := stale(image, start, row, asked)):
            pass
        else:
            failures.append(f"only in {side}: {row!r}")
            continue
        print(f"  expected {name}: record {record} only in {side}: {why}")
    try:
        more, passed_over = check_deleted(name, image, start, deleted, long_listed)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"FAIL {name}: istat or ils did not run: {error}")
        return False
    failures += more
    if truth:
        score(truth, deleted)
    if failures or not theirs:
        first = failures[0] if failures else "fls printed no row"
        print(f"FAIL {name}: {len(failures)} differences, first {first}")
        return False
    print(
        f"OK {name}: {len(ours)} rows, fls {len(theirs)}; "
        f"{len(deleted)} deleted records, {passed_over} DOS names only in istat"
    )
    return True


def main():
    args, truth = sys.argv[1:], None
    if args[:1] == ["--truth"]:
        truth, args = args[1] if len(args) > 1 else None, args[2:]
    if len(args) < 2 or (truth and len(args) != 2):
        print("usage: ntfs-list-check.py [--truth FILE] BINARY IMAGE...", file=sys.stderr)
        return 2
    results = [check(args[0], image, truth) for image in args[1:]]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
