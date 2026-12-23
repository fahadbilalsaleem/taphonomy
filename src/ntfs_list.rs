//! An NTFS volume's live files, directories and named data streams, listed
//! from its `$MFT` records (stage S2, `ADR-0034`).
//!
//! Paths are built from each name's parent reference, never from a directory
//! index, by reading parent records; only the last parent resolved is kept.
//! Records that are not in use are counted and not assessed. No
//! `$ATTRIBUTE_LIST` is followed: what the base record holds is listed and
//! the record is counted as not listed.

use crate::evidence::EvidenceReader;
use crate::filesystem::{le_u16, le_u64};
use crate::ntfs_mft::{Mft, ReadRecordError};
use crate::ntfs_record::{
    Body, MftRecord, RecordError, RecordHeader, TYPE_ATTRIBUTE_LIST, TYPE_DATA, TYPE_FILE_NAME,
};

/// The most records one listing visits. The project's choice.
pub const MAX_RECORDS: u64 = 1 << 24;

/// The most parent records one listing reads. The project's choice.
pub const MAX_PARENT_READS: u64 = 1 << 26;

/// The root directory's record number.
const ROOT: u64 = 5;

/// The fixed part of a `$FILE_NAME` value, before the name.
const FILE_NAME_FIXED: usize = 66;

const NAMESPACE_DOS: u8 = 2;

/// Bounds of the project's own, which a test makes small. `depth` is the most
/// directories below the root that may stand above an entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ListLimits {
    pub records: u64,
    pub parent_reads: u64,
    pub depth: usize,
}

impl ListLimits {
    pub const fn new(depth: usize) -> Self {
        Self {
            records: MAX_RECORDS,
            parent_reads: MAX_PARENT_READS,
            depth,
        }
    }
}

/// The length of a `$DATA` attribute's content.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Size {
    Bytes(u64),
    NoData,
    /// Held in another record, which is not read.
    Unknown,
}

/// The orphan reason that names no failing record.
pub const TOO_DEEP: &str = "deeper than the depth bound";

/// One line of the listing. Names are UTF-16 units as the volume holds them.
/// A directory has a size only if it holds an unnamed `$DATA`.
#[derive(Clone, Copy, Debug)]
pub enum Item<'a> {
    /// One name of a file or directory. `place` is its parent's path, root
    /// first, or why there is none and which record failed.
    Name {
        record: u64,
        directory: bool,
        size: Option<Size>,
        name: &'a [u16],
        place: Result<&'a [Vec<u16>], (&'static str, u64)>,
    },
    /// A named `$DATA` stream of the record.
    Stream {
        record: u64,
        size: Size,
        name: &'a [u16],
    },
    /// A record counted as not listed, wholly or in part.
    Counted { record: u64, reason: &'a str },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ListSummary {
    pub not_in_use: u64,
    pub unused: u64,
    pub unwritten: u64,
    pub extension: u64,
    /// In-use base records with no name and no `$ATTRIBUTE_LIST`.
    pub nameless: u64,
    /// Orphan lines.
    pub orphans: u64,
    pub refused: u64,
    pub unreadable: u64,
    pub attribute_list: u64,
    /// 1 if record 5 is no usable root and nothing else counted it.
    pub root_unusable: u64,
    pub not_visited: u64,
    /// The bound reached and the first record not completed.
    pub stopped: Option<(&'static str, u64)>,
}

impl ListSummary {
    pub const fn not_listed(&self) -> u64 {
        self.refused + self.unreadable + self.attribute_list + self.root_unusable + self.not_visited
    }
}

struct Name {
    parent: (u64, u16),
    namespace: u8,
    units: Vec<u16>,
}

struct Parsed {
    names: Vec<Name>,
    /// Each `$DATA` stream; the unnamed one has an empty name.
    streams: Vec<(Vec<u16>, Size)>,
    attribute_list: bool,
}

fn units(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect()
}

fn file_name(value: &[u8]) -> Result<Name, &'static str> {
    if value.len() < FILE_NAME_FIXED {
        return Err("$FILE_NAME is under 66 bytes");
    }
    let length = 2 * usize::from(value[64]);
    if length == 0 {
        return Err("$FILE_NAME has no name");
    }
    let name = value
        .get(FILE_NAME_FIXED..FILE_NAME_FIXED + length)
        .ok_or("$FILE_NAME's name is outside it")?;
    if value[65] > 3 {
        return Err("$FILE_NAME's namespace is unknown");
    }
    let parent = le_u64(value, 0);
    Ok(Name {
        parent: (parent & 0xFFFF_FFFF_FFFF, le_u16(value, 6)),
        namespace: value[65],
        units: units(name),
    })
}

/// The names and data of one record. One bad attribute or `$FILE_NAME`
/// refuses the whole record.
fn parse(record: &MftRecord) -> Result<Parsed, String> {
    let mut parsed = Parsed {
        names: Vec::new(),
        streams: Vec::new(),
        attribute_list: false,
    };
    for attribute in record.attributes() {
        let attribute = attribute.map_err(|e| e.to_string())?;
        match attribute.type_code {
            TYPE_ATTRIBUTE_LIST => parsed.attribute_list = true,
            TYPE_FILE_NAME => {
                let Body::Resident { value } = attribute.body else {
                    return Err("$FILE_NAME is not resident".to_string());
                };
                parsed.names.push(file_name(value)?);
            }
            TYPE_DATA => {
                let size = match attribute.body {
                    Body::Resident { value } => Size::Bytes(value.len() as u64),
                    Body::NonResident(stream) if stream.start_vcn == 0 => Size::Bytes(stream.data),
                    // A later extent does not hold the size.
                    Body::NonResident(_) => Size::Unknown,
                };
                let name = units(attribute.name);
                match parsed.streams.iter_mut().find(|(n, _)| *n == name) {
                    None => parsed.streams.push((name, size)),
                    Some((_, known)) => match (*known, size) {
                        (_, Size::Unknown) => {}
                        (Size::Unknown, _) => *known = size,
                        _ => return Err("two $DATA attributes of one name".to_string()),
                    },
                }
            }
            _ => {}
        }
    }
    Ok(parsed)
}

/// Every name outside the DOS namespace, once per parent and name; the DOS
/// names only where there is no other.
fn listed_names(names: &[Name]) -> Vec<&Name> {
    let only_dos = names.iter().all(|n| n.namespace == NAMESPACE_DOS);
    let mut listed: Vec<&Name> = Vec::new();
    for name in names {
        if (only_dos || name.namespace != NAMESPACE_DOS)
            && !listed
                .iter()
                .any(|l| l.parent == name.parent && l.units == name.units)
        {
            listed.push(name);
        }
    }
    listed
}

/// The name a directory is called by in a path: Win32 and DOS, Win32, POSIX,
/// DOS.
fn path_name(names: Vec<Name>) -> Option<Name> {
    names.into_iter().min_by_key(|name| match name.namespace {
        3 => 0,
        1 => 1,
        0 => 2,
        _ => 3,
    })
}

/// Why a record gave nothing to list; the text is the error's.
enum Unloaded {
    Unwritten,
    Unused,
    NotRead(String),
    Refused(String),
    NotInUse,
    Extension,
}

/// Reads record `number`, which must be an in-use base record. The header
/// decides before any attribute is parsed.
fn load<R: EvidenceReader>(
    reader: &mut R,
    mft: &Mft,
    number: u64,
) -> Result<(RecordHeader, Parsed), Unloaded> {
    let record = mft.read_record(reader, number).map_err(|e| match e {
        ReadRecordError::Unwritten { .. } => Unloaded::Unwritten,
        ReadRecordError::Record(RecordError::Unused) => Unloaded::Unused,
        ReadRecordError::Record(e) => Unloaded::Refused(e.to_string()),
        e => Unloaded::NotRead(e.to_string()),
    })?;
    if !record.header.in_use() {
        return Err(Unloaded::NotInUse);
    }
    if record.header.base.is_some() {
        return Err(Unloaded::Extension);
    }
    let parsed = parse(&record).map_err(Unloaded::Refused)?;
    Ok((record.header, parsed))
}

/// A parent's path, or why it has none and which record failed.
type Resolved = Result<Vec<Vec<u16>>, (&'static str, u64)>;

struct Paths {
    limits: ListLimits,
    reads: u64,
    /// The last parent resolved: siblings follow one another.
    last: Option<((u64, u16), Resolved)>,
}

impl Paths {
    /// The path of the directory `reference` names, or `None` if the bound on
    /// parent reads is reached.
    fn resolve<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        mft: &Mft,
        reference: (u64, u16),
    ) -> Option<&Resolved> {
        if self.last.as_ref().is_none_or(|(r, _)| *r != reference) {
            let resolved = self.walk(reader, mft, reference)?;
            self.last = Some((reference, resolved));
        }
        self.last.as_ref().map(|(_, resolved)| resolved)
    }

    fn walk<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        mft: &Mft,
        (mut number, mut sequence): (u64, u16),
    ) -> Option<Resolved> {
        let mut path = Vec::new();
        loop {
            let fail = |why| Some(Err((why, number)));
            if number >= mft.summary().record_count {
                return fail("out of range");
            }
            if self.reads >= self.limits.parent_reads {
                return None;
            }
            self.reads += 1;
            let (header, parsed) = match load(reader, mft, number) {
                Ok(loaded) => loaded,
                Err(Unloaded::Unwritten | Unloaded::Unused) => return fail("unused"),
                Err(Unloaded::NotRead(_)) => return fail("not read"),
                Err(Unloaded::Refused(_)) => return fail("refused"),
                Err(Unloaded::NotInUse) => return fail("not in use"),
                Err(Unloaded::Extension) => return fail("not a directory"),
            };
            if !header.is_directory() {
                return fail("not a directory");
            }
            if header.sequence != sequence {
                return fail("sequence differs");
            }
            if number == ROOT {
                path.reverse();
                return Some(Ok(path));
            }
            let Some(name) = path_name(parsed.names) else {
                return fail("no name");
            };
            if path.len() >= self.limits.depth {
                return fail(TOO_DEEP);
            }
            (number, sequence) = name.parent;
            path.push(name.units);
        }
    }
}

/// Counts `record` in `tally` and says why.
fn counted(visit: &mut dyn FnMut(Item<'_>), tally: &mut u64, record: u64, reason: &str) {
    *tally += 1;
    visit(Item::Counted { record, reason });
}

struct Lister<'a> {
    paths: Paths,
    summary: ListSummary,
    visit: &'a mut dyn FnMut(Item<'_>),
    /// Record 5 is a directory the paths can end at, or is already counted.
    root_settled: bool,
}

impl Lister<'_> {
    /// Lists one record. `None` if the bound on parent reads ended it.
    fn record<R: EvidenceReader>(&mut self, reader: &mut R, mft: &Mft, number: u64) -> Option<()> {
        let root = number == ROOT;
        match load(reader, mft, number) {
            Err(Unloaded::Unwritten) => self.summary.unwritten += 1,
            Err(Unloaded::Unused) => self.summary.unused += 1,
            Err(Unloaded::NotInUse) => self.summary.not_in_use += 1,
            Err(Unloaded::Extension) => self.summary.extension += 1,
            Err(Unloaded::Refused(e)) => {
                self.root_settled |= root;
                let reason = format!("refused: {e}");
                counted(self.visit, &mut self.summary.refused, number, &reason);
            }
            Err(Unloaded::NotRead(e)) => {
                self.root_settled |= root;
                let reason = format!("not read: {e}");
                counted(self.visit, &mut self.summary.unreadable, number, &reason);
            }
            Ok((header, parsed)) => {
                let directory = header.is_directory();
                self.root_settled |= root && (directory || parsed.attribute_list);
                let data = parsed.streams.iter().find(|(name, _)| name.is_empty());
                let size = match data {
                    Some(&(_, size)) => Some(size),
                    None if directory => None,
                    None if parsed.attribute_list => Some(Size::Unknown),
                    None => Some(Size::NoData),
                };
                // Record 5's own name is the root itself.
                if !root {
                    if parsed.names.is_empty() && !parsed.attribute_list {
                        self.summary.nameless += 1;
                    }
                    self.names(reader, mft, number, directory, size, &parsed.names)?;
                }
                for (name, size) in parsed.streams.iter().filter(|(name, _)| !name.is_empty()) {
                    (self.visit)(Item::Stream {
                        record: number,
                        size: *size,
                        name,
                    });
                }
                if parsed.attribute_list {
                    let tally = &mut self.summary.attribute_list;
                    counted(self.visit, tally, number, "has an $ATTRIBUTE_LIST");
                }
            }
        }
        Some(())
    }

    fn names<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        mft: &Mft,
        record: u64,
        directory: bool,
        size: Option<Size>,
        names: &[Name],
    ) -> Option<()> {
        for name in listed_names(names) {
            let place = match self.paths.resolve(reader, mft, name.parent)? {
                Ok(path) => Ok(path.as_slice()),
                &Err(orphan) => {
                    self.summary.orphans += 1;
                    Err(orphan)
                }
            };
            (self.visit)(Item::Name {
                record,
                directory,
                size,
                name: &name.units,
                place,
            });
        }
        Some(())
    }
}

/// Lists `mft`, one item at a time in record order.
pub fn list<R: EvidenceReader>(
    reader: &mut R,
    mft: &Mft,
    limits: ListLimits,
    visit: &mut dyn FnMut(Item<'_>),
) -> ListSummary {
    let count = mft.summary().record_count;
    let end = count.min(limits.records);
    let mut lister = Lister {
        paths: Paths {
            limits,
            reads: 0,
            last: None,
        },
        summary: ListSummary::default(),
        visit,
        root_settled: false,
    };

    for number in 0..end {
        if lister.record(reader, mft, number).is_none() {
            lister.summary.stopped = Some(("the bound on parent records read", number));
            break;
        }
    }

    let Lister {
        mut summary,
        visit,
        root_settled,
        ..
    } = lister;
    if summary.stopped.is_none() && end < count {
        summary.stopped = Some(("the bound on records", end));
    }
    if let Some((_, first)) = summary.stopped {
        summary.not_visited = count - first;
    }
    // A record 5 past a bound is already among those not visited.
    let past_bound = count > ROOT && summary.stopped.is_some_and(|(_, first)| first <= ROOT);
    if !root_settled && !past_bound {
        let reason = "root is not a directory in use";
        counted(visit, &mut summary.root_unusable, ROOT, reason);
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::evidence::tests::MemoryImage;
    use crate::ntfs_mft::MftLimits;
    use crate::ntfs_mft::tests::{RECORD, boot, data, extent, image, mft_record};
    use crate::ntfs_record::tests::{non_resident_attribute, record, resident};
    use crate::ntfs_record::{FLAG_DIRECTORY, FLAG_IN_USE};

    const FILE: u16 = FLAG_IN_USE;
    const DIR: u16 = FLAG_IN_USE | FLAG_DIRECTORY;
    const POSIX: u8 = 0;
    const WIN32: u8 = 1;
    const DOS: u8 = 2;

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A `$FILE_NAME` value. Record numbers double as sequence numbers in
    /// these volumes: every built record's sequence is 0.
    fn name_value(parent: u64, sequence: u16, namespace: u8, name: &str) -> Vec<u8> {
        let mut v = vec![0u8; FILE_NAME_FIXED];
        v[0..8].copy_from_slice(&(parent | u64::from(sequence) << 48).to_le_bytes());
        v[64] = name.encode_utf16().count() as u8;
        v[65] = namespace;
        v.extend(utf16(name));
        v
    }

    fn name(parent: u64, namespace: u8, text: &str) -> Vec<u8> {
        resident(
            TYPE_FILE_NAME,
            0,
            &[],
            &name_value(parent, 0, namespace, text),
        )
    }

    fn content(bytes: usize) -> Vec<u8> {
        resident(TYPE_DATA, 0, &[], &vec![7; bytes])
    }

    fn stream(name: &str, bytes: usize) -> Vec<u8> {
        resident(TYPE_DATA, 0, &utf16(name), &vec![7; bytes])
    }

    fn list_attribute() -> Vec<u8> {
        resident(TYPE_ATTRIBUTE_LIST, 0, &[], &[0; 8])
    }

    fn rec(flags: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        record(RECORD, flags, attributes)
    }

    /// A volume of `count` records: `$MFT`, an in-use directory at 5 and
    /// `records` at their numbers; the rest read as unused.
    fn volume(count: u64, records: &[(u64, Vec<u8>)]) -> MemoryImage {
        let mut mft = mft_record(data(count.div_ceil(4), count));
        mft.resize(count as usize * RECORD, 0);
        let root = (ROOT, rec(DIR, &[name(ROOT, 3, ".")]));
        for (number, bytes) in std::iter::once(&root).chain(records) {
            if *number < count {
                let at = *number as usize * RECORD;
                mft[at..at + RECORD].copy_from_slice(bytes);
            }
        }
        image(&[(4, &mft)])
    }

    fn open(image: &mut MemoryImage) -> Mft {
        Mft::open(
            image,
            &boot(8, RECORD as u32, 4),
            extent(),
            MftLimits::default(),
        )
        .unwrap()
    }

    fn text(units: &[u16]) -> String {
        String::from_utf16_lossy(units)
    }

    fn line(item: Item<'_>) -> String {
        let kind = |directory| if directory { "d" } else { "f" };
        let bytes = |size| match size {
            Some(Size::Bytes(n)) => n.to_string(),
            Some(Size::NoData) => "none".into(),
            Some(Size::Unknown) => "?".into(),
            None => "-".into(),
        };
        match item {
            Item::Name {
                record,
                directory,
                size,
                name,
                place,
            } => {
                let place = match place {
                    Ok(path) => {
                        let path: String = path.iter().map(|c| format!("/{}", text(c))).collect();
                        format!("{path}/{}", text(name))
                    }
                    Err((why, parent)) => format!("orphan({why} r{parent}) {}", text(name)),
                };
                format!("{record} {} {} {place}", kind(directory), bytes(size))
            }
            Item::Stream { record, size, name } => {
                format!("{record} s {} {}", bytes(Some(size)), text(name))
            }
            Item::Counted { record, reason } => format!("{record} counted {reason}"),
        }
    }

    fn run_with<R: EvidenceReader>(
        reader: &mut R,
        mft: &Mft,
        limits: ListLimits,
    ) -> (Vec<String>, ListSummary) {
        let mut lines = Vec::new();
        let summary = list(reader, mft, limits, &mut |item| lines.push(line(item)));
        // `$MFT`'s own record has no name here: it is nameless, not listed.
        (lines, summary)
    }

    fn run_limited(
        count: u64,
        records: &[(u64, Vec<u8>)],
        limits: ListLimits,
    ) -> (Vec<String>, ListSummary) {
        let mut image = volume(count, records);
        let mft = open(&mut image);
        run_with(&mut image, &mft, limits)
    }

    fn run(records: &[(u64, Vec<u8>)]) -> (Vec<String>, ListSummary) {
        run_limited(16, records, ListLimits::new(128))
    }

    #[test]
    fn a_hard_link_gives_one_line_in_each_directory() {
        let (lines, _) = run(&[
            (6, rec(DIR, &[name(5, WIN32, "a")])),
            (7, rec(DIR, &[name(5, WIN32, "b")])),
            (
                8,
                rec(
                    FILE,
                    &[
                        name(6, WIN32, "x"),
                        name(7, WIN32, "x"),
                        name(7, WIN32, "x"),
                        content(3),
                        stream("s", 1),
                    ],
                ),
            ),
        ]);
        assert_eq!(
            lines,
            [
                "6 d - /a",
                "7 d - /b",
                "8 f 3 /a/x",
                "8 f 3 /b/x",
                "8 s 1 s"
            ]
        );
    }

    #[test]
    fn a_win32_and_dos_pair_lists_the_win32_name() {
        let (lines, _) = run(&[(
            6,
            rec(
                FILE,
                &[name(5, DOS, "LONGNA~1"), name(5, WIN32, "long name")],
            ),
        )]);
        assert_eq!(lines, ["6 f none /long name"]);
    }

    #[test]
    fn posix_dos_and_win32_lists_two_names_and_a_parent_takes_win32() {
        let three = [name(5, POSIX, "p"), name(5, DOS, "D"), name(5, WIN32, "w")];
        let (lines, _) = run(&[
            (6, rec(DIR, &three)),
            (7, rec(FILE, &[name(6, WIN32, "f")])),
        ]);
        assert_eq!(lines, ["6 d - /p", "6 d - /w", "7 f none /w/f"]);
    }

    #[test]
    fn a_dos_name_alone_is_listed() {
        let (lines, _) = run(&[(6, rec(FILE, &[name(5, DOS, "A~1")]))]);
        assert_eq!(lines, ["6 f none /A~1"]);
    }

    #[test]
    fn each_parent_failure_gives_its_reason() {
        let mut torn = rec(DIR, &[name(5, WIN32, "t")]);
        torn[510] ^= 1;
        let mut extension = rec(DIR, &[name(5, WIN32, "e")]);
        extension[0x20] = 6;
        let cases: [(u64, Option<Vec<u8>>, &str); 8] = [
            (99, None, "out of range r99"),
            (7, None, "unused r7"),
            (7, Some(torn), "refused r7"),
            (7, Some(rec(0, &[name(5, WIN32, "g")])), "not in use r7"),
            (
                7,
                Some(rec(FILE, &[name(5, WIN32, "g")])),
                "not a directory r7",
            ),
            (7, Some(extension), "not a directory r7"),
            (7, Some(rec(DIR, &[])), "no name r7"),
            (
                7,
                Some(rec(DIR, &[resident(TYPE_FILE_NAME, 0, &[], &[0; 8])])),
                "refused r7",
            ),
        ];
        for (parent, parent_record, why) in cases {
            let mut records = vec![(8, rec(FILE, &[name(parent, WIN32, "f")]))];
            records.extend(parent_record.map(|r| (parent, r)));
            let (lines, _) = run(&records);
            let want = format!("8 f none orphan({why}) f");
            assert!(lines.contains(&want), "{why}: {lines:?}");
        }
    }

    #[test]
    fn a_parent_sequence_that_differs_orphans_even_from_zero() {
        let mut parent = rec(DIR, &[name(5, WIN32, "g")]);
        parent[0x10] = 2;
        let child = |sequence| {
            let value = name_value(7, sequence, WIN32, "f");
            rec(FILE, &[resident(TYPE_FILE_NAME, 0, &[], &value)])
        };
        for (sequence, want) in [
            (0, "8 f none orphan(sequence differs r7) f"),
            (2, "8 f none /g/f"),
        ] {
            let (lines, _) = run(&[(7, parent.clone()), (8, child(sequence))]);
            assert_eq!(lines[1], want);
        }
    }

    #[test]
    fn a_loop_ends_at_the_depth_bound() {
        let (lines, summary) = run(&[
            (6, rec(DIR, &[name(7, WIN32, "a")])),
            (7, rec(DIR, &[name(6, WIN32, "b")])),
        ]);
        assert_eq!(summary.orphans, 2);
        assert!(
            lines[0].starts_with("6 d - orphan(deeper than the depth bound"),
            "{lines:?}"
        );
    }

    #[test]
    fn depth_at_the_bound_is_listed_and_one_past_is_not() {
        let (lines, _) = run_limited(
            16,
            &[
                (6, rec(DIR, &[name(5, WIN32, "a")])),
                (7, rec(DIR, &[name(6, WIN32, "b")])),
                (8, rec(DIR, &[name(7, WIN32, "c")])),
                (9, rec(FILE, &[name(7, WIN32, "f")])),
                (10, rec(FILE, &[name(8, WIN32, "g")])),
            ],
            ListLimits::new(2),
        );
        assert!(lines.contains(&"9 f none /a/b/f".to_string()), "{lines:?}");
        assert_eq!(
            lines[4],
            "10 f none orphan(deeper than the depth bound r6) g"
        );
    }

    #[test]
    fn a_parent_not_in_use_is_not_judged_by_its_attributes() {
        let damaged = resident(TYPE_FILE_NAME, 0, &[], &[0; 8]);
        let (lines, summary) = run(&[
            (7, rec(0, &[damaged])),
            (8, rec(FILE, &[name(7, WIN32, "f")])),
        ]);
        assert_eq!(lines, ["8 f none orphan(not in use r7) f"]);
        assert_eq!((summary.not_in_use, summary.refused), (1, 0));
    }

    #[test]
    fn a_second_data_of_one_name_from_cluster_zero_refuses_the_record() {
        let later = |name: &str| {
            let name = utf16(name);
            non_resident_attribute(TYPE_DATA, &name, (1, 1), (0, 0, 0), &[0x11, 1, 1, 0])
        };
        for stream_name in ["", "s"] {
            let data = stream(stream_name, 1);
            let twice = rec(FILE, &[data.clone(), data.clone()]);
            let (lines, _) = run(&[(6, twice)]);
            assert_eq!(
                lines,
                ["6 counted refused: two $DATA attributes of one name"]
            );
            for attributes in [
                [data.clone(), later(stream_name)],
                [later(stream_name), data],
            ] {
                let (_, summary) = run(&[(6, rec(FILE, &attributes))]);
                assert_eq!(summary.refused, 0, "{stream_name:?}");
            }
        }
    }

    #[test]
    fn a_failed_attribute_walk_refuses_the_whole_record() {
        let mut short = content(1);
        short[4] = 8;
        let (lines, summary) = run(&[(6, rec(FILE, &[name(5, WIN32, "f"), short]))]);
        assert!(lines[0].starts_with("6 counted refused: "), "{lines:?}");
        assert_eq!((lines.len(), summary.refused), (1, 1));
    }

    #[test]
    fn each_file_name_check_refuses_the_record() {
        let good = name_value(5, 0, WIN32, "ab");
        let edited = |edit: &dyn Fn(&mut Vec<u8>)| {
            let mut value = good.clone();
            edit(&mut value);
            resident(TYPE_FILE_NAME, 0, &[], &value)
        };
        let non_resident = non_resident_attribute(TYPE_FILE_NAME, &[], (0, 0), (0, 0, 0), &[0]);
        let cases = [
            (non_resident, "$FILE_NAME is not resident"),
            (edited(&|v| v.truncate(65)), "$FILE_NAME is under 66 bytes"),
            (edited(&|v| v[64] = 0), "$FILE_NAME has no name"),
            (edited(&|v| v[64] = 3), "$FILE_NAME's name is outside it"),
            (edited(&|v| v[65] = 4), "$FILE_NAME's namespace is unknown"),
        ];
        for (attribute, why) in cases {
            let (lines, summary) = run(&[(6, rec(FILE, &[name(5, WIN32, "ok"), attribute]))]);
            assert_eq!(lines, [format!("6 counted refused: {why}")]);
            assert_eq!(summary.refused, 1);
        }
    }

    #[test]
    fn an_attribute_list_record_with_a_name_is_listed_counted_and_serves_as_parent() {
        let (lines, summary) = run(&[
            (6, rec(DIR, &[list_attribute(), name(5, WIN32, "d")])),
            (7, rec(FILE, &[list_attribute(), name(6, WIN32, "f")])),
        ]);
        assert_eq!(
            lines,
            [
                "6 d - /d",
                "6 counted has an $ATTRIBUTE_LIST",
                "7 f ? /d/f",
                "7 counted has an $ATTRIBUTE_LIST"
            ]
        );
        assert_eq!(summary.attribute_list, 2);
        assert_eq!(summary.not_listed(), 2);
    }

    #[test]
    fn an_attribute_list_record_without_a_name_is_counted() {
        let (lines, summary) = run(&[(6, rec(FILE, &[list_attribute()]))]);
        assert_eq!(lines, ["6 counted has an $ATTRIBUTE_LIST"]);
        assert_eq!((summary.attribute_list, summary.nameless), (1, 1));
    }

    #[test]
    fn streams_are_listed_on_a_file_and_on_the_root() {
        let (lines, _) = run(&[
            (ROOT, rec(DIR, &[name(5, 3, "."), stream("r", 2)])),
            (6, rec(FILE, &[name(5, WIN32, "f"), stream("s", 4)])),
        ]);
        assert_eq!(lines, ["5 s 2 r", "6 f none /f", "6 s 4 s"]);
    }

    #[test]
    fn a_nameless_records_streams_are_listed() {
        let (lines, _) = run(&[(6, rec(FILE, &[content(1), stream("s", 4)]))]);
        assert_eq!(lines, ["6 s 4 s"]);
    }

    #[test]
    fn a_directory_with_an_unnamed_data_shows_its_size() {
        let (lines, _) = run(&[(6, rec(DIR, &[name(5, WIN32, "d"), content(9)]))]);
        assert_eq!(lines, ["6 d 9 /d"]);
    }

    #[test]
    fn data_from_another_cluster_is_size_unknown() {
        let later = non_resident_attribute(TYPE_DATA, &[], (1, 1), (0, 0, 0), &[0x11, 1, 1, 0]);
        let first =
            non_resident_attribute(TYPE_DATA, &[], (0, 0), (4096, 99, 99), &[0x11, 1, 1, 0]);
        let (lines, _) = run(&[
            (6, rec(FILE, &[name(5, WIN32, "later"), later.clone()])),
            (7, rec(FILE, &[name(5, WIN32, "both"), later, first])),
        ]);
        assert_eq!(lines, ["6 f ? /later", "7 f 99 /both"]);
    }

    #[test]
    fn the_record_bound_stops_and_counts_the_rest() {
        let limits = ListLimits {
            records: 7,
            ..ListLimits::new(128)
        };
        let (lines, summary) = run_limited(
            16,
            &[
                (6, rec(FILE, &[name(5, WIN32, "in")])),
                (7, rec(FILE, &[name(5, WIN32, "out")])),
            ],
            limits,
        );
        assert_eq!(lines, ["6 f none /in"]);
        assert_eq!(summary.stopped, Some(("the bound on records", 7)));
        assert_eq!(summary.not_visited, 9);
        assert_eq!(summary.not_listed(), 9);
    }

    #[test]
    fn the_parent_read_bound_stops_and_counts_the_rest() {
        let limits = ListLimits {
            parent_reads: 2,
            ..ListLimits::new(128)
        };
        let (lines, summary) = run_limited(
            16,
            &[
                (6, rec(DIR, &[name(5, WIN32, "a")])),
                (
                    7,
                    rec(
                        FILE,
                        &[list_attribute(), name(5, WIN32, "x"), name(6, WIN32, "y")],
                    ),
                ),
            ],
            limits,
        );
        // Reads: record 5 for r6, then r6 for y; its own parent is past the
        // bound. The line already printed for record 7 stays.
        assert_eq!(lines, ["6 d - /a", "7 f ? /x"]);
        assert_eq!(
            summary.stopped,
            Some(("the bound on parent records read", 7))
        );
        assert_eq!((summary.attribute_list, summary.not_visited), (0, 9));
    }

    #[test]
    fn siblings_share_one_parent_resolution() {
        let file = |text| rec(FILE, &[name(7, WIN32, text)]);
        let limits = ListLimits {
            // r6's parent (1), r7's parents (2), the files' (3).
            parent_reads: 6,
            ..ListLimits::new(128)
        };
        let (lines, summary) = run_limited(
            16,
            &[
                (6, rec(DIR, &[name(5, WIN32, "a")])),
                (7, rec(DIR, &[name(6, WIN32, "b")])),
                (8, file("x")),
                (9, file("y")),
                (10, file("z")),
            ],
            limits,
        );
        assert_eq!(summary.stopped, None);
        assert_eq!(lines.last().unwrap(), "10 f none /a/b/z");
    }

    #[test]
    fn records_with_nothing_to_list_are_counted_by_kind() {
        let mut extension = rec(FILE, &[]);
        extension[0x20] = 6;
        // Eight records allocated, the last two past the valid data.
        let sizes = (2 * 4096, 8 * RECORD as u64, 6 * RECORD as u64);
        let mut mft = mft_record(non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, 1),
            sizes,
            &[0x11, 2, 4, 0],
        ));
        mft.extend(rec(0, &[]));
        mft.extend(vec![0; RECORD]);
        mft.extend(extension);
        mft.extend(rec(FILE, &[name(5, WIN32, "f")]));
        mft.extend(rec(DIR, &[]));
        let mut image = image(&[(4, &mft)]);
        let mft = open(&mut image);
        let (lines, summary) = run_with(&mut image, &mft, ListLimits::new(128));
        assert_eq!(lines, ["4 f none /f"]);
        assert_eq!(
            summary,
            ListSummary {
                not_in_use: 1,
                unused: 1,
                unwritten: 2,
                extension: 1,
                nameless: 1,
                ..ListSummary::default()
            }
        );
    }

    /// Fails every read that starts at `at`.
    struct Failing {
        image: MemoryImage,
        at: u64,
    }

    impl EvidenceReader for Failing {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
            if offset == self.at {
                return Err(Error::from_io(
                    std::path::Path::new("<memory>"),
                    std::io::Error::from(std::io::ErrorKind::Other),
                ));
            }
            self.image.read_exact_at(offset, buf)
        }
    }

    #[test]
    fn one_unreadable_record_is_counted_and_the_rest_listed() {
        let mut image = volume(
            16,
            &[
                (6, rec(DIR, &[name(5, WIN32, "a")])),
                (7, rec(FILE, &[name(6, WIN32, "x")])),
                (8, rec(FILE, &[name(5, WIN32, "y")])),
            ],
        );
        let mft = open(&mut image);
        let at = extent().start_byte().unwrap() + 4 * 4096 + 6 * RECORD as u64;
        let mut reader = Failing { image, at };
        let (lines, summary) = run_with(&mut reader, &mft, ListLimits::new(128));
        assert!(lines[0].starts_with("6 counted not read: "), "{lines:?}");
        assert_eq!(
            lines[1..],
            ["7 f none orphan(not read r6) x", "8 f none /y"]
        );
        assert_eq!(summary.unreadable, 1);
        assert_eq!(summary.not_listed(), 1);
    }

    #[test]
    fn an_unreadable_root_is_counted_once() {
        let mut image = volume(16, &[]);
        let mft = open(&mut image);
        let at = extent().start_byte().unwrap() + 4 * 4096 + ROOT * RECORD as u64;
        let mut reader = Failing { image, at };
        let (lines, summary) = run_with(&mut reader, &mft, ListLimits::new(128));
        assert_eq!(
            (summary.unreadable, summary.root_unusable),
            (1, 0),
            "{lines:?}"
        );
    }

    #[test]
    fn an_unusable_root_orphans_the_rest_and_is_counted_once() {
        let file = (6, rec(FILE, &[name(5, WIN32, "f")]));
        let mut torn = rec(DIR, &[]);
        torn[510] ^= 1;
        let unusable = "5 counted root is not a directory in use";
        let roots = [
            (rec(0, &[]), unusable, "not in use"),
            (rec(FILE, &[]), unusable, "not a directory"),
            (vec![0; RECORD], unusable, "unused"),
            (torn, "5 counted refused: sector 0", "refused"),
        ];
        for (root, counted, why) in roots {
            let (lines, summary) = run(&[(ROOT, root), file.clone()]);
            assert_eq!(summary.not_listed(), 1, "{why}: {lines:?}");
            assert_eq!(lines.iter().filter(|l| l.starts_with(counted)).count(), 1);
            let orphan = format!("6 f none orphan({why} r5) f");
            assert!(lines.contains(&orphan), "{lines:?}");
        }
        let (lines, summary) = run(&[(ROOT, rec(FILE, &[list_attribute()])), file.clone()]);
        assert_eq!(summary.not_listed(), 1, "{lines:?}");

        let (lines, summary) = run_limited(4, &[], ListLimits::new(128));
        assert_eq!(lines, [unusable]);
        assert_eq!(summary.not_listed(), 1);

        // A root past a bound is among the records not visited.
        let limits = ListLimits {
            records: 3,
            ..ListLimits::new(128)
        };
        let (lines, summary) = run_limited(16, &[], limits);
        assert!(lines.is_empty(), "{lines:?}");
        assert_eq!((summary.not_visited, summary.root_unusable), (13, 0));
    }
}
