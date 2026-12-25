//! An NTFS volume's files, directories and named data streams, live and
//! deleted, listed from its `$MFT` records (`ADR-0034`, `ADR-0035`).
//!
//! Paths are built from each name's parent reference, never from a directory
//! index, by reading parent records; only the last parent resolved is kept.
//! A base record that is not in use still holds its attributes and is listed
//! as deleted; after its lines it is handed to the visitor, which may recover
//! its content (`ntfs_recovery`). A record with an `$ATTRIBUTE_LIST` is listed
//! with the extension records that name it; the list itself is not read. Where
//! something of it may be missing it is counted as not listed (`ADR-0042`).

use std::collections::{BTreeMap, BTreeSet};

use crate::evidence::EvidenceReader;
use crate::filesystem::{le_u16, le_u64};
use crate::ntfs_mft::{Mft, ReadRecordError};
use crate::ntfs_record::{
    Body, MftRecord, RecordError, TYPE_ATTRIBUTE_LIST, TYPE_DATA, TYPE_FILE_NAME,
};

/// The most records one listing visits. The project's choice.
pub const MAX_RECORDS: u64 = 1 << 24;

/// The most parent records one listing reads. The project's choice.
pub const MAX_PARENT_READS: u64 = 1 << 26;

/// The root directory's record number.
const ROOT: u64 = 5;
/// The root's own name, `.` in UTF-16LE, which no other file may have.
const ROOT_NAME: &[u8] = b".\0";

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
    /// Held in another record, which was not found or not read.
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
        /// The record is not in use.
        deleted: bool,
        directory: bool,
        size: Option<Size>,
        name: &'a [u16],
        place: Result<&'a [Vec<u16>], (&'static str, u64)>,
    },
    /// A named `$DATA` stream of the record.
    Stream {
        record: u64,
        deleted: bool,
        size: Size,
        name: &'a [u16],
    },
    /// A record counted as not listed, wholly or in part.
    Counted { record: u64, reason: &'a str },
    /// A deleted base record, after its lines; not a line itself.
    Freed { record: &'a MftRecord },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ListSummary {
    pub not_in_use: u64,
    pub unused: u64,
    pub unwritten: u64,
    pub extension: u64,
    /// In-use base records with no name in them or their extension records,
    /// not counted for an `$ATTRIBUTE_LIST`.
    pub nameless: u64,
    /// Orphan lines of live records; deleted ones are not counted.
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
    // A set: many extension records can give one record very many names.
    let mut seen = BTreeSet::new();
    names
        .iter()
        .filter(|n| only_dos || n.namespace != NAMESPACE_DOS)
        .filter(|n| seen.insert((n.parent, n.units.as_slice())))
        .collect()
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
    /// `freed` if the header read and says the record is not in use.
    Refused {
        why: String,
        freed: bool,
    },
    NotInUse,
    Extension,
}

/// The extension records of a volume, by the base record each names
/// (`ADR-0042`). Whether one is tied to it is judged with the base in hand.
#[derive(Default)]
pub struct Extensions {
    /// The base's number and the extension's, sorted once all are in.
    pub(crate) pairs: Vec<(u64, u64)>,
    /// The most for one base.
    pub(crate) max: usize,
    /// Every record of `$MFT` was passed over, so none is missing here.
    pub(crate) whole: bool,
}

impl Extensions {
    /// The entries to read for `base`, none without an `$ATTRIBUTE_LIST`;
    /// `None` if more than the bound name it.
    fn range(&self, base: &MftRecord) -> Option<&[(u64, u64)]> {
        let listed = base
            .attributes()
            .map_while(Result::ok)
            .any(|a| a.type_code == TYPE_ATTRIBUTE_LIST);
        if !listed {
            return Some(&[]);
        }
        let from = self.pairs.partition_point(|&(b, _)| b < base.number);
        let to = self.pairs.partition_point(|&(b, _)| b <= base.number);
        (to - from <= self.max).then(|| &self.pairs[from..to])
    }

    /// Hands `each` every extension record tied to `base`, one at a time, and
    /// `None` for an entry that does not read. Tied is: it names this base,
    /// and both are in use with one sequence number, or both freed and the
    /// base has the one that freeing leaves (`ADR-0040` Decision C). `false`,
    /// and nothing read, if more than the bound name `base`.
    pub(crate) fn tied<R: EvidenceReader>(
        &self,
        reader: &mut R,
        mft: &Mft,
        base: &MftRecord,
        each: &mut dyn FnMut(Option<MftRecord>),
    ) -> bool {
        let Some(range) = self.range(base) else {
            return false;
        };
        let in_use = base.header.in_use();
        for &(_, number) in range {
            let Ok(record) = mft.read_record(reader, number) else {
                each(None);
                continue;
            };
            let Some((named, sequence)) = record.header.base else {
                continue;
            };
            let wanted = if in_use {
                sequence
            } else {
                freed_sequence(sequence)
            };
            if named == base.number
                && record.header.in_use() == in_use
                && wanted == base.header.sequence
            {
                each(Some(record));
            }
        }
        true
    }
}

/// Adds to `parsed` what the extension records tied to `record` hold, each one
/// whole or not at all. `false` if one was not read, does not parse or gives a
/// stream a second size, or there are too many (`ADR-0042` Decisions B and E).
fn merge<R: EvidenceReader>(
    reader: &mut R,
    mft: &Mft,
    record: &MftRecord,
    parsed: &mut Parsed,
    extensions: &Extensions,
) -> bool {
    // By name, so that many records cost no square of their streams.
    let mut at: BTreeMap<Vec<u16>, usize> = parsed
        .streams
        .iter()
        .enumerate()
        .map(|(place, (name, _))| (name.clone(), place))
        .collect();
    let mut all = true;
    let within = extensions.tied(reader, mft, record, &mut |extension| {
        let Some(other) = extension.and_then(|e| parse(&e).ok()) else {
            all = false;
            return;
        };
        let second = other.streams.iter().any(|(name, size)| {
            *size != Size::Unknown
                && at
                    .get(name)
                    .is_some_and(|&i| parsed.streams[i].1 != Size::Unknown)
        });
        if second {
            all = false;
            return;
        }
        for (name, size) in other.streams {
            match at.get(&name) {
                None => {
                    at.insert(name.clone(), parsed.streams.len());
                    parsed.streams.push((name, size));
                }
                Some(&i) if size != Size::Unknown => parsed.streams[i].1 = size,
                Some(_) => {}
            }
        }
        parsed.names.extend(other.names);
    });
    within && all
}

/// Reads base record `number`: one in use, or with `freed` also one that is
/// not. The header decides before any attribute is parsed. A freed extension
/// record is `NotInUse`. What it holds in extension records is `merge`'s.
fn load<R: EvidenceReader>(
    reader: &mut R,
    mft: &Mft,
    number: u64,
    freed: bool,
) -> Result<(MftRecord, Parsed), Unloaded> {
    loaded(mft.read_record(reader, number), freed)
}

fn loaded(
    read: Result<MftRecord, ReadRecordError>,
    freed: bool,
) -> Result<(MftRecord, Parsed), Unloaded> {
    let record = read.map_err(|e| match e {
        ReadRecordError::Unwritten { .. } => Unloaded::Unwritten,
        ReadRecordError::Record(RecordError::Unused) => Unloaded::Unused,
        ReadRecordError::Record(e) => Unloaded::Refused {
            why: e.to_string(),
            freed: false,
        },
        e => Unloaded::NotRead(e.to_string()),
    })?;
    let in_use = record.header.in_use();
    let extension = record.header.base.is_some();
    if !in_use && (!freed || extension) {
        return Err(Unloaded::NotInUse);
    }
    if extension {
        return Err(Unloaded::Extension);
    }
    let parsed = parse(&record).map_err(|why| Unloaded::Refused {
        why,
        freed: !in_use,
    })?;
    Ok((record, parsed))
}

/// The sequence freeing a record leaves it, as ntfs-3g does (`ADR-0035`).
pub(crate) const fn freed_sequence(sequence: u16) -> u16 {
    match sequence {
        0 => 0,
        u16::MAX => 1,
        _ => sequence + 1,
    }
}

/// A parent's path, or why it has none and which record failed.
type Resolved = Result<Vec<Vec<u16>>, (&'static str, u64)>;

/// A parent reference and whether a deleted name holds it: the two resolve
/// by different rules.
type Key = ((u64, u16), bool);

struct Paths<'e> {
    limits: ListLimits,
    extensions: &'e Extensions,
    reads: u64,
    /// The last parent resolved: siblings follow one another.
    last: Option<(Key, Resolved)>,
}

impl Paths<'_> {
    /// The path of the directory `reference` names for a live or a `deleted`
    /// name, or `None` if the bound on parent reads is reached.
    fn resolve<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        mft: &Mft,
        reference: (u64, u16),
        deleted: bool,
    ) -> Option<&Resolved> {
        let key = (reference, deleted);
        if self.last.as_ref().is_none_or(|(k, _)| *k != key) {
            let resolved = self.walk(reader, mft, reference, deleted)?;
            self.last = Some((key, resolved));
        }
        self.last.as_ref().map(|(_, resolved)| resolved)
    }

    fn walk<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        mft: &Mft,
        (mut number, mut sequence): (u64, u16),
        deleted: bool,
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
            let read = if number == ROOT {
                mft.read_named(reader, number, ROOT_NAME)
            } else {
                mft.read_record(reader, number)
            };
            let (record, mut parsed) = match loaded(read, deleted) {
                Ok(loaded) => loaded,
                Err(Unloaded::Unwritten | Unloaded::Unused) => return fail("unused"),
                Err(Unloaded::NotRead(_)) => return fail("not read"),
                Err(Unloaded::Refused { .. }) => return fail("refused"),
                Err(Unloaded::NotInUse) => return fail("not in use"),
                Err(Unloaded::Extension) => return fail("not a directory"),
            };
            let header = record.header;
            if number == ROOT && !header.in_use() {
                return fail("not in use");
            }
            if !header.is_directory() {
                return fail("not a directory");
            }
            let wanted = if header.in_use() {
                sequence
            } else {
                freed_sequence(sequence)
            };
            if header.sequence != wanted {
                return fail("sequence differs");
            }
            if number == ROOT {
                path.reverse();
                return Some(Ok(path));
            }
            // Its name, or a better one, may lie in an extension record; each
            // of those is a parent record read too.
            let more = self.extensions.range(&record).map_or(0, <[_]>::len);
            self.reads = self.reads.saturating_add(more as u64);
            if self.reads > self.limits.parent_reads {
                return None;
            }
            merge(reader, mft, &record, &mut parsed, self.extensions);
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

/// What `list` hands each item to, with the evidence it reads.
type Visit<'a, R> = dyn FnMut(&mut R, Item<'_>) + 'a;

/// Counts `record` in `tally` and says why.
fn counted<R>(
    reader: &mut R,
    visit: &mut Visit<'_, R>,
    tally: &mut u64,
    record: u64,
    reason: &str,
) {
    *tally += 1;
    visit(reader, Item::Counted { record, reason });
}

struct Lister<'a, 'v, 'e, R> {
    paths: Paths<'e>,
    summary: ListSummary,
    visit: &'a mut Visit<'v, R>,
    /// Record 5 is a directory the paths can end at, or is already counted.
    root_settled: bool,
}

impl<R: EvidenceReader> Lister<'_, '_, '_, R> {
    /// Lists one record. `None` if the bound on parent reads ended it.
    fn record(&mut self, reader: &mut R, mft: &Mft, number: u64) -> Option<()> {
        let root = number == ROOT;
        match load(reader, mft, number, true) {
            Err(Unloaded::Unwritten) => self.summary.unwritten += 1,
            Err(Unloaded::Unused) => self.summary.unused += 1,
            Err(Unloaded::NotInUse) => self.summary.not_in_use += 1,
            Err(Unloaded::Extension) => self.summary.extension += 1,
            Err(Unloaded::Refused { why, freed }) => {
                self.summary.not_in_use += u64::from(freed);
                self.root_settled |= root;
                let reason = format!("refused: {why}");
                let tally = &mut self.summary.refused;
                counted(reader, self.visit, tally, number, &reason);
            }
            Err(Unloaded::NotRead(e)) => {
                self.root_settled |= root;
                let reason = format!("not read: {e}");
                let tally = &mut self.summary.unreadable;
                counted(reader, self.visit, tally, number, &reason);
            }
            Ok((record, mut parsed)) => {
                let header = record.header;
                let directory = header.is_directory();
                let deleted = !header.in_use();
                let extensions = self.paths.extensions;
                let all = merge(reader, mft, &record, &mut parsed, extensions);
                let data = parsed.streams.iter().find(|(name, _)| name.is_empty());
                // `ADR-0042` Decision D: nothing of it can be elsewhere.
                let whole = extensions.whole
                    && all
                    && parsed.names.len() == usize::from(header.link_count)
                    && (directory || data.is_some())
                    && parsed
                        .streams
                        .iter()
                        .all(|(_, size)| matches!(size, Size::Bytes(_)));
                // A deleted record's parts may have been used again.
                let counted_for_list = parsed.attribute_list && (deleted || !whole);
                self.root_settled |= root && (counted_for_list || (directory && !deleted));
                let size = match data {
                    Some(&(_, size)) => Some(size),
                    None if directory => None,
                    None if parsed.attribute_list => Some(Size::Unknown),
                    None => Some(Size::NoData),
                };
                // Record 5's own name is the root itself.
                if !root {
                    if parsed.names.is_empty() && !counted_for_list && !deleted {
                        self.summary.nameless += 1;
                    }
                    let names = &parsed.names;
                    self.names(reader, mft, number, deleted, directory, size, names)?;
                }
                // Only after the names: a record the bound on parent reads
                // stopped is counted as not visited.
                self.summary.not_in_use += u64::from(deleted);
                for (name, size) in parsed.streams.iter().filter(|(name, _)| !name.is_empty()) {
                    let item = Item::Stream {
                        record: number,
                        deleted,
                        size: *size,
                        name,
                    };
                    (self.visit)(reader, item);
                }
                if counted_for_list {
                    let tally = &mut self.summary.attribute_list;
                    counted(reader, self.visit, tally, number, "has an $ATTRIBUTE_LIST");
                }
                if deleted {
                    (self.visit)(reader, Item::Freed { record: &record });
                }
            }
        }
        Some(())
    }

    #[allow(clippy::too_many_arguments)]
    fn names(
        &mut self,
        reader: &mut R,
        mft: &Mft,
        record: u64,
        deleted: bool,
        directory: bool,
        size: Option<Size>,
        names: &[Name],
    ) -> Option<()> {
        for name in listed_names(names) {
            let place = match self.paths.resolve(reader, mft, name.parent, deleted)? {
                Ok(path) => Ok(path.as_slice()),
                &Err(orphan) => {
                    self.summary.orphans += u64::from(!deleted);
                    Err(orphan)
                }
            };
            let item = Item::Name {
                record,
                deleted,
                directory,
                size,
                name: &name.units,
                place,
            };
            (self.visit)(reader, item);
        }
        Some(())
    }
}

/// Lists `mft`, one item at a time in record order, each record with what
/// `extensions` holds of it.
pub fn list<R: EvidenceReader>(
    reader: &mut R,
    mft: &Mft,
    extensions: &Extensions,
    limits: ListLimits,
    visit: &mut Visit<'_, R>,
) -> ListSummary {
    let map = mft.summary();
    let count = map.record_count;
    let end = count.min(limits.records).min(map.mapped_count);
    let mut lister = Lister {
        paths: Paths {
            limits,
            extensions,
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
        let why = if map.mapped_count < limits.records {
            "$MFT's map breaks off"
        } else {
            "the bound on records"
        };
        summary.stopped = Some((why, end));
    }
    if let Some((_, first)) = summary.stopped {
        summary.not_visited = count - first;
    }
    // A record 5 past a bound is already among those not visited.
    let past_bound = count > ROOT && summary.stopped.is_some_and(|(_, first)| first <= ROOT);
    if !root_settled && !past_bound {
        let reason = "root is not a directory in use";
        counted(reader, visit, &mut summary.root_unusable, ROOT, reason);
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::evidence::tests::MemoryImage;
    use crate::ntfs_mft::MftLimits;
    use crate::ntfs_mft::tests::{RECORD, boot, data, entry, extent, image, mft_record};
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

    fn mark(deleted: bool) -> &'static str {
        if deleted { "deleted " } else { "" }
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
                deleted,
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
                let kind = kind(directory);
                format!("{record} {}{kind} {} {place}", mark(deleted), bytes(size))
            }
            Item::Stream {
                record,
                deleted,
                size,
                name,
            } => {
                let size = bytes(Some(size));
                format!("{record} {}s {size} {}", mark(deleted), text(name))
            }
            Item::Counted { record, reason } => format!("{record} counted {reason}"),
            Item::Freed { record } => format!("{} freed", record.number),
        }
    }

    fn run_with<R: EvidenceReader>(
        reader: &mut R,
        mft: &Mft,
        limits: ListLimits,
    ) -> (Vec<String>, ListSummary) {
        run_mapped(reader, mft, &Extensions::default(), limits)
    }

    fn run_mapped<R: EvidenceReader>(
        reader: &mut R,
        mft: &Mft,
        extensions: &Extensions,
        limits: ListLimits,
    ) -> (Vec<String>, ListSummary) {
        let mut lines = Vec::new();
        // A freed record's hand-over is not a line.
        let summary = list(reader, mft, extensions, limits, &mut |_, item| {
            if !matches!(item, Item::Freed { .. }) {
                lines.push(line(item));
            }
        });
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
        // The listing of record 7 itself does parse it, and refuses it.
        assert!(lines[0].starts_with("7 counted refused: "), "{lines:?}");
        assert_eq!(lines[1..], ["8 f none orphan(not in use r7) f"]);
        assert_eq!((summary.not_in_use, summary.refused), (1, 1));
    }

    /// A record that is not in use.
    const FREED: u16 = 0;
    const FREED_DIR: u16 = FLAG_DIRECTORY;

    fn seq(mut record: Vec<u8>, sequence: u16) -> Vec<u8> {
        record[0x10..0x12].copy_from_slice(&sequence.to_le_bytes());
        record
    }

    fn name_at(parent: u64, sequence: u16, text: &str) -> Vec<u8> {
        let value = name_value(parent, sequence, WIN32, text);
        resident(TYPE_FILE_NAME, 0, &[], &value)
    }

    /// The line of record 8, a file naming record 7 with `reference`.
    fn child(flags: u16, reference: u16, parent: Vec<u8>) -> String {
        let file = rec(flags, &[name_at(7, reference, "f")]);
        let (lines, summary) = run(&[(7, parent), (8, file)]);
        let line = lines.into_iter().find(|l| l.starts_with("8 ")).unwrap();
        // Deleted orphans are not in the orphan names figure.
        assert_eq!(
            summary.orphans,
            u64::from(flags == FILE && line.contains('('))
        );
        line
    }

    #[test]
    fn a_freed_parent_needs_the_sequence_freeing_leaves() {
        let path = "8 deleted f none /g/f";
        let differs = "8 deleted f none orphan(sequence differs r7) f";
        for (reference, sequence, want) in [
            (3, 3, differs),
            (3, 4, path),
            (3, 5, differs),
            (u16::MAX, 1, path),
            (u16::MAX, 0, differs),
            (0, 0, path),
            (0, 1, differs),
        ] {
            let parent = seq(rec(FREED_DIR, &[name(5, WIN32, "g")]), sequence);
            assert_eq!(
                child(FREED, reference, parent),
                want,
                "{reference} {sequence}"
            );
        }
        let damaged = rec(FREED_DIR, &[resident(TYPE_FILE_NAME, 0, &[], &[0; 8])]);
        let mut extension = rec(FREED_DIR, &[name(5, WIN32, "g")]);
        extension[0x20] = 6;
        for (parent, why) in [(damaged, "refused"), (extension, "not in use")] {
            assert_eq!(
                child(FREED, 0, parent),
                format!("8 deleted f none orphan({why} r7) f")
            );
        }
    }

    #[test]
    fn a_parent_in_use_needs_the_exact_sequence_for_a_deleted_name() {
        let parent = seq(rec(DIR, &[name(5, WIN32, "g")]), 4);
        assert_eq!(
            child(FREED, 3, parent.clone()),
            "8 deleted f none orphan(sequence differs r7) f"
        );
        assert_eq!(child(FREED, 4, parent), "8 deleted f none /g/f");
    }

    #[test]
    fn a_live_child_of_a_freed_directory_is_an_orphan() {
        let parent = seq(rec(FREED_DIR, &[name(5, WIN32, "g")]), 4);
        assert_eq!(child(FILE, 3, parent), "8 f none orphan(not in use r7) f");
    }

    #[test]
    fn a_freed_root_orphans_and_is_counted_once() {
        let damaged = resident(TYPE_FILE_NAME, 0, &[], &[0; 8]);
        for (attributes, why, list, refused, unusable) in [
            (vec![], "not in use", 0, 0, 1),
            (vec![list_attribute()], "not in use", 1, 0, 0),
            (vec![damaged], "refused", 0, 1, 0),
        ] {
            let (lines, summary) = run(&[
                (ROOT, rec(FREED_DIR, &attributes)),
                (6, rec(FREED, &[name(ROOT, WIN32, "f")])),
            ]);
            let want = format!("6 deleted f none orphan({why} r5) f");
            assert!(lines.contains(&want), "{lines:?}");
            assert_eq!(
                (
                    summary.attribute_list,
                    summary.refused,
                    summary.root_unusable
                ),
                (list, refused, unusable)
            );
            assert_eq!(summary.orphans, 0);
        }
    }

    #[test]
    fn a_live_and_a_deleted_name_resolve_one_reference_apart() {
        for (first, second) in [(FILE, FREED), (FREED, FILE)] {
            let file = |flags| rec(flags, &[name(7, WIN32, "f")]);
            let (lines, _) = run(&[
                (7, rec(FREED_DIR, &[name(5, WIN32, "g")])),
                (8, file(first)),
                (9, file(second)),
            ]);
            let want = |number, flags| match flags {
                FILE => format!("{number} f none orphan(not in use r7) f"),
                _ => format!("{number} deleted f none /g/f"),
            };
            assert_eq!(lines[1..], [want(8, first), want(9, second)]);
        }
    }

    #[test]
    fn a_deleted_path_crosses_two_freed_directories() {
        let (lines, _) = run(&[
            (6, seq(rec(FREED_DIR, &[name(5, WIN32, "a")]), 2)),
            (7, seq(rec(FREED_DIR, &[name_at(6, 1, "b")]), 2)),
            (8, rec(FREED, &[name_at(7, 1, "f")])),
        ]);
        assert_eq!(
            lines,
            [
                "6 deleted d - /a",
                "7 deleted d - /a/b",
                "8 deleted f none /a/b/f"
            ]
        );
    }

    #[test]
    fn a_deleted_records_streams_are_listed_with_and_without_a_name() {
        let pair = [name(5, DOS, "LONGNA~1"), name(5, WIN32, "long name")];
        let (lines, summary) = run(&[
            (
                6,
                rec(FREED, &[pair[0].clone(), pair[1].clone(), stream("s", 4)]),
            ),
            (7, rec(FREED, &[stream("t", 2)])),
        ]);
        assert_eq!(
            lines,
            [
                "6 deleted f none /long name",
                "6 deleted s 4 s",
                "7 deleted s 2 t"
            ]
        );
        // The one nameless record is `$MFT`'s own, which is in use.
        assert_eq!((summary.not_in_use, summary.nameless), (2, 1));
    }

    #[test]
    fn a_freed_record_with_a_list_and_no_name_is_counted() {
        let (lines, summary) = run(&[(6, rec(FREED, &[list_attribute()]))]);
        assert_eq!(lines, ["6 counted has an $ATTRIBUTE_LIST"]);
        assert_eq!((summary.attribute_list, summary.not_in_use), (1, 1));
    }

    #[test]
    fn a_freed_record_that_does_not_parse_is_refused_and_not_in_use() {
        let damaged = resident(TYPE_FILE_NAME, 0, &[], &[0; 8]);
        let (lines, summary) = run(&[(6, rec(FREED, &[damaged]))]);
        assert_eq!(lines, ["6 counted refused: $FILE_NAME is under 66 bytes"]);
        assert_eq!((summary.refused, summary.not_in_use), (1, 1));
    }

    #[test]
    fn a_freed_extension_or_empty_record_gives_no_line() {
        let mut extension = rec(FREED, &[name(5, WIN32, "e")]);
        extension[0x20] = 6;
        let (lines, summary) = run(&[(6, extension), (7, rec(FREED, &[]))]);
        assert!(lines.is_empty(), "{lines:?}");
        assert_eq!(
            summary,
            ListSummary {
                not_in_use: 2,
                unused: 12,
                // `$MFT`'s own record.
                nameless: 1,
                ..ListSummary::default()
            }
        );
    }

    #[test]
    fn a_loop_through_freed_directories_is_bounded_by_depth_and_reads() {
        let dir = |flags, parent, text| rec(flags, &[name(parent, WIN32, text)]);
        let (lines, summary) = run(&[(6, dir(FREED_DIR, 7, "a")), (7, dir(FREED_DIR, 6, "b"))]);
        assert_eq!((summary.orphans, lines.len()), (0, 2), "{lines:?}");
        for line in &lines {
            assert!(
                line.contains("orphan(deeper than the depth bound"),
                "{lines:?}"
            );
        }
        // One freed and one live directory, walked for the deleted name.
        let limits = ListLimits {
            parent_reads: 10,
            ..ListLimits::new(128)
        };
        let records = [(6, dir(FREED_DIR, 7, "a")), (7, dir(DIR, 6, "b"))];
        let (lines, summary) = run_limited(16, &records, limits);
        assert!(lines.is_empty(), "{lines:?}");
        assert_eq!(
            summary.stopped,
            Some(("the bound on parent records read", 6))
        );
    }

    #[test]
    fn a_freed_record_the_read_bound_stops_is_only_not_visited() {
        let limits = ListLimits {
            parent_reads: 0,
            ..ListLimits::new(128)
        };
        let records = [(6, rec(FREED, &[name(5, WIN32, "f")]))];
        let (_, summary) = run_limited(16, &records, limits);
        assert_eq!((summary.not_in_use, summary.not_visited), (0, 10));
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

    /// The records handed over for content, in order.
    fn freed(records: &[(u64, Vec<u8>)], parent_reads: u64) -> Vec<u64> {
        let mut image = volume(16, records);
        let mft = open(&mut image);
        let limits = ListLimits {
            parent_reads,
            ..ListLimits::new(128)
        };
        let mut handed = Vec::new();
        list(
            &mut image,
            &mft,
            &Extensions::default(),
            limits,
            &mut |_, item| {
                if let Item::Freed { record } = item {
                    handed.push(record.number);
                }
            },
        );
        handed
    }

    #[test]
    fn a_deleted_record_is_handed_over_once_and_not_past_the_parent_bound() {
        let linked = rec(0, &[name(5, WIN32, "x"), name(5, WIN32, "y"), content(1)]);
        let live = rec(FILE, &[name(5, WIN32, "l")]);
        assert_eq!(freed(&[(7, linked), (8, live)], 64), [7]);

        // Its parent is not read, so its lines are not finished.
        let orphaned = rec(0, &[name(6, WIN32, "x"), content(1)]);
        let parent = rec(DIR, &[name(5, WIN32, "a")]);
        assert!(freed(&[(6, parent), (7, orphaned)], 0).is_empty());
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

    /// It is counted as refused; the paths end at it if it has its own name.
    #[test]
    fn a_root_that_states_another_number_is_known_by_its_name() {
        for (own, listed) in [(".", "6 f none /f"), ("d", "6 f none orphan(refused r5) f")] {
            let mut root = rec(DIR, &[name(ROOT, 3, own)]);
            root[0x2C] = 9;
            let (lines, summary) = run(&[(ROOT, root), (6, rec(FILE, &[name(5, WIN32, "f")]))]);
            assert!(lines.contains(&listed.to_string()), "{lines:?}");
            assert_eq!(summary.refused, 1);
        }
    }

    /// `$MFT`'s list names no piece after record 0's, which maps 8 of 12
    /// records (`ADR-0041`).
    #[test]
    fn a_listing_stops_where_the_map_breaks_off() {
        let listed = resident(TYPE_ATTRIBUTE_LIST, 0, &[], &entry(0, 0, 0));
        // Two clusters at 4, of three.
        let first = non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, 1),
            (12288, 12288, 12288),
            &[0x11, 2, 4, 0],
        );
        let mut mft = rec(FILE, &[listed, first]);
        mft.resize(8 * RECORD, 0);
        let records = [
            (5, rec(DIR, &[name(ROOT, 3, ".")])),
            (6, rec(FILE, &[name(10, WIN32, "x"), content(1)])),
        ];
        for (number, bytes) in records {
            mft[number * RECORD..(number + 1) * RECORD].copy_from_slice(&bytes);
        }
        let mut image = image(&[(4, &mft)]);
        let mft = open(&mut image);
        let (lines, summary) = run_with(&mut image, &mft, ListLimits::new(128));
        assert_eq!(
            lines,
            [
                "0 counted has an $ATTRIBUTE_LIST",
                "6 f 1 orphan(not read r10) x"
            ]
        );
        assert_eq!(summary.stopped, Some(("$MFT's map breaks off", 8)));
        assert_eq!(summary.not_visited, 4);
    }

    // Extension records (`ADR-0042`). A volume here has no usable `$Bitmap`,
    // so the map of them is built by hand.

    fn links(mut record: Vec<u8>, count: u16) -> Vec<u8> {
        record[0x12..0x14].copy_from_slice(&count.to_le_bytes());
        record
    }

    /// An extension record of `base`, named with `sequence`.
    fn ext(flags: u16, base: u64, sequence: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut record = rec(flags, attributes);
        let reference = base | u64::from(sequence) << 48;
        record[0x20..0x28].copy_from_slice(&reference.to_le_bytes());
        record
    }

    fn map(max: usize, pairs: &[(u64, u64)], whole: bool) -> Extensions {
        let mut pairs = pairs.to_vec();
        pairs.sort_unstable();
        Extensions { pairs, max, whole }
    }

    fn mapped(records: &[(u64, Vec<u8>)], extensions: &Extensions) -> (Vec<String>, ListSummary) {
        mapped_to(records, extensions, MAX_PARENT_READS)
    }

    fn mapped_to(
        records: &[(u64, Vec<u8>)],
        extensions: &Extensions,
        parent_reads: u64,
    ) -> (Vec<String>, ListSummary) {
        let mut image = volume(16, records);
        let mft = open(&mut image);
        let limits = ListLimits {
            parent_reads,
            ..ListLimits::new(128)
        };
        run_mapped(&mut image, &mft, extensions, limits)
    }

    /// One cluster of a non-resident `$DATA`, from cluster `vcn` of its stream.
    fn part(name: &str, vcn: u64) -> Vec<u8> {
        let sizes = (4096, 99, 99);
        let name = utf16(name);
        non_resident_attribute(TYPE_DATA, &name, (vcn, vcn), sizes, &[0x11, 1, 1, 0])
    }

    #[test]
    fn a_live_record_is_listed_with_its_extension_records_in_record_order() {
        let records = [
            (8, links(rec(FILE, &[list_attribute(), stream("a", 1)]), 2)),
            (9, ext(FILE, 8, 0, &[name(5, WIN32, "x"), content(3)])),
            (10, ext(FILE, 8, 0, &[name(5, WIN32, "y"), stream("s", 4)])),
        ];
        let (lines, summary) = mapped(&records, &map(4, &[(8, 10), (8, 9)], true));
        assert_eq!(lines, ["8 f 3 /x", "8 f 3 /y", "8 s 1 a", "8 s 4 s"]);
        assert_eq!((summary.attribute_list, summary.extension), (0, 2));
    }

    #[test]
    fn a_live_record_is_counted_where_something_of_it_may_be_elsewhere() {
        // Record 8 lists and holds `base`; record 9 holds `more`.
        let counted = |flags, base: &[Vec<u8>], count, more: &[Vec<u8>], whole| {
            let attributes = [&[list_attribute()], base].concat();
            let records = [
                (8, links(rec(flags, &attributes), count)),
                (9, ext(FILE, 8, 0, more)),
            ];
            mapped(&records, &map(4, &[(8, 9)], whole)).1.attribute_list
        };
        let file = [name(5, WIN32, "f"), content(1)];
        let bare = [name(5, WIN32, "f")];
        let other = [stream("s", 1)];
        assert_eq!(counted(FILE, &file, 1, &other, true), 0);
        // The map may lack a record.
        assert_eq!(counted(FILE, &file, 1, &other, false), 1);
        // A name is missing.
        assert_eq!(counted(FILE, &file, 2, &other, true), 1);
        // A DOS name is a link of its own.
        let pair = [name(5, DOS, "F~1"), name(5, WIN32, "f"), content(1)];
        assert_eq!(counted(FILE, &pair, 2, &other, true), 0);
        // A file needs an unnamed stream; a directory needs none.
        assert_eq!(counted(FILE, &bare, 1, &other, true), 1);
        assert_eq!(counted(DIR, &bare, 1, &other, true), 0);
        // Every stream found needs its size.
        assert_eq!(counted(FILE, &bare, 1, &[part("", 1)], true), 1);
        assert_eq!(counted(FILE, &file, 1, &[part("s", 1)], true), 1);
        assert_eq!(counted(DIR, &bare, 1, &[part("s", 1)], true), 1);
        // The first extent gives the size a later one does not.
        let later = [name(5, WIN32, "f"), part("", 1)];
        assert_eq!(counted(FILE, &later, 1, &[part("", 0)], true), 0);
        // A deleted record's parts may have been used again.
        let records = [
            (
                8,
                links(rec(FREED, &[list_attribute(), bare[0].clone()]), 1),
            ),
            (9, ext(FREED, 8, 0, &[content(1)])),
        ];
        let (lines, summary) = mapped(&records, &map(4, &[(8, 9)], true));
        assert_eq!(lines[0], "8 deleted f 1 /f");
        assert_eq!(summary.attribute_list, 1);
    }

    #[test]
    fn an_extension_record_that_does_not_merge_adds_nothing_and_takes_no_line_away() {
        let damaged = resident(TYPE_FILE_NAME, 0, &[], &[0; 8]);
        for second in [
            // It does not parse.
            vec![name(5, WIN32, "y"), damaged],
            // It gives the unnamed stream a second size.
            vec![name(5, WIN32, "y"), stream("s", 1), content(2)],
        ] {
            let attributes = [list_attribute(), name(5, WIN32, "x"), content(1)];
            let records = [
                (8, links(rec(FILE, &attributes), 1)),
                (9, ext(FILE, 8, 0, &second)),
                (10, ext(FILE, 8, 0, &[stream("t", 2)])),
            ];
            let (lines, _) = mapped(&records, &map(4, &[(8, 9), (8, 10)], true));
            assert_eq!(
                lines,
                ["8 f 1 /x", "8 s 2 t", "8 counted has an $ATTRIBUTE_LIST"]
            );
        }
    }

    #[test]
    fn an_extension_record_that_does_not_read_leaves_its_base_counted() {
        let attributes = [list_attribute(), name(5, WIN32, "x"), content(1)];
        let records = [
            (8, links(rec(FILE, &attributes), 1)),
            (9, ext(FILE, 8, 0, &[stream("s", 1)])),
        ];
        let mut image = volume(16, &records);
        let mft = open(&mut image);
        let at = extent().start_byte().unwrap() + 4 * 4096 + 9 * RECORD as u64;
        let mut reader = Failing { image, at };
        let extensions = map(4, &[(8, 9)], true);
        let (lines, summary) = run_mapped(&mut reader, &mft, &extensions, ListLimits::new(128));
        assert_eq!(lines[..2], ["8 f 1 /x", "8 counted has an $ATTRIBUTE_LIST"]);
        assert_eq!((summary.attribute_list, summary.unreadable), (1, 1));
    }

    #[test]
    fn past_the_bound_for_one_base_nothing_of_it_is_merged() {
        let records = [
            (
                6,
                links(rec(DIR, &[list_attribute(), name(5, WIN32, "d")]), 1),
            ),
            (7, rec(FILE, &[name(6, WIN32, "f")])),
            (9, ext(FILE, 6, 0, &[stream("s", 1)])),
            (10, ext(FILE, 6, 0, &[stream("t", 1)])),
        ];
        let pairs = [(6, 9), (6, 10)];
        // Nothing read, so nothing charged: the reads are those of the base.
        let (lines, summary) = mapped_to(&records, &map(1, &pairs, true), 3);
        assert_eq!(
            lines,
            [
                "6 d - /d",
                "6 counted has an $ATTRIBUTE_LIST",
                "7 f none /d/f"
            ]
        );
        assert_eq!(summary.stopped, None);
        let (lines, summary) = mapped(&records, &map(2, &pairs, true));
        assert_eq!(lines, ["6 d - /d", "6 s 1 s", "6 s 1 t", "7 f none /d/f"]);
        assert_eq!(summary.attribute_list, 0);
    }

    #[test]
    fn only_a_tied_extension_record_is_merged() {
        // Record 8, of sequence number 4, and record 9 with a stream.
        let merged = |base, extension, (named, sequence): (u64, u16), listed| {
            let mut attributes = vec![name(5, WIN32, "f"), content(1)];
            if listed {
                attributes.insert(0, list_attribute());
            }
            let records = [
                (8, seq(rec(base, &attributes), 4)),
                (9, ext(extension, named, sequence, &[stream("s", 1)])),
            ];
            let (lines, _) = mapped(&records, &map(4, &[(8, 9)], true));
            lines.iter().any(|line| line.contains(" s 1 s"))
        };
        assert!(merged(FILE, FILE, (8, 4), true));
        assert!(!merged(FILE, FILE, (8, 3), true));
        assert!(merged(FREED, FREED, (8, 3), true));
        assert!(!merged(FREED, FREED, (8, 4), true));
        // A freed record that names a live base, and a live one a freed base.
        assert!(!merged(FILE, FREED, (8, 4), true));
        assert!(!merged(FREED, FILE, (8, 3), true));
        // It names another record; the base has no list.
        assert!(!merged(FILE, FILE, (12, 4), true));
        assert!(!merged(FILE, FILE, (8, 4), false));
    }

    #[test]
    fn a_deleted_name_in_the_base_and_in_an_extension_record_is_one_line() {
        let base = rec(FREED, &[list_attribute(), name(5, WIN32, "f")]);
        let records = [
            (8, seq(base, 4)),
            (9, ext(FREED, 8, 3, &[name(5, WIN32, "f"), content(1)])),
        ];
        let (lines, _) = mapped(&records, &map(4, &[(8, 9)], true));
        assert_eq!(
            lines,
            ["8 deleted f 1 /f", "8 counted has an $ATTRIBUTE_LIST"]
        );
    }

    #[test]
    fn a_parent_is_named_by_its_extension_records_too() {
        for (parent, flags, sequence, reference, want) in [
            (DIR, FILE, 0, 0, "7 f none /d/f"),
            (FREED_DIR, FREED, 4, 3, "7 deleted f none /d/f"),
        ] {
            let records = [
                (6, seq(rec(parent, &[list_attribute()]), sequence)),
                (7, rec(flags, &[name_at(6, reference, "f")])),
                (9, ext(flags, 6, reference, &[name(5, WIN32, "d")])),
            ];
            let (lines, _) = mapped(&records, &map(4, &[(6, 9)], true));
            assert!(lines.iter().any(|line| line == want), "{lines:?}");
        }
    }

    #[test]
    fn a_parents_extension_records_are_parent_reads() {
        let whole = map(4, &[(6, 9)], true);
        let stopped = Some(("the bound on parent records read", 7));
        // Record 6's own line reads the root; record 7's path reads record 6,
        // its extension record and the root.
        let records = [
            (6, rec(DIR, &[list_attribute()])),
            (7, rec(FILE, &[name(6, WIN32, "f")])),
            (9, ext(FILE, 6, 0, &[name(5, WIN32, "d")])),
        ];
        assert_eq!(mapped_to(&records, &whole, 4).1.stopped, None);
        assert_eq!(mapped_to(&records, &whole, 3).1.stopped, stopped);
        // Charged before they are read: a parent they give no name is not
        // judged past the bound.
        let records = [
            (6, rec(DIR, &[list_attribute()])),
            (7, rec(FILE, &[name(6, WIN32, "f")])),
            (9, ext(FILE, 6, 0, &[stream("s", 1)])),
        ];
        assert_eq!(mapped_to(&records, &whole, 1).1.stopped, stopped);
    }

    #[test]
    fn a_root_or_a_parent_that_is_no_directory_reads_no_extension_record() {
        for (number, parent, want) in [
            (ROOT, DIR, "6 f none /f"),
            (7, FILE, "6 f none orphan(not a directory r7) f"),
        ] {
            let records = [
                (number, rec(parent, &[list_attribute()])),
                (6, rec(FILE, &[name(number, WIN32, "f")])),
                (9, ext(FILE, number, 0, &[stream("s", 1)])),
            ];
            let (lines, summary) = mapped_to(&records, &map(4, &[(number, 9)], true), 1);
            assert!(lines.iter().any(|line| line == want), "{lines:?}");
            assert_eq!(summary.stopped, None);
        }
    }

    #[test]
    fn a_whole_record_counts_as_any_other_for_the_root_and_the_nameless() {
        // A root that is a file, whole: not counted for its list, so counted
        // as unusable.
        let attributes = [list_attribute(), name(5, 3, "."), content(1)];
        let records = [(ROOT, links(rec(FILE, &attributes), 1))];
        let (_, summary) = mapped(&records, &map(4, &[], true));
        assert_eq!((summary.attribute_list, summary.root_unusable), (0, 1));
        // `$MFT`'s own record is nameless too.
        let records = [(6, rec(FILE, &[list_attribute(), content(1)]))];
        let (_, summary) = mapped(&records, &map(4, &[], true));
        assert_eq!((summary.attribute_list, summary.nameless), (0, 2));
    }
}
