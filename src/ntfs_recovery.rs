//! Recovering a deleted NTFS file or stream (stage S4, `ADR-0037`).
//!
//! A freed record still holds a small stream's bytes, or the run list of a
//! larger one. Its clusters are given to it only where `$Bitmap` calls each
//! one free and, where another freed record names one too, its own record
//! changed last. The order rule is `exfat_claims::decide`, unchanged, with
//! one claimant for each non-resident attribute carrying its record's keys.
//!
//! What cannot be known refuses: claims a bound cut short, or a `$Bitmap`
//! that cannot be used, leave every non-resident stream not assessed. A
//! record or run list that cannot be read may hide a rival; what was read of
//! it is kept and the record is counted.
//!
//! A compressed stream is read unit by unit through `ntfs_lznt1`, and one
//! spread over extension records is put in order by its first clusters
//! (`ADR-0040`). The `$ATTRIBUTE_LIST` itself is not read.
//!
//! The pass over every record also gives the listing its map of extension
//! records (`ADR-0042`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use crate::error::Error;
use crate::evidence::EvidenceReader;
use crate::exfat_claims::{ClaimRun, Claimant, ConditionTwo, Key, decide};
use crate::extraction::{ArtifactWriter, Extraction, Leftover};
use crate::filesystem::{VolumeExtent, le_u64};
use crate::ntfs_boot::NtfsBootSector;
use crate::ntfs_list::{Extensions, MAX_RECORDS, freed_sequence};
use crate::ntfs_lznt1::decompress;
use crate::ntfs_mft::{MAX_MFT_RUNS, Mft, ReadRecordError, read_runs};
use crate::ntfs_record::{
    ATTRIBUTE_COMPRESSED, ATTRIBUTE_ENCRYPTED, Body, MftRecord, NonResident, RecordError,
    TYPE_ATTRIBUTE_LIST, TYPE_DATA, TYPE_FILE_NAME,
};
use crate::ntfs_runs::{DataRun, RunError, decode_runs, decode_runs_into};

/// The most cluster runs kept as claims for one volume. The project's choice:
/// past it no stream with clusters is recovered, so it lies above what a
/// drive of some millions of files holds, and still bounds the memory.
pub const MAX_CLAIM_RUNS: usize = 1 << 23;

/// The most `$Bitmap` bytes examined and read for one volume: two passes
/// over the largest volume whose clusters are numbered in 32 bits, and as
/// much read. The project's choice.
pub const MAX_BITMAP_BYTES: u64 = 1 << 31;

/// The bytes written for holes and past valid lengths, for one volume, over
/// the image's own length: a small image cannot fill the destination. The
/// project's choice.
pub const HOLE_ALLOWANCE: u64 = 1 << 30;

const BITMAP_RECORD: u64 = 6;
const TYPE_STANDARD_INFORMATION: u32 = 0x10;
const TYPE_REPARSE_POINT: u32 = 0xC0;
/// `$Bitmap` in UTF-16, as its `$FILE_NAME` holds it from byte 66.
const BITMAP_NAME: &[u8] = b"$\0B\0i\0t\0m\0a\0p\0";

/// The bytes read at a time, of `$Bitmap` and of content.
const PIECE: usize = 64 * 1024;

/// The pieces of `$Bitmap` kept, so that runs far apart do not read one
/// again at every jump.
const PIECES: usize = 1024;

/// The clusters of a compression unit, the only size read (2 to the 4th).
const UNIT: usize = 16;

/// The most extension records of one base record. A list of 256 KiB, the most
/// NTFS allows, names about as many. The project's choice.
pub const MAX_EXTENSIONS: usize = 8192;

/// Bounds of the project's own, which a test makes small.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecoveryLimits {
    pub records: u64,
    pub claim_runs: usize,
    pub bitmap_bytes: u64,
    pub hole_bytes: u64,
    pub extensions: usize,
}

impl RecoveryLimits {
    pub const fn new(image_bytes: u64) -> Self {
        Self {
            records: MAX_RECORDS,
            claim_runs: MAX_CLAIM_RUNS,
            bitmap_bytes: MAX_BITMAP_BYTES,
            hole_bytes: image_bytes.saturating_add(HOLE_ALLOWANCE),
            extensions: MAX_EXTENSIONS,
        }
    }
}

/// Why a stream that was judged is not recovered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    RunList(RunError),
    /// The runs hold fewer bytes than the data size states.
    ShortRuns {
        held: u64,
        data: u64,
    },
    /// Two of its own runs name one cluster.
    SelfOverlap,
    InUse {
        used: u64,
        of: u64,
    },
    /// Another claimant of one of its clusters is not shown to be earlier.
    Claimed(ConditionTwo),
    /// Its clusters were read and hold nothing but zeros, as a drive returns
    /// them once they are trimmed.
    ZerosOnly,
    /// The extents found do not follow one another from the first cluster to
    /// the allocated size.
    MissingExtent,
    /// A unit of a compressed stream holds what NTFS does not write.
    Unit {
        unit: u64,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RunList(e) => write!(f, "{e}"),
            Self::ShortRuns { held, data } => {
                write!(f, "its runs hold {held} bytes, its data size is {data}")
            }
            Self::SelfOverlap => f.write_str("two of its runs name one cluster"),
            Self::InUse { used, of } => write!(f, "{used} of its {of} clusters are in use"),
            Self::Claimed(how) => {
                let how = match how {
                    ConditionTwo::Later => "is later",
                    ConditionTwo::SameTime => "changed at the same time",
                    _ => "cannot be ordered",
                };
                write!(f, "another claim on one of its clusters {how}")
            }
            Self::ZerosOnly => f.write_str("its clusters hold only zeros"),
            Self::MissingExtent => f.write_str("its extents do not make the whole stream"),
            Self::Unit { unit } => write!(f, "compression unit {unit} does not decompress"),
        }
    }
}

/// Why a stream was not judged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unassessed {
    AttributeList,
    Encrypted,
    Compressed,
    /// A non-resident stream whose first extent is in another record.
    LaterExtent,
    TooManyClusters,
    Bitmap,
    ClaimBound,
    BitmapBound,
    HoleBound,
    /// A reparse point, and a hole or a short valid length, as Windows'
    /// system compression leaves.
    HeldElsewhere,
    /// More extension records than `MAX_EXTENSIONS`.
    Extensions,
    /// A record not mapped may claim the clusters (`ADR-0041` Decision C).
    PartialMft,
}

impl fmt::Display for Unassessed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AttributeList => "has an $ATTRIBUTE_LIST",
            Self::Encrypted => "encrypted",
            Self::Compressed => "compressed by a method, unit or cluster size that is not read",
            Self::Extensions => "has more than 8192 extension records",
            Self::LaterExtent => "its first extent is in another record",
            Self::TooManyClusters => "the volume has more than 4294967295 clusters",
            Self::Bitmap => "$Bitmap cannot be used",
            Self::ClaimBound => "the bound on claims was reached",
            Self::BitmapBound => "the bound on $Bitmap bytes was reached",
            Self::HoleBound => "the bound on bytes written for holes was reached",
            Self::HeldElsewhere => {
                "has a reparse point and is not all stored: its content may be held elsewhere"
            }
            Self::PartialMft => "$MFT is not all mapped",
        })
    }
}

/// Where a recovered stream's bytes are.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Source {
    Resident(Vec<u8>),
    Runs {
        runs: Vec<DataRun>,
        data: u64,
        valid: u64,
        compressed: bool,
    },
}

/// One `$DATA` attribute of a deleted stream, kept apart from its record.
struct Extent {
    record: u64,
    place: usize,
    id: u16,
    name: Vec<u8>,
    flags: u16,
    body: Stored,
}

enum Stored {
    Resident(Vec<u8>),
    NonResident {
        start_vcn: u64,
        end_vcn: u64,
        unit: u8,
        allocated: u64,
        data: u64,
        valid: u64,
        run_list: Vec<u8>,
    },
}

impl Extent {
    const fn start_vcn(&self) -> u64 {
        match self.body {
            Stored::Resident(_) => 0,
            Stored::NonResident { start_vcn, .. } => start_vcn,
        }
    }
}

/// Adds the `$DATA` attributes of `record` to `extents`; whether it holds a
/// `$REPARSE_POINT`.
fn extents_of(record: &MftRecord, extents: &mut Vec<Extent>) -> bool {
    let mut reparse = false;
    for (place, attribute) in record.attributes().map_while(Result::ok).enumerate() {
        reparse |= attribute.type_code == TYPE_REPARSE_POINT;
        if attribute.type_code != TYPE_DATA {
            continue;
        }
        let body = match attribute.body {
            Body::Resident { value } => Stored::Resident(value.to_vec()),
            Body::NonResident(stream) => Stored::NonResident {
                start_vcn: stream.start_vcn,
                end_vcn: stream.end_vcn,
                unit: stream.compression_unit,
                allocated: stream.allocated,
                data: stream.data,
                valid: stream.valid,
                run_list: stream.run_list.to_vec(),
            },
        };
        extents.push(Extent {
            record: record.number,
            place,
            id: attribute.id,
            name: attribute.name.to_vec(),
            flags: attribute.flags,
            body,
        });
    }
    reparse
}

/// The freed base record `record` is an extension of: one that has an
/// `$ATTRIBUTE_LIST` and was named with the sequence number it had before it
/// was freed (`ADR-0040` Decision C).
fn freed_base<R: EvidenceReader>(
    reader: &mut R,
    mft: &Mft,
    record: &MftRecord,
) -> Option<MftRecord> {
    let (number, sequence) = record.header.base?;
    if record.header.in_use() {
        return None;
    }
    let base = mft.read_record(reader, number).ok()?;
    let listed = base
        .attributes()
        .map_while(Result::ok)
        .any(|a| a.type_code == TYPE_ATTRIBUTE_LIST);
    let tied = !base.header.in_use()
        && base.header.base.is_none()
        && base.header.sequence == freed_sequence(sequence)
        && listed;
    tied.then_some(base)
}

/// The clusters of a compressed stream, a unit at a time and in order; `None`
/// is a hole.
fn units(runs: &[DataRun]) -> impl Iterator<Item = [Option<u64>; UNIT]> + '_ {
    let mut clusters = runs
        .iter()
        .flat_map(|run| (0..run.length).map(move |at| run.lcn.map(|lcn| lcn + at)));
    std::iter::from_fn(move || {
        let mut unit = [None; UNIT];
        unit[0] = clusters.next()?;
        for cluster in &mut unit[1..] {
            *cluster = clusters.next().flatten();
        }
        Some(unit)
    })
}

/// The clusters a unit holds, which NTFS puts first; `None` where one comes
/// after a hole.
fn held(unit: &[Option<u64>; UNIT]) -> Option<usize> {
    let held = unit.iter().take_while(|c| c.is_some()).count();
    unit[held..].iter().all(Option::is_none).then_some(held)
}

/// Makes the first `want` bytes of a unit in `out`, zeros after them, and
/// leaves in `raw` the cluster bytes read for them. `None` if the unit does
/// not decompress.
fn read_unit<R: EvidenceReader>(
    reader: &mut R,
    volume: Volume,
    unit: &[Option<u64>; UNIT],
    want: usize,
    raw: &mut Vec<u8>,
    out: &mut [u8],
) -> Result<Option<()>, Error> {
    raw.clear();
    out.fill(0);
    let Some(held) = held(unit) else {
        return Ok(None);
    };
    if want == 0 || held == 0 {
        return Ok(Some(()));
    }
    let cluster = out.len() / UNIT;
    // A unit stored as it is needs no cluster past the bytes wanted.
    let needed = if held == UNIT {
        want.div_ceil(cluster)
    } else {
        held
    };
    raw.resize(needed * cluster, 0);
    for (lcn, piece) in unit.iter().flatten().zip(raw.chunks_mut(cluster)) {
        reader.read_exact_at(volume.start + lcn * volume.cluster_bytes, piece)?;
    }
    if held == UNIT {
        raw.truncate(want);
        out[..want].copy_from_slice(raw);
        return Ok(Some(()));
    }
    Ok(decompress(raw, want, out))
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Verdict {
    Recover(Source),
    Refused(Refusal),
    NotAssessed(Unassessed),
}

/// What was decided for one stream of a deleted record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Decision {
    pub record: u64,
    pub sequence: u16,
    /// The attribute's id, or `None` for a record with an `$ATTRIBUTE_LIST`
    /// whose base record holds no stream.
    pub attribute: Option<u16>,
    /// The record that holds the stream's first extent, where not `record`.
    pub extension: Option<u64>,
    pub verdict: Verdict,
}

impl Decision {
    /// The name a recovered stream is written under. Integers only, so no
    /// byte of the evidence reaches the path.
    pub fn file_name(&self, partition: u16) -> String {
        // An attribute's number is unique only within its record.
        let extension = self
            .extension
            .map_or_else(String::new, |record| format!("-x{record}"));
        format!(
            "p{partition}-r{}-s{}{extension}-a{}.bin",
            self.record,
            self.sequence,
            self.attribute.unwrap_or(0)
        )
    }
}

/// Why a recovered stream could not be extracted. The digest is void; a
/// partial file was removed, or is named where it could not be.
#[derive(Debug)]
pub struct ExtractError {
    pub cause: Error,
    /// A partial file left behind, and why it remains.
    pub left: Option<(PathBuf, String)>,
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.cause)?;
        if let Some((path, why)) = &self.left {
            write!(f, "; partial file {} left: {why}", path.display())?;
        }
        Ok(())
    }
}

impl std::error::Error for ExtractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

/// Where the volume's clusters are.
#[derive(Clone, Copy)]
struct Volume {
    start: u64,
    cluster_bytes: u64,
    clusters: u64,
}

/// `$Bitmap`, read through its runs a piece at a time.
struct Bitmap {
    runs: Vec<DataRun>,
    /// Each piece kept, at its place, after its offset in `$Bitmap`;
    /// `u64::MAX` where none is.
    pieces: Vec<(u64, Vec<u8>)>,
    /// Bytes that may still be examined or read.
    left: u64,
}

impl Bitmap {
    fn open<R: EvidenceReader>(
        reader: &mut R,
        mft: &Mft,
        volume: Volume,
        limit: u64,
    ) -> Option<Self> {
        let record = mft.read_named(reader, BITMAP_RECORD, BITMAP_NAME).ok()?;
        if !record.header.in_use() || record.header.base.is_some() {
            return None;
        }
        let data = record
            .attributes()
            .map_while(Result::ok)
            .find(|a| a.type_code == TYPE_DATA && a.name.is_empty())?;
        let Body::NonResident(stream) = data.body else {
            return None;
        };
        if stream.start_vcn != 0 || data.is_compressed() || data.is_encrypted() {
            return None;
        }
        let runs = runs_of(&stream, volume).ok()?;
        // Short of one bit a cluster, a missing byte would read as free.
        let needed = volume.clusters.div_ceil(8);
        let held = runs
            .iter()
            .try_fold(0u64, |held, run| held.checked_add(run.length))?
            .checked_mul(volume.cluster_bytes)?;
        if stream.valid < needed || held < needed || runs.iter().any(|run| run.lcn.is_none()) {
            return None;
        }
        Some(Self {
            runs,
            pieces: vec![(u64::MAX, Vec::new()); PIECES],
            left: limit,
        })
    }

    /// Calls `free` with each stretch of free clusters among the `length` at
    /// `first`, which lie inside the volume.
    fn free<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        volume: Volume,
        first: u64,
        length: u64,
        free: &mut dyn FnMut(u64, u64),
    ) -> Result<(), Unassessed> {
        let end = first + length;
        let needed = volume.clusters.div_ceil(8);
        let mut cluster = first;
        let mut open = None;
        while cluster < end {
            let byte = cluster / 8;
            let start = byte - byte % PIECE as u64;
            let (at, piece) = &mut self.pieces[(start / PIECE as u64) as usize % PIECES];
            if *at != start {
                let size = usize::try_from(needed - start).map_or(PIECE, |n| n.min(PIECE));
                self.left = self
                    .left
                    .checked_sub(size as u64)
                    .ok_or(Unassessed::BitmapBound)?;
                *at = u64::MAX;
                piece.resize(size, 0);
                read_runs(
                    reader,
                    &self.runs,
                    volume.start,
                    volume.cluster_bytes,
                    start,
                    piece,
                )
                .map_err(|_| Unassessed::Bitmap)?;
                *at = start;
            }
            // Charged once for each byte, however many steps it takes.
            if cluster == first || cluster.is_multiple_of(8) {
                self.left = self.left.checked_sub(1).ok_or(Unassessed::BitmapBound)?;
            }
            let bits = piece[(byte - start) as usize];
            let next = ((byte + 1) * 8).min(end);
            // A byte all one way is taken whole.
            let step = if bits == 0 || bits == 0xFF {
                next - cluster
            } else {
                1
            };
            if bits >> (cluster % 8) & 1 == 0 {
                open.get_or_insert(cluster);
            } else if let Some(from) = open.take() {
                free(from, cluster - from);
            }
            cluster += step;
        }
        if let Some(from) = open {
            free(from, end - from);
        }
        Ok(())
    }
}

fn runs_of(stream: &NonResident<'_>, volume: Volume) -> Result<Vec<DataRun>, RunError> {
    decode_runs(
        stream.run_list,
        stream.start_vcn,
        stream.end_vcn,
        volume.clusters,
        MAX_MFT_RUNS,
    )
}

/// Two runs of `runs` that have clusters name one cluster.
fn overlaps(runs: &[DataRun]) -> bool {
    let mut spans: Vec<(u64, u64)> = runs
        .iter()
        .filter_map(|run| run.lcn.map(|lcn| (lcn, run.length)))
        .collect();
    spans.sort_unstable();
    spans.windows(2).any(|p| p[0].0 + p[0].1 > p[1].0)
}

/// The record's change time, from `$STANDARD_INFORMATION`; 0 is none.
fn change_time(record: &MftRecord) -> Option<u64> {
    let value = record
        .attributes()
        .map_while(Result::ok)
        .find_map(|a| match a.body {
            Body::Resident { value } if a.type_code == TYPE_STANDARD_INFORMATION => Some(value),
            _ => None,
        })?;
    (value.len() >= 24)
        .then(|| le_u64(value, 16))
        .filter(|&t| t != 0)
}

/// The claims of every record, as `decide` takes them.
#[derive(Default)]
struct Claims {
    /// The record and the attribute's place in it, of each claimant in order.
    owners: Vec<(u64, usize)>,
    by_time: Vec<Claimant>,
    /// Each claimant's log sequence number; 0 where it has none.
    lsn: Vec<u64>,
    runs: Vec<ClaimRun>,
}

const fn untimed() -> Claimant {
    Claimant {
        timed: false,
        created: None,
        modified: None,
    }
}

fn keyed(key: Option<u64>) -> Claimant {
    let key = key.map(Key::plain);
    Claimant {
        timed: true,
        created: key,
        modified: key,
    }
}

impl Claims {
    /// Each claimant's verdict: the change times' and then, among those that
    /// carry one, the log sequence numbers'. `None` is a rival never judged.
    ///
    /// The second pass reuses the first one's claimants and runs, so only one
    /// call of `decide` has its data alive.
    fn verdicts(self) -> (Vec<(u64, usize)>, Vec<Option<ConditionTwo>>) {
        let Self {
            owners,
            mut by_time,
            lsn,
            mut runs,
        } = self;
        let mut verdicts = decide(&by_time, &runs);

        // A timed claimant with no sequence number takes no part.
        let mut place = Vec::with_capacity(by_time.len());
        let mut kept = 0;
        for (at, lsn) in lsn.into_iter().enumerate() {
            let timed = by_time[at].timed;
            if timed && lsn == 0 {
                place.push(None);
                continue;
            }
            place.push(Some(kept as u32));
            by_time[kept] = if timed { keyed(Some(lsn)) } else { untimed() };
            kept += 1;
        }
        by_time.truncate(kept);
        runs.retain_mut(|run| match place[run.owner as usize] {
            Some(owner) => {
                run.owner = owner;
                true
            }
            None => false,
        });
        let by_lsn = decide(&by_time, &runs);
        for (verdict, place) in verdicts.iter_mut().zip(&place) {
            if *verdict == Some(ConditionTwo::Holds)
                && let Some(other) = place.and_then(|at| by_lsn[at as usize])
            {
                *verdict = Some(other);
            }
        }
        (owners, verdicts)
    }
}

/// What a volume's deleted streams are judged by.
pub struct Recovery {
    volume: Volume,
    bitmap: Option<Bitmap>,
    /// Why no claim can be relied on, where one cannot.
    cut: Option<Unassessed>,
    owners: Vec<(u64, usize)>,
    verdicts: Vec<Option<ConditionTwo>>,
    holes_left: u64,
    /// Records some claim of which may not have been read.
    unread: u64,
    /// The most runs the streams of one record may join: a hole is no claim,
    /// so the bound on claims does not count it.
    max_runs: usize,
    /// What is left of it for the record being decided.
    runs_left: usize,
}

impl Recovery {
    /// Reads `$Bitmap` and every record's claims, and maps the extension
    /// records on the way. The map is apart: the listing holds it while the
    /// visitor it calls decides.
    pub fn new<R: EvidenceReader>(
        reader: &mut R,
        mft: &Mft,
        boot: &NtfsBootSector,
        extent: VolumeExtent,
        limits: RecoveryLimits,
    ) -> (Self, Extensions) {
        let volume = Volume {
            // An extent whose start overflows could not have been opened.
            start: extent.start_byte().unwrap_or(u64::MAX),
            cluster_bytes: u64::from(boot.bytes_per_sector) * u64::from(boot.sectors_per_cluster),
            clusters: boot.cluster_count,
        };
        let numbered = u32::try_from(volume.clusters).is_ok();
        let bitmap = if numbered {
            Bitmap::open(reader, mft, volume, limits.bitmap_bytes)
        } else {
            None
        };
        let mut recovery = Self {
            volume,
            bitmap,
            cut: (!numbered).then_some(Unassessed::TooManyClusters),
            owners: Vec::new(),
            verdicts: Vec::new(),
            holes_left: limits.hole_bytes,
            unread: 0,
            max_runs: limits.claim_runs,
            runs_left: 0,
        };
        let mut extensions = Extensions {
            max: limits.extensions,
            ..Extensions::default()
        };
        if recovery.bitmap.is_some() {
            let mut claims = Claims::default();
            recovery.cut = recovery
                .collect(reader, mft, limits, &mut claims, &mut extensions)
                .err();
            if recovery.cut.is_none() {
                (recovery.owners, recovery.verdicts) = claims.verdicts();
            }
        }
        extensions.pairs.sort_unstable();
        extensions.whole = recovery.bitmap.is_some() && recovery.cut.is_none();
        (recovery, extensions)
    }

    /// Records some claim of which may not have been read.
    pub const fn unread(&self) -> u64 {
        self.unread
    }

    fn collect<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        mft: &Mft,
        limits: RecoveryLimits,
        claims: &mut Claims,
        extensions: &mut Extensions,
    ) -> Result<(), Unassessed> {
        let map = mft.summary();
        let count = map.record_count;
        for number in 0..count.min(limits.records).min(map.mapped_count) {
            let record = match mft.read_anywhere(reader, number) {
                Ok(record) => record,
                Err(
                    ReadRecordError::Unwritten { .. }
                    | ReadRecordError::Record(RecordError::Unused),
                ) => continue,
                Err(_) => {
                    self.unread += 1;
                    continue;
                }
            };
            // One that lies in another's place is no file, but its clusters are
            // still taken, unless it copies a record that claims them itself.
            let misplaced = record.misplaced();
            let copy = misplaced.is_some_and(|stated| {
                mft.read_record(reader, u64::from(stated))
                    .is_ok_and(|own| own.is_copy_of(&record))
            });
            let whole =
                copy || self.claim(reader, mft, &record, limits.claim_runs, claims, extensions)?;
            if misplaced.is_some() || !whole {
                self.unread += 1;
            }
        }
        if map.mapped_count < count {
            return Err(Unassessed::PartialMft);
        }
        if count > limits.records {
            return Err(Unassessed::ClaimBound);
        }
        Ok(())
    }

    /// Adds one record's claims. `false` if not every one could be read.
    fn claim<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        mft: &Mft,
        record: &MftRecord,
        limit: usize,
        claims: &mut Claims,
        extensions: &mut Extensions,
    ) -> Result<bool, Unassessed> {
        let volume = self.volume;
        let header = record.header;
        // A freed record's claims carry its own keys, those of an extension
        // record its freed base's; any other claim carries none.
        let base = freed_base(reader, mft, record);
        let keys = match &base {
            Some(base) => Some((change_time(base), base.header.lsn)),
            None if !header.in_use() && header.base.is_none() => {
                Some((change_time(record), header.lsn))
            }
            None => None,
        };
        // Every extension record, live or freed: the tie is judged where its
        // base is loaded. One whose attributes do not all walk is kept too,
        // so that what it may hold is not taken for absent.
        if let Some((number, _)) = header.base
            && record.attributes().any(|a| {
                a.map_or(true, |a| {
                    matches!(a.type_code, TYPE_FILE_NAME | TYPE_DATA | TYPE_REPARSE_POINT)
                })
            })
        {
            if extensions.pairs.len() >= limit {
                return Err(Unassessed::ClaimBound);
            }
            extensions.pairs.push((number, record.number));
        }
        // What a damaged record still names is claimed: a file that lost its
        // clusters to this one is not given this one's bytes.
        let (lists, mut whole) = record.run_lists();
        for list in lists {
            let mut runs = Vec::new();
            let decoded = decode_runs_into(
                &mut runs,
                list.bytes,
                list.start_vcn,
                list.end_vcn,
                volume.clusters,
                MAX_MFT_RUNS,
            )
            .is_ok();
            whole &= decoded;
            // A live file's clusters are in `$Bitmap`: what a damaged list of
            // its names among the free ones is more likely the damage.
            if !decoded && header.in_use() {
                continue;
            }
            let owner = claims.owners.len() as u32;
            let before = claims.runs.len();
            let mut add = |first: u64, length: u64| {
                // Inside the volume, whose clusters are numbered in 32 bits.
                if claims.runs.len() <= limit {
                    claims.runs.push(ClaimRun {
                        first: first as u32,
                        clusters: length as u32,
                        owner,
                    });
                }
            };
            for run in &runs {
                let Some(lcn) = run.lcn else {
                    continue;
                };
                if !header.in_use() {
                    add(lcn, run.length);
                } else if let Some(bitmap) = &mut self.bitmap {
                    // A live file's cluster that `$Bitmap` calls free.
                    bitmap.free(reader, volume, lcn, run.length, &mut add)?;
                }
            }
            if claims.runs.len() > limit {
                return Err(Unassessed::ClaimBound);
            }
            if claims.runs.len() == before {
                continue;
            }
            claims.owners.push((record.number, list.place));
            claims
                .by_time
                .push(keys.map_or_else(untimed, |(time, _)| keyed(time)));
            claims.lsn.push(keys.map_or(0, |(_, lsn)| lsn));
        }
        Ok(whole)
    }

    /// Decides every `$DATA` stream of `record`, a deleted base record.
    pub fn decide<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        mft: &Mft,
        record: &MftRecord,
        extensions: &Extensions,
    ) -> Vec<Decision> {
        let number = record.number;
        let listed = record
            .attributes()
            .map_while(Result::ok)
            .any(|a| a.type_code == TYPE_ATTRIBUTE_LIST);
        let decision = |attribute, extension, verdict| Decision {
            record: number,
            sequence: record.header.sequence,
            attribute,
            extension,
            verdict,
        };
        let mut extents = Vec::new();
        let mut reparse = extents_of(record, &mut extents);
        // One that no longer reads leaves its stream short.
        let too_many = !extensions.tied(reader, mft, record, &mut |extension| {
            if let Some(extension) = extension {
                reparse |= extents_of(&extension, &mut extents);
            }
        });
        // A listed record's streams are its names; any other's, its
        // attributes, one for one.
        let mut streams: Vec<Vec<Extent>> = if listed {
            let mut named = BTreeMap::<Vec<u8>, Vec<Extent>>::new();
            for extent in extents {
                named.entry(extent.name.clone()).or_default().push(extent);
            }
            named.into_values().collect()
        } else {
            extents.into_iter().map(|extent| vec![extent]).collect()
        };
        for stream in &mut streams {
            stream.sort_by_key(|e| (e.start_vcn(), e.record, e.place));
        }
        streams.sort_by_key(|s| (s[0].record != number, s[0].record, s[0].place));
        // For all of them together: their decisions are held at once.
        self.runs_left = self.max_runs;
        let mut decisions = Vec::new();
        for stream in &streams {
            let first = &stream[0];
            let verdict = if too_many {
                Verdict::NotAssessed(Unassessed::Extensions)
            } else {
                // A hole in it may then stand for content held elsewhere.
                let may_be_elsewhere = reparse && first.name.is_empty();
                self.judge(reader, listed, stream, may_be_elsewhere)
            };
            let extension = (first.record != number).then_some(first.record);
            decisions.push(decision(Some(first.id), extension, verdict));
        }
        if listed && decisions.is_empty() {
            let why = if too_many {
                Unassessed::Extensions
            } else {
                Unassessed::AttributeList
            };
            decisions.push(decision(None, None, Verdict::NotAssessed(why)));
        }
        decisions
    }

    /// Judges one stream from its extents, in order of their first clusters.
    fn judge<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        listed: bool,
        extents: &[Extent],
        may_be_elsewhere: bool,
    ) -> Verdict {
        use Verdict::{NotAssessed, Recover, Refused};
        if extents.iter().any(|e| e.flags & ATTRIBUTE_ENCRYPTED != 0) {
            return NotAssessed(Unassessed::Encrypted);
        }
        let first = &extents[0];
        let (unit, allocated, data, valid) = match first.body {
            // A resident value is stored plain whatever the flags say, and is
            // a whole stream.
            Stored::Resident(ref value) if extents.len() == 1 => {
                return Recover(Source::Resident(value.clone()));
            }
            Stored::Resident(_) => return Refused(Refusal::MissingExtent),
            Stored::NonResident {
                unit,
                allocated,
                data,
                valid,
                ..
            } => (unit, allocated, data, valid),
        };
        let volume = self.volume;
        let compressed = first.flags & ATTRIBUTE_COMPRESSED != 0;
        // Method 1, LZNT1, in units of 2 to the 4th clusters: the only form
        // read.
        if compressed
            && (first.flags & ATTRIBUTE_COMPRESSED != 1 || unit != 4 || volume.cluster_bytes > 4096)
        {
            return NotAssessed(Unassessed::Compressed);
        }
        if !listed && first.start_vcn() != 0 {
            return NotAssessed(Unassessed::LaterExtent);
        }
        // Before the extents are counted: without the claims the extension
        // records are not all known.
        if let Some(why) = self.cut {
            return NotAssessed(why);
        }
        let Some(bitmap) = &mut self.bitmap else {
            return NotAssessed(Unassessed::Bitmap);
        };
        let mut runs = Vec::new();
        let mut next = 0u64;
        for extent in extents {
            let Stored::NonResident {
                start_vcn,
                end_vcn,
                ref run_list,
                ..
            } = extent.body
            else {
                return Refused(Refusal::MissingExtent);
            };
            if listed && start_vcn != next {
                return Refused(Refusal::MissingExtent);
            }
            next = end_vcn.wrapping_add(1);
            match decode_runs(run_list, start_vcn, end_vcn, volume.clusters, MAX_MFT_RUNS) {
                Ok(decoded) => {
                    let Some(left) = self.runs_left.checked_sub(decoded.len()) else {
                        return NotAssessed(Unassessed::ClaimBound);
                    };
                    self.runs_left = left;
                    runs.extend(decoded);
                }
                Err(e) => return Refused(Refusal::RunList(e)),
            }
        }
        if listed && next.checked_mul(volume.cluster_bytes) != Some(allocated) {
            return Refused(Refusal::MissingExtent);
        }
        let clusters = runs
            .iter()
            .fold(0u64, |sum, run| sum.saturating_add(run.length));
        let held_bytes = clusters.saturating_mul(volume.cluster_bytes);
        if held_bytes < data {
            return Refused(Refusal::ShortRuns {
                held: held_bytes,
                data,
            });
        }
        if overlaps(&runs) {
            return Refused(Refusal::SelfOverlap);
        }

        let (mut of, mut free) = (0u64, 0u64);
        // The bytes of the data that are read from a cluster.
        let mut read = 0u64;
        for run in &runs {
            let Some(lcn) = run.lcn else {
                continue;
            };
            of += run.length;
            if let Err(why) = bitmap.free(reader, volume, lcn, run.length, &mut |_, n| free += n) {
                return NotAssessed(why);
            }
            let from = run.vcn.saturating_mul(volume.cluster_bytes);
            let to = from.saturating_add(run.length.saturating_mul(volume.cluster_bytes));
            read += to.min(valid).saturating_sub(from);
        }
        if free < of {
            return Refused(Refusal::InUse {
                used: of - free,
                of,
            });
        }
        for extent in extents {
            if let Ok(at) = self.owners.binary_search(&(extent.record, extent.place))
                && let Some(verdict) = self.verdicts[at]
                && verdict != ConditionTwo::Holds
            {
                return Refused(Refusal::Claimed(verdict));
            }
        }
        if may_be_elsewhere && data > read {
            return NotAssessed(Unassessed::HeldElsewhere);
        }
        // Charged here, so a run with and without content read agree. For a
        // compressed stream this is also what decompression adds.
        let Some(left) = self.holes_left.checked_sub(data - read) else {
            return NotAssessed(Unassessed::HoleBound);
        };
        // After the charge, which bounds how many units there can be.
        if compressed {
            let unit_bytes = UNIT as u64 * volume.cluster_bytes;
            let written = usize::try_from(valid.div_ceil(unit_bytes)).unwrap_or(usize::MAX);
            if let Some(n) = units(&runs).take(written).position(|u| held(&u).is_none()) {
                return Refused(Refusal::Unit { unit: n as u64 });
            }
        }
        self.holes_left = left;
        Recover(Source::Runs {
            runs,
            data,
            valid,
            compressed,
        })
    }

    /// The one pass over a recovered stream's content before any file is
    /// opened: why it is refused after all, if it is.
    pub fn content_refusal<R: EvidenceReader>(
        &self,
        reader: &mut R,
        source: &Source,
    ) -> Result<Option<Refusal>, Error> {
        let Source::Runs {
            runs,
            valid,
            compressed: true,
            ..
        } = source
        else {
            let zeros = self.zeros_only(reader, source)?;
            return Ok(zeros.then_some(Refusal::ZerosOnly));
        };
        let unit_bytes = UNIT * self.volume.cluster_bytes as usize;
        let (mut raw, mut out) = (Vec::new(), vec![0u8; unit_bytes]);
        let (mut read, mut nonzero, mut failed) = (false, false, None);
        let mut left = *valid;
        for (unit, clusters) in (0u64..).zip(units(runs)) {
            // Both reasons known, or nothing more that was written.
            if left == 0 || (nonzero && failed.is_some()) {
                break;
            }
            let want = usize::try_from(left).map_or(unit_bytes, |n| n.min(unit_bytes));
            left -= want as u64;
            let done = read_unit(reader, self.volume, &clusters, want, &mut raw, &mut out)?;
            read |= !raw.is_empty();
            nonzero |= raw.iter().any(|&byte| byte != 0);
            if done.is_none() {
                failed = failed.or(Some(unit));
            }
        }
        Ok(if read && !nonzero {
            Some(Refusal::ZerosOnly)
        } else {
            failed.map(|unit| Refusal::Unit { unit })
        })
    }

    /// Whether clusters were read for `source` and every byte of them up to the
    /// valid length is zero. Stops at the first byte that is not, and reads
    /// nothing for a resident value, a hole or what was never written: those
    /// zeros are the file's own.
    fn zeros_only<R: EvidenceReader>(
        &self,
        reader: &mut R,
        source: &Source,
    ) -> Result<bool, Error> {
        let Source::Runs { runs, valid, .. } = source else {
            return Ok(false);
        };
        let mut buffer = vec![0u8; PIECE];
        let mut start = 0u64;
        let mut read = false;
        for run in runs {
            let length = run.length.saturating_mul(self.volume.cluster_bytes);
            let written = length.min(valid.saturating_sub(start));
            start = start.saturating_add(length);
            let Some(lcn) = run.lcn else { continue };
            let mut done = 0u64;
            while done < written {
                let size = usize::try_from(written - done).map_or(PIECE, |n| n.min(PIECE));
                let piece = &mut buffer[..size];
                let at = self.volume.start + lcn * self.volume.cluster_bytes + done;
                reader.read_exact_at(at, piece)?;
                if piece.iter().any(|&byte| byte != 0) {
                    return Ok(false);
                }
                read = true;
                done += size as u64;
            }
        }
        Ok(read)
    }

    /// Reads a recovered stream, hashes it and, where `path` is given, writes
    /// it: exactly the data size, zeros for a hole and past the valid length.
    pub fn extract<R: EvidenceReader>(
        &self,
        reader: &mut R,
        source: &Source,
        path: Option<PathBuf>,
    ) -> Result<Extraction, ExtractError> {
        let mut writer = ArtifactWriter::begin(path);
        match self.content(reader, source, &mut writer) {
            Ok(()) => Ok(writer.finish(0)),
            Err(cause) => Err(ExtractError {
                cause,
                left: writer
                    .abort()
                    .map(|Leftover { path, removal }| (path, removal)),
            }),
        }
    }

    fn content<R: EvidenceReader>(
        &self,
        reader: &mut R,
        source: &Source,
        writer: &mut ArtifactWriter,
    ) -> Result<(), Error> {
        let (runs, data, valid) = match source {
            Source::Resident(value) => {
                writer.push(value);
                return Ok(());
            }
            Source::Runs {
                runs,
                data,
                valid,
                compressed,
            } => {
                if *compressed {
                    return self.unpack(reader, runs, *data, *valid, writer);
                }
                (runs, *data, *valid)
            }
        };
        let mut buffer = vec![0u8; PIECE];
        let mut position = 0u64;
        // The runs are in order from cluster 0, inside the volume, and hold
        // at least `data` bytes: `judge` checked each.
        for run in runs {
            let start = position;
            let end = data
                .min(start.saturating_add(run.length.saturating_mul(self.volume.cluster_bytes)));
            while position < end {
                let stored = run.lcn.filter(|_| position < valid);
                let until = if stored.is_some() {
                    end.min(valid)
                } else {
                    end
                };
                let size = usize::try_from(until - position).map_or(PIECE, |n| n.min(PIECE));
                let piece = &mut buffer[..size];
                match stored {
                    Some(lcn) => reader.read_exact_at(
                        self.volume.start + lcn * self.volume.cluster_bytes + (position - start),
                        piece,
                    )?,
                    None => piece.fill(0),
                }
                writer.push(piece);
                position += size as u64;
            }
        }
        Ok(())
    }

    /// The content of a compressed stream, unit by unit.
    fn unpack<R: EvidenceReader>(
        &self,
        reader: &mut R,
        runs: &[DataRun],
        data: u64,
        valid: u64,
        writer: &mut ArtifactWriter,
    ) -> Result<(), Error> {
        let unit_bytes = UNIT * self.volume.cluster_bytes as usize;
        let (mut raw, mut out) = (Vec::new(), vec![0u8; unit_bytes]);
        let mut position = 0u64;
        for (unit, clusters) in (0u64..).zip(units(runs)) {
            if position >= data {
                break;
            }
            let written = valid.saturating_sub(position);
            let want = usize::try_from(written).map_or(unit_bytes, |n| n.min(unit_bytes));
            read_unit(reader, self.volume, &clusters, want, &mut raw, &mut out)?
                .ok_or(Error::Undecodable { unit })?;
            let size = usize::try_from(data - position).map_or(unit_bytes, |n| n.min(unit_bytes));
            writer.push(&out[..size]);
            position += size as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evidence::tests::MemoryImage;
    use crate::hash::Sha256Hasher;
    use crate::ntfs_list::{Item, ListLimits, list as list_files};
    use crate::ntfs_mft::MftLimits;
    use crate::ntfs_mft::tests::{CLUSTER, RECORD, boot, data, entry, extent, image, mft_record};
    use crate::ntfs_record::tests::{non_resident_attribute, record, resident};
    use crate::ntfs_record::{FLAG_DIRECTORY, FLAG_IN_USE};
    use crate::ntfs_runs::tests::{list, run};

    const RECORDS: u64 = 32;
    const CLUSTERS: u64 = 4096;
    const BITMAP_AT: u64 = 20;

    pub(crate) const FREED: u16 = 0;

    pub(crate) fn test_boot() -> NtfsBootSector {
        NtfsBootSector {
            cluster_count: CLUSTERS,
            ..boot(8, RECORD as u32, 4)
        }
    }

    /// `$STANDARD_INFORMATION` with the record's change time.
    pub(crate) fn changed(time: u64) -> Vec<u8> {
        let mut value = [0u8; 48];
        value[16..24].copy_from_slice(&time.to_le_bytes());
        resident(TYPE_STANDARD_INFORMATION, 0, &[], &value)
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A non-resident `$DATA` of `runs` (length, start cluster or a hole).
    pub(crate) fn extents(
        name: &str,
        runs: &[(u64, Option<u64>)],
        size: u64,
        valid: u64,
    ) -> Vec<u8> {
        let clusters: u64 = runs.iter().map(|r| r.0).sum();
        let mut before = 0i64;
        let encoded: Vec<Vec<u8>> = runs
            .iter()
            .map(|&(length, lcn)| {
                let delta = lcn.map(|lcn| {
                    let delta = lcn as i64 - before;
                    before = lcn as i64;
                    delta
                });
                run(length, delta)
            })
            .collect();
        non_resident_attribute(
            TYPE_DATA,
            &utf16(name),
            (0, clusters - 1),
            (clusters * CLUSTER, size, valid),
            &list(&encoded),
        )
    }

    /// One whole cluster at `lcn`.
    pub(crate) fn one(lcn: u64) -> Vec<u8> {
        extents("", &[(1, Some(lcn))], CLUSTER, CLUSTER)
    }

    fn flagged(mut attribute: Vec<u8>, flags: u16) -> Vec<u8> {
        attribute[0x0C..0x0E].copy_from_slice(&flags.to_le_bytes());
        attribute
    }

    /// A compressed header is 0x48 bytes: a name, then dropped, leaves the
    /// run list past it.
    fn unnamed_compressed(lcn: u64) -> Vec<u8> {
        let mut attribute = extents("c", &[(1, Some(lcn))], CLUSTER, CLUSTER);
        attribute[9] = 0;
        flagged(attribute, 0x0001)
    }

    fn with_lsn(mut record: Vec<u8>, lsn: u64) -> Vec<u8> {
        record[8..16].copy_from_slice(&lsn.to_le_bytes());
        record
    }

    pub(crate) fn rec(flags: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        record(RECORD, flags, attributes)
    }

    /// A volume of 4096 clusters: `$MFT`, `$Bitmap` calling `used` in use,
    /// and `records` at their numbers.
    pub(crate) fn volume(records: &[(u64, Vec<u8>)], used: &[u64]) -> MemoryImage {
        let mut mft = mft_record(data(RECORDS / 4, RECORDS));
        mft.resize(RECORDS as usize * RECORD, 0);
        let bitmap = rec(
            FLAG_IN_USE,
            &[extents("", &[(1, Some(BITMAP_AT))], 512, 512)],
        );
        let root = rec(FLAG_IN_USE | FLAG_DIRECTORY, &[]);
        let system = [(5, root), (6, bitmap)];
        for (number, bytes) in system.iter().chain(records) {
            let at = *number as usize * RECORD;
            mft[at..at + RECORD].copy_from_slice(bytes);
        }
        let mut bits = [0u8; 512];
        for &cluster in used {
            bits[cluster as usize / 8] |= 1 << (cluster % 8);
        }
        image(&[(4, &mft), (BITMAP_AT, &bits)])
    }

    pub(crate) fn open(image: &mut MemoryImage) -> Mft {
        Mft::open(image, &test_boot(), extent(), MftLimits::default()).unwrap()
    }

    fn limits() -> RecoveryLimits {
        RecoveryLimits::new(1 << 20)
    }

    fn recovery(image: &mut MemoryImage, limits: RecoveryLimits) -> (Recovery, Mft, Extensions) {
        let mft = open(image);
        let (recovery, extensions) = Recovery::new(image, &mft, &test_boot(), extent(), limits);
        (recovery, mft, extensions)
    }

    /// The verdicts for record `number`'s streams.
    fn judged(image: &mut MemoryImage, number: u64, limits: RecoveryLimits) -> Vec<Verdict> {
        let (mut recovery, mft, extensions) = recovery(image, limits);
        let record = mft.read_record(image, number).unwrap();
        recovery
            .decide(image, &mft, &record, &extensions)
            .into_iter()
            .map(|d| d.verdict)
            .collect()
    }

    /// The verdict for the one stream of record `number`.
    fn verdict(image: &mut MemoryImage, number: u64) -> Verdict {
        judged(image, number, limits()).remove(0)
    }

    fn recovered(verdict: &Verdict) -> bool {
        matches!(verdict, Verdict::Recover(_))
    }

    const fn claimed(how: ConditionTwo) -> Verdict {
        Verdict::Refused(Refusal::Claimed(how))
    }

    fn assert_extracts(image: &mut MemoryImage, number: u64, expected: &[u8]) {
        let Verdict::Recover(source) = verdict(image, number) else {
            panic!("record {number} is not recovered");
        };
        let (recovery, ..) = recovery(image, limits());
        let extraction = recovery.extract(image, &source, None).unwrap();
        let mut hasher = Sha256Hasher::new();
        hasher.update(expected);
        assert_eq!(extraction.digest, hasher.finish().digest);
        assert_eq!(extraction.bytes_hashed, expected.len() as u64);
    }

    #[test]
    fn a_resident_value_is_recovered_even_empty() {
        let records = [
            (8, rec(FREED, &[resident(TYPE_DATA, 2, &[], b"inside")])),
            (9, rec(FREED, &[resident(TYPE_DATA, 2, &[], b"")])),
        ];
        let mut image = volume(&records, &[]);
        assert_extracts(&mut image, 8, b"inside");
        assert_extracts(&mut image, 9, b"");
    }

    #[test]
    fn fragments_holes_and_the_valid_length_give_exactly_the_data_size() {
        // Two clusters, a hole, one cluster; valid ends inside the last.
        let size = 3 * CLUSTER + 100;
        let valid = 3 * CLUSTER + 10;
        let attribute = extents(
            "",
            &[(1, Some(200)), (1, Some(100)), (1, None), (1, Some(300))],
            size,
            valid,
        );
        let mut image = volume(&[(8, rec(FREED, &[attribute]))], &[]);
        let mut expected = Vec::new();
        for (lcn, byte) in [(200u64, 1u8), (100, 2), (300, 3)] {
            image.write(
                extent().start_byte().unwrap() + lcn * CLUSTER,
                &[byte; 4096],
            );
        }
        expected.extend([1; 4096]);
        expected.extend([2; 4096]);
        expected.extend([0; 4096]);
        expected.extend([3; 10]);
        expected.extend([0; 90]);
        assert_extracts(&mut image, 8, &expected);
    }

    #[test]
    fn only_zeros_read_from_clusters_are_not_a_files_content() {
        let two = [(1, Some(200)), (1, None), (1, Some(300))];
        let size = 3 * CLUSTER;
        let zeros_only = |attribute: Vec<u8>, content: &[(u64, u8)]| {
            let mut image = volume(&[(8, rec(FREED, &[attribute]))], &[]);
            for &(at, byte) in content {
                image.write(extent().start_byte().unwrap() + at, &[byte]);
            }
            let Verdict::Recover(source) = verdict(&mut image, 8) else {
                panic!("not recovered");
            };
            let (recovery, ..) = recovery(&mut image, limits());
            recovery.zeros_only(&mut image, &source).unwrap()
        };
        let last = 300 * CLUSTER + CLUSTER - 1;
        assert!(zeros_only(extents("", &two, size, size), &[]));
        assert!(!zeros_only(extents("", &two, size, size), &[(last, 1)]));
        assert!(!zeros_only(
            extents("", &two, size, size),
            &[(200 * CLUSTER, 1)]
        ));
        // Past the valid length nothing was written: that byte is older.
        assert!(zeros_only(extents("", &two, size, size - 1), &[(last, 1)]));
        // Zeros the file states itself.
        assert!(!zeros_only(extents("", &two, size, 0), &[]));
        assert!(!zeros_only(extents("", &[(3, None)], size, size), &[]));
        assert!(!zeros_only(resident(TYPE_DATA, 2, &[], &[0; 9]), &[]));
    }

    #[test]
    fn a_cluster_in_use_refuses() {
        let attribute = extents("", &[(9, Some(100))], 9 * CLUSTER, 9 * CLUSTER);
        let mut image = volume(&[(8, rec(FREED, &[attribute]))], &[101, 108]);
        assert_eq!(
            verdict(&mut image, 8),
            Verdict::Refused(Refusal::InUse { used: 2, of: 9 })
        );
    }

    /// Two freed records on cluster 100, with these times and sequence
    /// numbers: each one's verdict.
    fn rivals(a: (u64, u64), b: (u64, u64)) -> (Verdict, Verdict) {
        let freed = |(time, lsn)| with_lsn(rec(FREED, &[changed(time), one(100)]), lsn);
        let mut image = volume(&[(8, freed(a)), (9, freed(b))], &[]);
        (verdict(&mut image, 8), verdict(&mut image, 9))
    }

    #[test]
    fn the_later_changed_record_holds_a_shared_cluster() {
        let (a, b) = rivals((20, 0), (10, 0));
        assert!(recovered(&a), "{a:?}");
        assert_eq!(b, claimed(ConditionTwo::Later));

        let (a, b) = rivals((20, 0), (20, 0));
        assert_eq!(a, claimed(ConditionTwo::SameTime));
        assert_eq!(b, claimed(ConditionTwo::SameTime));

        // A time of 0 is none.
        let (a, b) = rivals((20, 0), (0, 0));
        assert_eq!(a, claimed(ConditionTwo::Unordered));
        assert_eq!(b, claimed(ConditionTwo::Unordered));
    }

    #[test]
    fn the_sequence_number_must_agree_where_both_records_carry_one() {
        // The later time has the smaller number: neither is given it.
        let (a, b) = rivals((20, 5), (10, 9));
        assert_eq!(a, claimed(ConditionTwo::Later));
        assert_eq!(b, claimed(ConditionTwo::Later));

        let (a, b) = rivals((20, 9), (10, 5));
        assert!(recovered(&a), "{a:?}");
        assert_eq!(b, claimed(ConditionTwo::Later));

        // One side has none: the time decides alone.
        let (a, b) = rivals((20, 5), (10, 0));
        assert!(recovered(&a), "{a:?}");
        assert_eq!(b, claimed(ConditionTwo::Later));
    }

    #[test]
    fn a_rival_with_no_time_refuses() {
        let victim = (8, rec(FREED, &[changed(20), one(100)]));
        // A freed extension record: its base reference is not zero.
        let mut extension = rec(FREED, &[changed(10), one(100)]);
        extension[0x20..0x28].copy_from_slice(&9u64.to_le_bytes());
        let live = rec(FLAG_IN_USE, &[changed(10), one(100)]);
        for rival in [extension, live] {
            let mut image = volume(&[victim.clone(), (9, rival)], &[]);
            assert_eq!(verdict(&mut image, 8), claimed(ConditionTwo::Unordered));
        }
    }

    #[test]
    fn each_stream_claims_its_own_clusters() {
        // The unnamed data is the later claim on 100; the named stream on
        // 101 is the earlier one.
        let stream = extents("s", &[(1, Some(101))], CLUSTER, CLUSTER);
        let records = [
            (8, rec(FREED, &[changed(20), one(100), stream])),
            (9, rec(FREED, &[changed(30), one(101)])),
        ];
        let mut image = volume(&records, &[]);
        let verdicts = judged(&mut image, 8, limits());
        assert!(recovered(&verdicts[0]), "{verdicts:?}");
        assert_eq!(verdicts[1], claimed(ConditionTwo::Later));

        // Two attributes of one record on one cluster refuse both.
        let both = extents("s", &[(1, Some(100))], CLUSTER, CLUSTER);
        let mut image = volume(&[(8, rec(FREED, &[changed(20), one(100), both]))], &[]);
        assert_eq!(
            judged(&mut image, 8, limits()),
            [
                claimed(ConditionTwo::SameTime),
                claimed(ConditionTwo::SameTime)
            ]
        );
    }

    #[test]
    fn a_run_list_that_does_not_hold_the_data_refuses() {
        let cases = [
            (
                extents("", &[(2, Some(100)), (1, Some(101))], CLUSTER, CLUSTER),
                Verdict::Refused(Refusal::SelfOverlap),
            ),
            (
                non_resident_attribute(
                    TYPE_DATA,
                    &[],
                    (0, 0),
                    (2 * CLUSTER, 2 * CLUSTER, 0),
                    &list(&[run(1, Some(100))]),
                ),
                Verdict::Refused(Refusal::ShortRuns {
                    held: CLUSTER,
                    data: 2 * CLUSTER,
                }),
            ),
            (
                non_resident_attribute(
                    TYPE_DATA,
                    &[],
                    (1, 1),
                    (CLUSTER, CLUSTER, CLUSTER),
                    &list(&[run(1, Some(100))]),
                ),
                Verdict::NotAssessed(Unassessed::LaterExtent),
            ),
        ];
        for (attribute, expected) in cases {
            let mut image = volume(&[(8, rec(FREED, &[attribute]))], &[]);
            assert_eq!(verdict(&mut image, 8), expected);
        }

        // A run past the volume, which also may have hidden a rival.
        let attribute = one(CLUSTERS + 5);
        let mut image = volume(&[(8, rec(FREED, &[attribute]))], &[]);
        assert!(matches!(
            verdict(&mut image, 8),
            Verdict::Refused(Refusal::RunList(_))
        ));
        assert_eq!(recovery(&mut image, limits()).0.unread(), 1);
    }

    #[test]
    fn what_a_damaged_run_list_still_names_is_claimed() {
        // The later file's list holds a cluster more than its attribute says,
        // or a second run past the volume.
        let mut longer = extents("", &[(1, Some(100)), (1, Some(200))], CLUSTER, CLUSTER);
        let mut past = one(100);
        longer[0x18..0x20].copy_from_slice(&0u64.to_le_bytes());
        let run_at = usize::from(u16::from_le_bytes([past[0x20], past[0x21]]));
        let end = list(&[run(1, Some(100)), run(1, Some(CLUSTERS as i64))]);
        past.truncate(run_at);
        past.extend(&end);
        past.resize(past.len().next_multiple_of(8), 0);
        let length = past.len() as u32;
        past[4..8].copy_from_slice(&length.to_le_bytes());
        for damaged in [longer, past] {
            let mut image = later(vec![changed(20), damaged]);
            assert_eq!(verdict(&mut image, 8), claimed(ConditionTwo::Later));
            assert!(matches!(
                verdict(&mut image, 9),
                Verdict::Refused(Refusal::RunList(_))
            ));
            assert_eq!(recovery(&mut image, limits()).0.unread(), 1);
        }
    }

    #[test]
    fn a_damaged_run_list_of_a_live_file_claims_nothing() {
        let sound = extents("", &[(1, Some(100)), (1, Some(200))], 1024, 1024);
        let mut damaged = sound.clone();
        damaged[0x18..0x20].copy_from_slice(&0u64.to_le_bytes());
        for (list, recovered) in [(sound, false), (damaged, true)] {
            let records = [
                (8, rec(FREED, &[changed(10), one(100)])),
                (9, rec(FLAG_IN_USE, &[changed(20), list])),
            ];
            let mut image = volume(&records, &[]);
            let verdict = verdict(&mut image, 8);
            assert_eq!(matches!(verdict, Verdict::Recover { .. }), recovered);
            let unread = recovery(&mut image, limits()).0.unread();
            assert_eq!(unread, u64::from(recovered));
        }
    }

    /// An older freed file on cluster 100, and a later one of `attributes`.
    fn later(attributes: Vec<Vec<u8>>) -> MemoryImage {
        let records = [
            (8, rec(FREED, &[changed(10), one(100)])),
            (9, rec(FREED, &attributes)),
        ];
        volume(&records, &[])
    }

    #[test]
    fn a_damaged_attribute_hides_no_claim() {
        let edited = |mut a: Vec<u8>, at: usize, byte: u8| {
            a[at] = byte;
            a
        };
        let security = resident(0x50, 1, &[], &[1; 8]);
        let cases = [
            // One before it: its value inside its header, its type later.
            vec![changed(20), edited(security.clone(), 0x14, 0x10), one(100)],
            vec![changed(20), edited(security.clone(), 0, 0xD0), one(100)],
            // Its type overwritten by the end marker's.
            vec![changed(20), [&[0xFF; 4], &security[4..]].concat(), one(100)],
            // Its own: the flag, a name, the valid length past the data's.
            vec![changed(20), edited(one(100), 8, 0)],
            vec![changed(20), edited(one(100), 9, 200)],
            vec![changed(20), edited(one(100), 0x3F, 0x40)],
            // A folder's index, its flag lost.
            vec![changed(20), edited(edited(one(100), 0, 0xA0), 8, 0)],
        ];
        for (case, attributes) in cases.into_iter().enumerate() {
            let mut image = later(attributes);
            assert_eq!(
                verdict(&mut image, 8),
                claimed(ConditionTwo::Later),
                "{case}"
            );
        }
    }

    #[test]
    fn a_damaged_resident_value_is_not_read_as_a_run_list() {
        // At 0x20, where a run list's offset would be, the value has one that
        // leads to a run on cluster 100.
        let mut value = [0; 0x40];
        value[0x08] = 0x48;
        value[0x30..0x33].copy_from_slice(&[0x11, 1, 100]);
        let mut damaged = resident(0x50, 1, &[], &value);
        damaged[0x14] = 0x10;
        let mut past = damaged.clone();
        past[0x15] = 1;
        for (damaged, unread) in [(damaged, 0), (past, 1)] {
            let mut image = later(vec![changed(20), damaged]);
            assert!(matches!(verdict(&mut image, 8), Verdict::Recover { .. }));
            assert_eq!(recovery(&mut image, limits()).0.unread(), unread);
        }
    }

    #[test]
    fn a_record_in_another_place_claims_unless_its_own_is_there() {
        let stating = |mut record: Vec<u8>, number: u8| {
            record[0x2C] = number;
            record
        };
        let old = stating(rec(FREED, &[changed(10), one(100)]), 8);
        let new = stating(rec(FREED, &[changed(20), one(100)]), 12);
        // Its own place holds nothing: nothing else tells of the later file.
        let mut image = volume(&[(8, old.clone()), (9, new)], &[]);
        assert_eq!(verdict(&mut image, 8), claimed(ConditionTwo::Later));
        assert_eq!(recovery(&mut image, limits()).0.unread(), 1);
        // Its own place holds another record.
        let other = stating(rec(FREED, &[changed(20), one(100)]), 8);
        let mut image = volume(&[(8, old.clone()), (9, other)], &[]);
        assert_eq!(verdict(&mut image, 8), claimed(ConditionTwo::Later));
        // A copy is no rival to the record it copies.
        let mut image = volume(&[(8, old.clone()), (9, old)], &[]);
        assert!(matches!(verdict(&mut image, 8), Verdict::Recover { .. }));
        assert_eq!(recovery(&mut image, limits()).0.unread(), 1);
    }

    #[test]
    fn a_change_time_that_cannot_be_read_orders_nothing() {
        let mut time = changed(5);
        time[0x14] = 0x10;
        let mut image = later(vec![time, one(100)]);
        assert_eq!(verdict(&mut image, 8), claimed(ConditionTwo::Unordered));
    }

    #[test]
    fn a_bitmap_record_that_states_another_number_is_used_only_by_its_name() {
        for (name, used) in [(BITMAP_NAME, true), (&b"$\0B\0a\0d\0C\0l\0u\0"[..], false)] {
            let value = [&[0; 66][..], name].concat();
            let run = extents("", &[(1, Some(BITMAP_AT))], 512, 512);
            let mut bitmap = rec(FLAG_IN_USE, &[resident(0x30, 1, &[], &value), run]);
            bitmap[0x2C] = 9;
            let old = rec(FREED, &[changed(10), one(100)]);
            let mut image = volume(&[(6, bitmap), (8, old)], &[]);
            let verdict = verdict(&mut image, 8);
            assert_eq!(matches!(verdict, Verdict::Recover { .. }), used);
        }
    }

    #[test]
    fn a_damaged_attribute_of_the_bitmap_does_not_cost_the_volume() {
        let mut time = changed(1);
        time[0x14] = 0x10;
        let run = extents("", &[(1, Some(BITMAP_AT))], 512, 512);
        let records = [
            (6, rec(FLAG_IN_USE, &[time, run])),
            (8, rec(FREED, &[changed(10), one(100)])),
        ];
        let mut image = volume(&records, &[]);
        assert!(matches!(verdict(&mut image, 8), Verdict::Recover { .. }));
    }

    #[test]
    fn a_record_that_cannot_be_read_is_counted() {
        let mut torn = rec(FREED, &[one(100)]);
        torn[510] ^= 1;
        let mut misplaced = rec(FREED, &[one(100)]);
        misplaced[0x2C] = 9;
        let mut unaligned = one(100);
        unaligned[4] = 4;
        let cut = rec(FREED, &[unaligned]);
        for damaged in [torn, misplaced, cut] {
            let mut image = volume(&[(8, damaged)], &[]);
            assert_eq!(recovery(&mut image, limits()).0.unread(), 1);
        }
    }

    #[test]
    fn what_is_not_read_as_stored_is_not_assessed() {
        let plain = resident(TYPE_DATA, 2, &[], b"inside");
        let listing = resident(TYPE_ATTRIBUTE_LIST, 1, &[], &[0; 8]);
        let cases = [
            (vec![unnamed_compressed(100)], Unassessed::Compressed),
            (vec![flagged(one(100), 0x4000)], Unassessed::Encrypted),
            (vec![flagged(plain.clone(), 0x4000)], Unassessed::Encrypted),
            // No stream in the base record: still one that is not assessed.
            (vec![listing], Unassessed::AttributeList),
        ];
        for (attributes, why) in cases {
            let mut image = volume(&[(8, rec(FREED, &attributes))], &[]);
            assert_eq!(judged(&mut image, 8, limits()), [Verdict::NotAssessed(why)]);
        }

        // A resident value is stored plain whatever the flag says.
        let mut image = volume(&[(8, rec(FREED, &[flagged(plain, 0x0001)]))], &[]);
        assert!(recovered(&verdict(&mut image, 8)));
    }

    #[test]
    fn without_a_bitmap_only_resident_values_are_decided() {
        let records = [
            (8, rec(FREED, &[one(100)])),
            (9, rec(FREED, &[resident(TYPE_DATA, 2, &[], b"inside")])),
        ];
        let unusable = [
            rec(FREED, &[extents("", &[(1, Some(BITMAP_AT))], 512, 512)]),
            // A valid length short of one bit a cluster.
            rec(
                FLAG_IN_USE,
                &[extents("", &[(1, Some(BITMAP_AT))], 512, 511)],
            ),
            rec(FLAG_IN_USE, &[extents("", &[(1, None)], 512, 512)]),
            rec(FLAG_IN_USE, &[resident(TYPE_DATA, 0, &[], &[0; 512])]),
            // Compressed, encrypted, a later extent, an extension record.
            rec(FLAG_IN_USE, &[unnamed_compressed(BITMAP_AT)]),
            rec(FLAG_IN_USE, &[flagged(one(BITMAP_AT), 0x4000)]),
            rec(
                FLAG_IN_USE,
                &[non_resident_attribute(
                    TYPE_DATA,
                    &[],
                    (1, 1),
                    (CLUSTER, 512, 512),
                    &list(&[run(1, Some(BITMAP_AT as i64))]),
                )],
            ),
            {
                let mut extension = rec(FLAG_IN_USE, &[one(BITMAP_AT)]);
                extension[0x20..0x28].copy_from_slice(&9u64.to_le_bytes());
                extension
            },
        ];
        for bitmap in unusable {
            let mut image = volume(&[(6, bitmap), records[0].clone(), records[1].clone()], &[]);
            assert_eq!(
                verdict(&mut image, 8),
                Verdict::NotAssessed(Unassessed::Bitmap)
            );
            assert!(recovered(&verdict(&mut image, 9)));
        }
    }

    /// Read piece by piece, a `$Bitmap` that ends or has a hole in a later
    /// piece would still decide the clusters of the earlier ones.
    #[test]
    fn a_bitmap_is_used_only_where_its_runs_hold_a_bit_for_every_cluster() {
        let opens = |last_vcn, runs: &[Vec<u8>]| {
            let stream = non_resident_attribute(
                TYPE_DATA,
                &[],
                (0, last_vcn),
                (2 * CLUSTER, CLUSTER + 1, CLUSTER + 1),
                &list(runs),
            );
            let mut image = volume(&[(6, rec(FLAG_IN_USE, &[stream]))], &[]);
            let (_, mft, _) = recovery(&mut image, limits());
            // One cluster more than one cluster of `$Bitmap` has bits for.
            let volume = Volume {
                start: 0,
                cluster_bytes: CLUSTER,
                clusters: CLUSTER * 8 + 1,
            };
            Bitmap::open(&mut image, &mft, volume, u64::MAX).is_some()
        };
        let at = Some(BITMAP_AT as i64);
        assert!(opens(1, &[run(2, at)]));
        assert!(!opens(0, &[run(1, at)]), "short");
        assert!(!opens(1, &[run(1, at), run(1, None)]), "hole");
    }

    #[test]
    fn each_bound_leaves_what_it_cut_not_assessed() {
        let hole = extents("", &[(1, Some(101)), (1, None)], 2 * CLUSTER, 2 * CLUSTER);
        let records = [
            (8, rec(FREED, &[changed(20), one(100)])),
            (9, rec(FREED, &[hole])),
        ];
        let mut image = volume(&records, &[]);
        let small = |change: fn(&mut RecoveryLimits)| {
            let mut small = limits();
            change(&mut small);
            small
        };
        let cases = [
            (8, small(|l| l.claim_runs = 1), Unassessed::ClaimBound),
            (8, small(|l| l.records = 16), Unassessed::ClaimBound),
            (8, small(|l| l.bitmap_bytes = 0), Unassessed::BitmapBound),
            (
                9,
                small(|l| l.hole_bytes = CLUSTER - 1),
                Unassessed::HoleBound,
            ),
        ];
        for (number, limits, why) in cases {
            assert_eq!(
                judged(&mut image, number, limits),
                [Verdict::NotAssessed(why)],
                "{why:?}"
            );
        }
        let exact = small(|l| l.hole_bytes = CLUSTER);
        assert!(recovered(&judged(&mut image, 9, exact)[0]));
    }

    #[test]
    fn a_deleted_directorys_index_is_a_rival() {
        let index = non_resident_attribute(
            0xA0,
            &utf16("$I30"),
            (0, 0),
            (CLUSTER, CLUSTER, CLUSTER),
            &list(&[run(1, Some(100))]),
        );
        let records = [
            (8, rec(FREED, &[changed(10), one(100)])),
            (9, rec(FLAG_DIRECTORY, &[changed(20), index])),
        ];
        let mut image = volume(&records, &[]);
        assert_eq!(verdict(&mut image, 8), claimed(ConditionTwo::Later));
    }

    #[test]
    fn a_claim_left_out_of_the_sequence_pass_is_nobody_elses_there() {
        // Record 8 carries no number and record 10 is later on its cluster.
        // Record 9, with a larger number, holds another cluster only.
        let freed = |time, lsn, lcn| with_lsn(rec(FREED, &[changed(time), one(lcn)]), lsn);
        let records = [
            (8, freed(10, 0, 100)),
            (9, freed(30, 5, 101)),
            (10, freed(20, 4, 100)),
        ];
        let mut image = volume(&records, &[]);
        assert!(recovered(&verdict(&mut image, 10)));
    }

    #[test]
    fn a_reparse_point_with_a_hole_means_the_content_is_elsewhere() {
        // Windows' system compression: a hole of the full size, and the
        // content in a named stream.
        let reparse = resident(TYPE_REPARSE_POINT, 1, &[], &[0; 8]);
        let hole = || extents("", &[(1, None)], CLUSTER, CLUSTER);
        // It has a hole too: only the unnamed stream is held back.
        let runs = [(1, Some(101)), (1, None)];
        let packed = extents("WofCompressedData", &runs, 2 * CLUSTER, 2 * CLUSTER);
        let records = [
            (8, rec(FREED, &[hole(), packed, reparse.clone()])),
            (9, rec(FREED, &[hole()])),
            (10, rec(FREED, &[one(102), reparse])),
        ];
        let mut image = volume(&records, &[]);
        let verdicts = judged(&mut image, 8, limits());
        assert_eq!(verdicts[0], Verdict::NotAssessed(Unassessed::HeldElsewhere));
        assert!(recovered(&verdicts[1]), "{verdicts:?}");
        assert!(recovered(&verdict(&mut image, 9)));
        assert!(recovered(&verdict(&mut image, 10)));
        // Nothing is charged for what is not assessed.
        let none = RecoveryLimits {
            hole_bytes: 0,
            ..limits()
        };
        assert_eq!(
            judged(&mut image, 8, none)[0],
            Verdict::NotAssessed(Unassessed::HeldElsewhere)
        );
    }

    /// Counts the reads that start inside `$Bitmap`.
    struct Counted {
        image: MemoryImage,
        bitmap: std::ops::Range<u64>,
        reads: u32,
    }

    impl EvidenceReader for Counted {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
            self.reads += u32::from(self.bitmap.contains(&offset));
            self.image.read_exact_at(offset, buf)
        }
    }

    const PIECE_CLUSTERS: u64 = 8 * PIECE as u64;

    /// A volume of `pieces` pieces of `$Bitmap` from cluster 200, the bits of
    /// `used` set, and record 8 freed holding one cluster at each of `at`.
    fn wide(pieces: u64, used: &[u64], at: &[u64]) -> (Counted, NtfsBootSector) {
        let size = pieces * PIECE as u64;
        let clusters = size.div_ceil(CLUSTER);
        let bitmap = rec(
            FLAG_IN_USE,
            &[extents("", &[(clusters, Some(200))], size, size)],
        );
        let runs: Vec<_> = at.iter().map(|&lcn| (1, Some(lcn))).collect();
        let bytes = at.len() as u64 * CLUSTER;
        let file = rec(FREED, &[extents("", &runs, bytes, bytes)]);
        let mut image = volume(&[(6, bitmap), (8, file)], &[]);
        let start = extent().start_byte().unwrap() + 200 * CLUSTER;
        for &cluster in used {
            image.write(start + cluster / 8, &[1 << (cluster % 8)]);
        }
        let reader = Counted {
            image,
            bitmap: start..start + size,
            reads: 0,
        };
        let boot = NtfsBootSector {
            cluster_count: pieces * PIECE_CLUSTERS,
            ..test_boot()
        };
        (reader, boot)
    }

    /// Record 8's verdict on a `wide` volume, under a bound on `$Bitmap`.
    fn wide_verdict(reader: &mut Counted, boot: &NtfsBootSector, bytes: u64) -> Verdict {
        let mft = Mft::open(reader, boot, extent(), MftLimits::default()).unwrap();
        let bound = RecoveryLimits {
            bitmap_bytes: bytes,
            ..limits()
        };
        let (mut recovery, extensions) = Recovery::new(reader, &mft, boot, extent(), bound);
        let record = mft.read_record(reader, 8).unwrap();
        recovery
            .decide(reader, &mft, &record, &extensions)
            .remove(0)
            .verdict
    }

    #[test]
    fn a_piece_of_the_bitmap_is_read_once_and_its_bytes_are_charged() {
        let other = PIECE_CLUSTERS;
        let at = [100, other + 100, 102, other + 102];
        let (mut reader, boot) = wide(3, &[], &at);
        assert!(recovered(&wide_verdict(
            &mut reader,
            &boot,
            MAX_BITMAP_BYTES
        )));
        assert_eq!(reader.reads, 2);

        // Two pieces read are over a bound of one and a little.
        assert_eq!(
            wide_verdict(&mut reader, &boot, PIECE as u64 + 100),
            Verdict::NotAssessed(Unassessed::BitmapBound)
        );
    }

    #[test]
    fn two_pieces_that_share_a_place_are_told_apart() {
        // Piece 1024 lies where piece 0 does.
        let other = 1024 * PIECE_CLUSTERS;
        let at = [101, other + 102, 103];
        let (mut reader, boot) = wide(1025, &[101, other + 102], &at);
        assert_eq!(
            wide_verdict(&mut reader, &boot, MAX_BITMAP_BYTES),
            Verdict::Refused(Refusal::InUse { used: 2, of: 3 })
        );
    }

    #[test]
    fn a_bitmap_past_its_first_piece_is_read_where_it_is() {
        // 2^20 clusters: 131072 bytes of `$Bitmap`, two pieces.
        let boot = NtfsBootSector {
            cluster_count: 1 << 20,
            ..test_boot()
        };
        let size = 1 << 17;
        let bitmap = rec(FLAG_IN_USE, &[extents("", &[(32, Some(200))], size, size)]);
        // Cluster 524288 is the first bit of the second piece.
        let across = extents("", &[(2, Some(524_287))], 2 * CLUSTER, 2 * CLUSTER);
        let records = [
            (6, bitmap),
            (8, rec(FREED, &[across])),
            (9, rec(FREED, &[one(600_001)])),
        ];
        let mut image = volume(&records, &[]);
        let base = extent().start_byte().unwrap() + 200 * CLUSTER;
        image.write(base + 524_288 / 8, &[1]);
        let mft = open(&mut image);
        let (mut recovery, extensions) = Recovery::new(&mut image, &mft, &boot, extent(), limits());
        let mut decide = |number| {
            let record = mft.read_record(&mut image, number).unwrap();
            recovery
                .decide(&mut image, &mft, &record, &extensions)
                .remove(0)
                .verdict
        };
        assert_eq!(
            decide(8),
            Verdict::Refused(Refusal::InUse { used: 1, of: 2 })
        );
        assert!(recovered(&decide(9)));
    }

    #[test]
    fn a_bitmap_whose_runs_do_not_cover_every_cluster_is_not_used_at_all() {
        // Its first piece, which holds cluster 100, can be read either way.
        let boot = NtfsBootSector {
            cluster_count: 1 << 20,
            ..test_boot()
        };
        let size = 1 << 17;
        let short = extents("", &[(16, Some(200))], size, size);
        let holed = extents("", &[(16, Some(200)), (16, None)], size, size);
        for bitmap in [short, holed] {
            let records = [
                (6, rec(FLAG_IN_USE, &[bitmap])),
                (8, rec(FREED, &[one(100)])),
            ];
            let mut image = volume(&records, &[]);
            let mft = open(&mut image);
            let (mut recovery, extensions) =
                Recovery::new(&mut image, &mft, &boot, extent(), limits());
            let record = mft.read_record(&mut image, 8).unwrap();
            assert_eq!(
                recovery.decide(&mut image, &mft, &record, &extensions)[0].verdict,
                Verdict::NotAssessed(Unassessed::Bitmap)
            );
        }
    }

    #[test]
    fn the_bitmap_bound_counts_each_byte_once() {
        // The one piece read, 512 bytes; then one byte each for the runs of
        // `$MFT` (two) and `$Bitmap`, and one, mixed, for the four clusters
        // judged.
        let four = extents("", &[(4, Some(100))], 4 * CLUSTER, 4 * CLUSTER);
        let mut image = volume(&[(8, rec(FREED, &[four]))], &[99]);
        let bound = |bytes| RecoveryLimits {
            bitmap_bytes: bytes,
            ..limits()
        };
        assert!(recovered(&judged(&mut image, 8, bound(516))[0]));
        assert_eq!(
            judged(&mut image, 8, bound(515)),
            [Verdict::NotAssessed(Unassessed::BitmapBound)]
        );
    }

    #[test]
    fn the_hole_budget_is_one_for_the_volume() {
        let holed = |lcn| {
            let runs = [(1, Some(lcn)), (1, None)];
            rec(FREED, &[extents("", &runs, 2 * CLUSTER, 2 * CLUSTER)])
        };
        let mut image = volume(&[(8, holed(100)), (9, holed(101))], &[]);
        let limits = RecoveryLimits {
            hole_bytes: CLUSTER,
            ..limits()
        };
        let (mut recovery, mft, extensions) = recovery(&mut image, limits);
        let mut decide = |number| {
            let record = mft.read_record(&mut image, number).unwrap();
            recovery
                .decide(&mut image, &mft, &record, &extensions)
                .remove(0)
                .verdict
        };
        assert!(recovered(&decide(8)));
        assert_eq!(decide(9), Verdict::NotAssessed(Unassessed::HoleBound));
    }

    #[test]
    fn more_clusters_than_32_bits_number_are_not_decided() {
        let mut image = volume(&[(8, rec(FREED, &[one(100)]))], &[]);
        let mft = open(&mut image);
        let boot = NtfsBootSector {
            cluster_count: 1 << 32,
            ..test_boot()
        };
        let (mut recovery, extensions) = Recovery::new(&mut image, &mft, &boot, extent(), limits());
        let record = mft.read_record(&mut image, 8).unwrap();
        assert_eq!(
            recovery.decide(&mut image, &mft, &record, &extensions)[0].verdict,
            Verdict::NotAssessed(Unassessed::TooManyClusters)
        );
    }

    #[test]
    fn the_bytes_for_holes_are_bounded_by_the_image_and_an_allowance() {
        assert_eq!(RecoveryLimits::new(5).hole_bytes, 5 + HOLE_ALLOWANCE);
    }

    /// Record 0 maps 8 of 32 records and its list names no more: a rival may
    /// lie in the rest (`ADR-0041`).
    #[test]
    fn a_broken_map_leaves_only_what_is_inside_a_record() {
        let streams = [resident(TYPE_DATA, 0, &[], b"kept"), one_named("s", 100)];
        let mut image = volume(&[(7, rec(FREED, &streams))], &[]);
        let mut first = extents("", &[(2, Some(4))], 2 * CLUSTER, 2 * CLUSTER);
        first[0x28..0x30].copy_from_slice(&(8 * CLUSTER).to_le_bytes());
        first[0x30..0x38].copy_from_slice(&(8 * CLUSTER).to_le_bytes());
        let listed = resident(TYPE_ATTRIBUTE_LIST, 0, &[], &entry(0, 0, 0));
        let record0 = rec(FLAG_IN_USE, &[listed, first]);
        image.write(extent().start_byte().unwrap() + 4 * CLUSTER, &record0);
        assert_eq!(
            judged(&mut image, 7, limits()),
            [
                Verdict::Recover(Source::Resident(b"kept".to_vec())),
                Verdict::NotAssessed(Unassessed::PartialMft)
            ]
        );
        // The records not mapped were not asked for, so none failed to read.
        assert_eq!(recovery(&mut image, limits()).0.unread(), 0);
    }

    fn one_named(name: &str, lcn: u64) -> Vec<u8> {
        extents(name, &[(1, Some(lcn))], CLUSTER, CLUSTER)
    }

    #[test]
    fn the_file_name_is_made_of_integers() {
        let decision = Decision {
            record: 73,
            sequence: 2,
            attribute: Some(4),
            extension: None,
            verdict: Verdict::NotAssessed(Unassessed::Encrypted),
        };
        assert_eq!(decision.file_name(1), "p1-r73-s2-a4.bin");
        let spread = Decision {
            extension: Some(90),
            ..decision
        };
        assert_eq!(spread.file_name(1), "p1-r73-s2-x90-a4.bin");
    }

    const CLUSTER_BYTES: usize = CLUSTER as usize;
    const UNIT_BYTES: usize = UNIT * CLUSTER_BYTES;

    fn at(cluster: u64) -> u64 {
        extent().start_byte().unwrap() + cluster * CLUSTER
    }

    /// 16 LZNT1 chunks, each of 4096 bytes of `byte`: a whole unit.
    pub(crate) fn packed(byte: u8) -> Vec<u8> {
        [0x03, 0xB0, 0b10, byte, 0xFC, 0x0F].repeat(16)
    }

    fn pattern(bytes: usize) -> Vec<u8> {
        (0..bytes).map(|i| (i % 253) as u8 + 1).collect()
    }

    /// One `$DATA` attribute from cluster `start` of the stream, with attribute
    /// number `id`; `sizes` are allocated, data and valid, which only the
    /// first extent states.
    fn part(
        name: &str,
        id: u16,
        start: u64,
        runs: &[(u64, Option<u64>)],
        sizes: (u64, u64, u64),
        flags: u16,
    ) -> Vec<u8> {
        let clusters: u64 = runs.iter().map(|r| r.0).sum();
        let mut before = 0i64;
        let encoded: Vec<Vec<u8>> = runs
            .iter()
            .map(|&(length, lcn)| {
                let delta = lcn.map(|lcn| {
                    let delta = lcn as i64 - before;
                    before = lcn as i64;
                    delta
                });
                run(length, delta)
            })
            .collect();
        // An unnamed compressed header is 0x48 bytes: a name, then dropped,
        // leaves the run list past it.
        let spare = if name.is_empty() { "c" } else { name };
        let mut attribute = non_resident_attribute(
            TYPE_DATA,
            &utf16(spare),
            (start, start + clusters - 1),
            sizes,
            &list(&encoded),
        );
        if name.is_empty() {
            attribute[9] = 0;
        }
        attribute[0x0E..0x10].copy_from_slice(&id.to_le_bytes());
        attribute[0x22] = if flags & 1 != 0 { 4 } else { 0 };
        flagged(attribute, flags)
    }

    /// The unnamed compressed stream of `runs`, whole.
    fn compressed(runs: &[(u64, Option<u64>)], data: u64, valid: u64) -> Vec<u8> {
        let clusters: u64 = runs.iter().map(|r| r.0).sum();
        part("", 1, 0, runs, (clusters * CLUSTER, data, valid), 0x0001)
    }

    fn listing() -> Vec<u8> {
        resident(TYPE_ATTRIBUTE_LIST, 0, &[], &[0; 8])
    }

    /// A freed extension record of `base`, named with `sequence`.
    fn child(base: u64, sequence: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut record = rec(FREED, attributes);
        let reference = base | u64::from(sequence) << 48;
        record[0x20..0x28].copy_from_slice(&reference.to_le_bytes());
        record
    }

    /// The decisions for record 8, which `image` holds.
    fn decisions(image: &mut MemoryImage, limits: RecoveryLimits) -> Vec<Decision> {
        let (mut recovery, mft, extensions) = recovery(image, limits);
        let record = mft.read_record(image, 8).unwrap();
        recovery.decide(image, &mft, &record, &extensions)
    }

    fn refusal(image: &mut MemoryImage) -> Option<Refusal> {
        let Verdict::Recover(source) = verdict(image, 8) else {
            panic!("not recoverable before it is read");
        };
        let (recovery, ..) = recovery(image, limits());
        recovery.content_refusal(image, &source).unwrap()
    }

    pub(crate) fn one_compressed(
        runs: &[(u64, Option<u64>)],
        data: u64,
        valid: u64,
    ) -> MemoryImage {
        volume(&[(8, rec(FREED, &[compressed(runs, data, valid)]))], &[])
    }

    #[test]
    fn stored_zero_and_compressed_units_give_the_file() {
        let runs = [(16, Some(100)), (16, None), (1, Some(200)), (15, None)];
        let data = 3 * UNIT_BYTES as u64 - 10;
        let mut image = one_compressed(&runs, data, data);
        image.write(at(100), &pattern(UNIT_BYTES));
        image.write(at(200), &packed(b'x'));
        let mut expected = pattern(UNIT_BYTES);
        expected.resize(2 * UNIT_BYTES, 0);
        expected.resize(3 * UNIT_BYTES - 10, b'x');
        assert_eq!(refusal(&mut image), None);
        assert_extracts(&mut image, 8, &expected);
    }

    #[test]
    fn the_valid_length_inside_a_unit_ends_what_is_read() {
        let runs = [(1, Some(200)), (15, None), (16, Some(100))];
        let data = 2 * UNIT_BYTES as u64;
        for valid in [5000, UNIT_BYTES + 100] {
            let mut image = one_compressed(&runs, data, valid as u64);
            image.write(at(200), &packed(b'x'));
            image.write(at(100), &pattern(UNIT_BYTES));
            let mut expected = vec![b'x'; UNIT_BYTES];
            expected.extend(pattern(UNIT_BYTES));
            expected[valid..].fill(0);
            assert_eq!(refusal(&mut image), None);
            assert_extracts(&mut image, 8, &expected);
        }
        // A chunk of 100 bytes serves 100 and no more.
        let short = [&[0x63, 0x30][..], &[b'y'; 100]].concat();
        for (valid, why) in [(100, None), (101, Some(Refusal::Unit { unit: 0 }))] {
            let mut image = one_compressed(&[(1, Some(200)), (15, None)], 4096, valid);
            image.write(at(200), &short);
            assert_eq!(refusal(&mut image), why, "{valid}");
        }
    }

    #[test]
    fn a_cluster_after_a_hole_in_a_unit_refuses() {
        let size = 2 * UNIT_BYTES as u64;
        for (runs, unit) in [
            (
                vec![(1, Some(100)), (1, None), (1, Some(101)), (29, None)],
                0,
            ),
            (vec![(16, Some(100)), (1, None), (15, Some(200))], 1),
        ] {
            let mut image = one_compressed(&runs, size, size);
            let why = Verdict::Refused(Refusal::Unit { unit });
            assert_eq!(verdict(&mut image, 8), why);
            // Past the valid length no unit is made, so none is examined.
            let mut image = one_compressed(&runs, size, unit * UNIT_BYTES as u64);
            assert!(recovered(&verdict(&mut image, 8)));
        }
    }

    #[test]
    fn a_unit_that_does_not_decompress_refuses_and_zeros_are_zeros() {
        let runs = [(16, Some(100)), (1, Some(200)), (15, None)];
        let size = 2 * UNIT_BYTES as u64;
        let image = |first: bool, second: &[u8]| {
            let mut image = one_compressed(&runs, size, size);
            if first {
                image.write(at(100), &pattern(UNIT_BYTES));
            }
            image.write(at(200), second);
            image
        };
        let bad = Some(Refusal::Unit { unit: 1 });
        assert_eq!(refusal(&mut image(true, b"nothing of LZNT1")), bad);
        assert_eq!(refusal(&mut image(true, &[])), bad);
        assert_eq!(refusal(&mut image(false, &[])), Some(Refusal::ZerosOnly));
        // A unit that fails before one that holds bytes keeps its number.
        let reversed = [(1, Some(200)), (15, None), (16, Some(100))];
        let mut late = one_compressed(&reversed, size, size);
        late.write(at(100), &pattern(UNIT_BYTES));
        assert_eq!(refusal(&mut late), Some(Refusal::Unit { unit: 0 }));
        let two = [(1, Some(200)), (15, None), (1, Some(201)), (15, None)];
        let mut both = one_compressed(&two, size, size);
        both.write(at(201), b"nothing of LZNT1");
        assert_eq!(refusal(&mut both), Some(Refusal::Unit { unit: 0 }));

        // Extracted all the same, as where the evidence reads differently the
        // second time: an error, and no file.
        let mut image = image(true, b"nothing of LZNT1");
        let Verdict::Recover(source) = verdict(&mut image, 8) else {
            panic!("not recoverable before it is read");
        };
        let (recovery, ..) = recovery(&mut image, limits());
        let output = crate::exfat_recovery::tests::scratch("ntfs-unit");
        let path = output.join("f.bin");
        let error = recovery
            .extract(&mut image, &source, Some(path.clone()))
            .unwrap_err();
        assert!(matches!(error.cause, Error::Undecodable { unit: 1 }));
        assert!(!path.exists());
    }

    #[test]
    fn another_method_unit_or_an_8192_cluster_is_not_assessed() {
        let not_read = Verdict::NotAssessed(Unassessed::Compressed);
        for (flags, unit) in [(0x0002, 4), (0x0001, 3)] {
            let mut attribute = compressed(&[(16, Some(100))], 10, 10);
            attribute = flagged(attribute, flags);
            attribute[0x22] = unit;
            let mut image = volume(&[(8, rec(FREED, &[attribute]))], &[]);
            assert_eq!(verdict(&mut image, 8), not_read);
        }
        for (bytes, read) in [(4096, true), (8192, false)] {
            let mut image = one_compressed(&[(16, Some(100))], 10, 10);
            let (mut recovery, mft, extensions) = recovery(&mut image, limits());
            recovery.volume.cluster_bytes = bytes;
            recovery.bitmap.as_mut().unwrap().runs = runs_of_bitmap();
            let record = mft.read_record(&mut image, 8).unwrap();
            let verdict = recovery
                .decide(&mut image, &mft, &record, &extensions)
                .remove(0)
                .verdict;
            assert_eq!(verdict != not_read, read, "{bytes}: {verdict:?}");
        }
    }

    fn runs_of_bitmap() -> Vec<DataRun> {
        vec![DataRun {
            vcn: 0,
            length: 1,
            lcn: Some(BITMAP_AT),
        }]
    }

    /// Record 8 lists `base`; records 9 and 10 hold `nine` and `ten` as its
    /// extensions.
    fn spread(base: &[Vec<u8>], nine: Vec<u8>, ten: Vec<u8>) -> MemoryImage {
        let attributes = [&[listing()], base].concat();
        let records = [
            (8, rec(FREED, &attributes)),
            (9, child(8, 0, &[nine])),
            (10, child(8, 0, &[ten])),
        ];
        let mut image = volume(&records, &[]);
        for cluster in 100..103 {
            image.write(at(cluster), &[cluster as u8; CLUSTER_BYTES]);
        }
        image
    }

    const WHOLE: (u64, u64, u64) = (3 * CLUSTER, 3 * CLUSTER - 5, 3 * CLUSTER - 5);
    const LATER: (u64, u64, u64) = (0, 0, 0);

    /// Cluster 100 + `vcn`, at `vcn` of an unnamed stream of three clusters.
    fn third(vcn: u64) -> Vec<u8> {
        let sizes = if vcn == 0 { WHOLE } else { LATER };
        part("", 0, vcn, &[(1, Some(100 + vcn))], sizes, 0)
    }

    #[test]
    fn extents_are_joined_in_cluster_order_from_any_records() {
        let mut expected: Vec<u8> = (100..103).flat_map(|c| [c as u8; CLUSTER_BYTES]).collect();
        expected.truncate(3 * CLUSTER_BYTES - 5);
        for (base, nine, ten, extension) in [(2, 0, 1, Some(9)), (0, 2, 1, None)] {
            let mut image = spread(&[third(base)], third(nine), third(ten));
            let decided = decisions(&mut image, limits());
            assert_eq!(decided.len(), 1);
            assert_eq!(decided[0].extension, extension);
            assert_extracts(&mut image, 8, &expected);
        }
    }

    #[test]
    fn a_missing_first_middle_or_last_extent_or_two_of_one_place_refuses() {
        let missing = Verdict::Refused(Refusal::MissingExtent);
        let other = resident(TYPE_DATA, 0, &utf16("other"), b"x");
        for (first, second) in [(1, 2), (0, 2), (0, 1)] {
            let mut image = spread(&[third(first)], third(second), other.clone());
            assert_eq!(verdict(&mut image, 8), missing, "{first} {second}");
        }
        let mut image = spread(&[third(0)], third(1), third(1));
        assert_eq!(verdict(&mut image, 8), missing);
        // A resident part beside another extent is no whole stream, whether
        // it comes first or not.
        let value = resident(TYPE_DATA, 0, &[], b"x");
        let mut image = spread(&[third(0)], value.clone(), other.clone());
        assert_eq!(verdict(&mut image, 8), missing);
        let mut image = spread(&[value], third(0), other);
        assert_eq!(verdict(&mut image, 8), missing);
    }

    #[test]
    fn every_extents_claim_must_hold() {
        // The rival names a cluster of the second extent alone.
        let records = [
            (8, rec(FREED, &[changed(5), listing(), third(0)])),
            (9, child(8, 0, &[third(1)])),
            (11, rec(FREED, &[changed(10), one(101)])),
        ];
        let part_of = part("", 0, 2, &[(1, Some(102))], LATER, 0);
        let all = [&records[..], &[(10, child(8, 0, &[part_of]))]].concat();
        let mut image = volume(&all, &[]);
        assert_eq!(verdict(&mut image, 8), claimed(ConditionTwo::Later));
    }

    #[test]
    fn a_record_that_is_no_freed_listed_base_gives_an_extension_no_time() {
        let held = || part("", 0, 0, &[(1, Some(100))], (CLUSTER, CLUSTER, CLUSTER), 0);
        // In use; itself an extension; without a list.
        let in_use = rec(FLAG_IN_USE, &[changed(5), listing()]);
        let extension = child(3, 0, &[changed(5), listing()]);
        let unlisted = rec(FREED, &[changed(5)]);
        for base in [in_use, extension, unlisted] {
            let records = [
                (8, base),
                (9, child(8, 0, &[held()])),
                (11, rec(FREED, &[changed(20), one(100)])),
            ];
            let mut image = volume(&records, &[]);
            assert_eq!(verdict(&mut image, 11), claimed(ConditionTwo::Unordered));
        }
    }

    #[test]
    fn extension_records_of_two_bases_in_any_order_are_told_apart() {
        let other = || part("", 0, 0, &[(1, Some(110))], (CLUSTER, 1, 1), 0);
        let rest = part("", 0, 1, &[(2, Some(101))], LATER, 0);
        let records = [
            (8, rec(FREED, &[listing(), third(0)])),
            (9, child(12, 0, &[other()])),
            (10, child(8, 0, &[rest])),
            (
                11,
                child(12, 0, &[resident(TYPE_DATA, 0, &utf16("o"), b"x")]),
            ),
            (12, rec(FREED, &[listing()])),
        ];
        let mut image = volume(&records, &[]);
        assert!(recovered(&verdict(&mut image, 8)));
    }

    #[test]
    fn extension_records_past_the_bound_on_claims_stop_the_table() {
        let mut records = vec![(8, rec(FREED, &[listing(), one(100)]))];
        for number in 9..18 {
            let value = resident(TYPE_DATA, 0, &utf16("v"), b"x");
            records.push((number, child(8, 0, &[value])));
        }
        let mut image = volume(&records, &[]);
        let limits = RecoveryLimits {
            claim_runs: 8,
            ..limits()
        };
        // Nine entries: the table stops, and nothing non-resident is decided.
        assert!(
            judged(&mut image, 8, limits).contains(&Verdict::NotAssessed(Unassessed::ClaimBound))
        );
    }

    #[test]
    fn a_stored_units_zeros_are_judged_up_to_the_valid_length() {
        let mut image = one_compressed(&[(16, Some(100))], 4096, 100);
        let mut cluster = [0u8; CLUSTER_BYTES];
        cluster[100..].fill(1);
        image.write(at(100), &cluster);
        assert_eq!(refusal(&mut image), Some(Refusal::ZerosOnly));
    }

    #[test]
    fn the_runs_a_records_streams_join_are_bounded() {
        // Five holes of one cluster in each extent: no claim among them.
        let holes = [(1, None); 5];
        let sizes = (10 * CLUSTER, 0, 0);
        let stream = |name: &str| {
            (
                part(name, 0, 0, &holes, sizes, 0),
                part(name, 0, 5, &holes, LATER, 0),
            )
        };
        let (a, b) = stream("a");
        let (c, d) = stream("c");
        let records = [
            (8, rec(FREED, &[listing()])),
            (9, child(8, 0, &[a])),
            (10, child(8, 0, &[b])),
            (11, child(8, 0, &[c])),
            (12, child(8, 0, &[d])),
        ];
        let mut image = volume(&records, &[]);
        let bound = |claim_runs| RecoveryLimits {
            claim_runs,
            ..limits()
        };
        let cut = Verdict::NotAssessed(Unassessed::ClaimBound);
        let at = |image: &mut MemoryImage, runs| judged(image, 8, bound(runs));
        assert!(at(&mut image, 20).iter().all(recovered));
        // The two streams share what one record may join.
        let verdicts = at(&mut image, 19);
        assert!(recovered(&verdicts[0]));
        assert_eq!(verdicts[1], cut);
        assert_eq!(at(&mut image, 9), [cut.clone(), cut]);
    }

    #[test]
    fn a_stored_file_with_a_cluster_of_zeros_in_it_keeps_them() {
        let runs = [(1, Some(100)), (1, Some(101)), (1, Some(102))];
        let size = 3 * CLUSTER;
        let file = extents("", &runs, size, size);
        let mut image = volume(&[(8, rec(FREED, &[file]))], &[]);
        image.write(at(100), &[1; CLUSTER_BYTES]);
        image.write(at(102), &[3; CLUSTER_BYTES]);
        assert_eq!(refusal(&mut image), None);
        let mut expected = vec![1; CLUSTER_BYTES];
        expected.resize(2 * CLUSTER_BYTES, 0);
        expected.resize(3 * CLUSTER_BYTES, 3);
        assert_extracts(&mut image, 8, &expected);
    }

    #[test]
    fn a_unit_past_the_valid_length_is_not_read() {
        struct Bad(MemoryImage, u64);
        impl EvidenceReader for Bad {
            fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
                if offset == self.1 {
                    return Err(Error::NotFound { path: "bad".into() });
                }
                self.0.read_exact_at(offset, buf)
            }
        }
        let runs = [(1, Some(200)), (15, None), (1, Some(201)), (15, None)];
        let data = 2 * UNIT_BYTES as u64;
        let mut image = one_compressed(&runs, data, 100);
        image.write(at(200), &packed(b'x'));
        let Verdict::Recover(source) = verdict(&mut image, 8) else {
            panic!("not recoverable before it is read");
        };
        let (recovery, ..) = recovery(&mut image, limits());
        let mut reader = Bad(image, at(201));
        assert!(recovery.extract(&mut reader, &source, None).is_ok());
    }

    #[test]
    fn an_extension_of_another_sequence_or_of_a_live_one_is_no_extent() {
        let missing = Verdict::Refused(Refusal::MissingExtent);
        let records = |nine: Vec<u8>| {
            let attributes = [listing(), third(0)];
            volume(&[(8, rec(FREED, &attributes)), (9, nine)], &[])
        };
        let two = || part("", 0, 1, &[(2, Some(101))], LATER, 0);
        assert!(recovered(&verdict(&mut records(child(8, 0, &[two()])), 8)));
        // Named with another sequence number, or still in use.
        assert_eq!(verdict(&mut records(child(8, 5, &[two()])), 8), missing);
        let mut live = child(8, 0, &[two()]);
        live[0x16] = FLAG_IN_USE as u8;
        assert_eq!(verdict(&mut records(live), 8), missing);
    }

    #[test]
    fn an_extension_claims_with_its_bases_time_and_sequence_number() {
        let sizes = (CLUSTER, CLUSTER, CLUSTER);
        let judged = |base: (u64, u64), rival: (u64, u64)| {
            let stream = part("", 0, 0, &[(1, Some(100))], sizes, 0);
            let base_record = with_lsn(rec(FREED, &[changed(base.0), listing()]), base.1);
            let rival_record = with_lsn(rec(FREED, &[changed(rival.0), one(100)]), rival.1);
            let records = [
                (8, base_record),
                (9, child(8, 0, &[stream])),
                (11, rival_record),
            ];
            let mut image = volume(&records, &[]);
            (verdict(&mut image, 8), verdict(&mut image, 11))
        };
        let (ours, theirs) = judged((10, 0), (5, 0));
        assert!(recovered(&ours));
        assert_eq!(theirs, claimed(ConditionTwo::Later));
        let (ours, theirs) = judged((10, 0), (20, 0));
        assert_eq!(ours, claimed(ConditionTwo::Later));
        assert!(recovered(&theirs));
        let (ours, _) = judged((10, 5), (5, 9));
        assert!(!recovered(&ours), "the sequence numbers disagree");
    }

    #[test]
    fn an_extension_of_a_reused_base_is_a_rival_with_no_time() {
        let stream = part("", 0, 0, &[(1, Some(100))], (CLUSTER, CLUSTER, CLUSTER), 0);
        let records = [
            (8, rec(FLAG_IN_USE, &[listing()])),
            (9, child(8, 0, &[stream])),
            (11, rec(FREED, &[changed(20), one(100)])),
        ];
        let mut image = volume(&records, &[]);
        assert_eq!(verdict(&mut image, 11), claimed(ConditionTwo::Unordered));
    }

    #[test]
    fn a_listed_record_with_whole_streams_is_recovered() {
        let named = resident(TYPE_DATA, 2, &utf16("s"), b"named");
        let attributes = [listing(), one(100), named];
        let mut image = volume(&[(8, rec(FREED, &attributes))], &[]);
        let verdicts = judged(&mut image, 8, limits());
        assert_eq!(verdicts.len(), 2);
        assert!(verdicts.iter().all(recovered), "{verdicts:?}");
    }

    #[test]
    fn two_streams_with_one_attribute_number_get_two_names() {
        let a = resident(TYPE_DATA, 0, &utf16("a"), b"a");
        let b = resident(TYPE_DATA, 0, &utf16("b"), b"b");
        let mut image = spread(&[], a, b);
        let names: Vec<String> = decisions(&mut image, limits())
            .iter()
            .map(|d| d.file_name(1))
            .collect();
        assert_eq!(names, ["p1-r8-s0-x9-a0.bin", "p1-r8-s0-x10-a0.bin"]);
    }

    #[test]
    fn an_encrypted_extent_or_a_reparse_point_in_an_extension_counts() {
        let second = flagged(third(1), 0x4000);
        let mut image = spread(&[third(0)], second, third(2));
        assert_eq!(
            verdict(&mut image, 8),
            Verdict::NotAssessed(Unassessed::Encrypted)
        );
        let holed = part(
            "",
            0,
            0,
            &[(1, Some(100)), (1, None)],
            (8192, 8192, 8192),
            0,
        );
        let point = resident(TYPE_REPARSE_POINT, 1, &[], &[0; 8]);
        let other = resident(TYPE_DATA, 0, &utf16("o"), b"x");
        let mut image = spread(&[holed], point, other);
        assert_eq!(
            verdict(&mut image, 8),
            Verdict::NotAssessed(Unassessed::HeldElsewhere)
        );
    }

    #[test]
    fn the_extension_table_is_bounded_and_so_is_one_records_part_of_it() {
        let value = |name: &str| resident(TYPE_DATA, 0, &utf16(name), b"x");
        let mut image = spread(&[one(100)], value("a"), value("b"));
        let bound = |claim_runs, extensions| RecoveryLimits {
            claim_runs,
            extensions,
            ..limits()
        };
        // Records 6 and 8 take two claims; the two extensions two entries.
        let verdicts = judged(&mut image, 8, bound(1, 8));
        assert!(
            verdicts.contains(&Verdict::NotAssessed(Unassessed::ClaimBound)),
            "{verdicts:?}"
        );
        assert_eq!(
            judged(&mut image, 8, bound(64, 1)),
            [Verdict::NotAssessed(Unassessed::Extensions)]
        );
    }

    /// An extension record of `base` that is in use.
    fn live_child(base: u64, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut record = child(base, 0, attributes);
        record[0x16] = FLAG_IN_USE as u8;
        record
    }

    /// A `$FILE_NAME` in the root.
    fn named(name: &str) -> Vec<u8> {
        let mut value = [0u8; 66];
        value[0] = 5;
        value[64] = name.len() as u8;
        value[65] = 1;
        let value = [&value[..], &utf16(name)].concat();
        resident(TYPE_FILE_NAME, 0, &[], &value)
    }

    /// Record 8: in use, one link, with a list and `attributes`.
    fn linked(attributes: &[Vec<u8>]) -> (u64, Vec<u8>) {
        let mut record = rec(FLAG_IN_USE, &[&[listing()], attributes].concat());
        record[0x12] = 1;
        (8, record)
    }

    /// The names and streams the listing gives with the map `Recovery::new`
    /// makes, and the records it counts for their lists.
    fn listed_of(image: &mut MemoryImage, limits: RecoveryLimits) -> (Vec<String>, u64) {
        let (_, mft, extensions) = recovery(image, limits);
        let mut found = Vec::new();
        let summary = list_files(
            image,
            &mft,
            &extensions,
            ListLimits::new(8),
            &mut |_, item| {
                if let Item::Name { name, .. } | Item::Stream { name, .. } = item {
                    found.push(String::from_utf16_lossy(name));
                }
            },
        );
        (found, summary.attribute_list)
    }

    #[test]
    fn a_live_records_extension_records_are_mapped_names_alone_included() {
        let data = || resident(TYPE_DATA, 0, &[], b"x");
        // Two bases, their extension records between one another's.
        let mut second = linked(&[data()]).1;
        second[0x12] = 2;
        let records = [
            linked(&[data()]),
            (9, live_child(12, &[named("a")])),
            (10, live_child(8, &[named("f")])),
            (11, live_child(12, &[named("b")])),
            (12, second),
        ];
        let mut image = volume(&records, &[]);
        let names = ["f", "a", "b"].map(String::from).to_vec();
        assert_eq!(listed_of(&mut image, limits()), (names, 0));
    }

    #[test]
    fn without_every_record_passed_over_a_listed_record_stays_counted() {
        let base = || linked(&[named("f"), resident(TYPE_DATA, 0, &[], b"x")]);
        assert_eq!(listed_of(&mut volume(&[base()], &[]), limits()).1, 0);
        // No usable `$Bitmap`: no pass.
        let mut image = volume(&[(6, rec(FLAG_IN_USE, &[])), base()], &[]);
        assert_eq!(listed_of(&mut image, limits()).1, 1);
        // A pass a bound cut short.
        let cut = RecoveryLimits {
            records: 16,
            ..limits()
        };
        assert_eq!(listed_of(&mut volume(&[base()], &[]), cut).1, 1);
    }

    #[test]
    fn an_extension_record_that_does_not_walk_is_mapped_and_changes_no_decision() {
        let mut short = resident(TYPE_DATA, 0, &utf16("s"), b"x");
        short[4] = 8;
        // Live: what it may hold is not taken for absent.
        let base = linked(&[named("f"), resident(TYPE_DATA, 0, &[], b"x")]);
        let records = [base, (9, live_child(8, &[short.clone()]))];
        assert_eq!(listed_of(&mut volume(&records, &[]), limits()).1, 1);
        // Freed: decided as by the base alone.
        let records = [
            (8, rec(FREED, &[listing(), one(100)])),
            (9, child(8, 0, &[short])),
        ];
        let alone = decisions(&mut volume(&records[..1], &[]), limits());
        assert!(recovered(&alone[0].verdict));
        assert_eq!(decisions(&mut volume(&records, &[]), limits()), alone);
    }

    #[test]
    fn without_a_bitmap_a_spread_stream_is_not_assessed() {
        let records = [
            (6, rec(FLAG_IN_USE, &[])),
            (8, rec(FREED, &[listing(), third(0)])),
            (9, child(8, 0, &[third(1)])),
        ];
        let mut image = volume(&records, &[]);
        assert_eq!(
            verdict(&mut image, 8),
            Verdict::NotAssessed(Unassessed::Bitmap)
        );
    }
}
