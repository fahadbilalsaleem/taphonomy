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

use std::fmt;
use std::path::PathBuf;

use crate::error::Error;
use crate::evidence::EvidenceReader;
use crate::exfat_claims::{ClaimRun, Claimant, ConditionTwo, Key, decide};
use crate::extraction::{ArtifactWriter, Extraction, Leftover};
use crate::filesystem::{VolumeExtent, le_u64};
use crate::ntfs_boot::NtfsBootSector;
use crate::ntfs_list::MAX_RECORDS;
use crate::ntfs_mft::{MAX_MFT_RUNS, Mft, ReadRecordError, read_runs};
use crate::ntfs_record::{
    Attribute, Body, MftRecord, NonResident, RecordError, TYPE_ATTRIBUTE_LIST, TYPE_DATA,
};
use crate::ntfs_runs::{DataRun, RunError, decode_runs};

/// The most cluster runs kept as claims for one volume. The project's choice.
pub const MAX_CLAIM_RUNS: usize = 1 << 21;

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

/// The bytes read at a time, of `$Bitmap` and of content.
const PIECE: usize = 64 * 1024;

/// The pieces of `$Bitmap` kept, so that runs far apart do not read one
/// again at every jump.
const PIECES: usize = 1024;

/// Bounds of the project's own, which a test makes small.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecoveryLimits {
    pub records: u64,
    pub claim_runs: usize,
    pub bitmap_bytes: u64,
    pub hole_bytes: u64,
}

impl RecoveryLimits {
    pub const fn new(image_bytes: u64) -> Self {
        Self {
            records: MAX_RECORDS,
            claim_runs: MAX_CLAIM_RUNS,
            bitmap_bytes: MAX_BITMAP_BYTES,
            hole_bytes: image_bytes.saturating_add(HOLE_ALLOWANCE),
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
}

impl fmt::Display for Unassessed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AttributeList => "has an $ATTRIBUTE_LIST",
            Self::Encrypted => "encrypted",
            Self::Compressed => "compressed",
            Self::LaterExtent => "its first extent is in another record",
            Self::TooManyClusters => "the volume has more than 4294967295 clusters",
            Self::Bitmap => "$Bitmap cannot be used",
            Self::ClaimBound => "the bound on claims was reached",
            Self::BitmapBound => "the bound on $Bitmap bytes was reached",
            Self::HoleBound => "the bound on bytes written for holes was reached",
            Self::HeldElsewhere => {
                "has a reparse point and is not all stored: its content may be held elsewhere"
            }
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
    },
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
    pub verdict: Verdict,
}

impl Decision {
    /// The name a recovered stream is written under. Integers only, so no
    /// byte of the evidence reaches the path.
    pub fn file_name(&self, partition: u16) -> String {
        format!(
            "p{partition}-r{}-s{}-a{}.bin",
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
        let record = mft.read_record(reader, BITMAP_RECORD).ok()?;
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
}

impl Recovery {
    /// Reads `$Bitmap` and every record's claims.
    pub fn new<R: EvidenceReader>(
        reader: &mut R,
        mft: &Mft,
        boot: &NtfsBootSector,
        extent: VolumeExtent,
        limits: RecoveryLimits,
    ) -> Self {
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
        };
        if recovery.bitmap.is_some() {
            let mut claims = Claims::default();
            recovery.cut = recovery.collect(reader, mft, limits, &mut claims).err();
            if recovery.cut.is_none() {
                (recovery.owners, recovery.verdicts) = claims.verdicts();
            }
        }
        recovery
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
    ) -> Result<(), Unassessed> {
        let count = mft.summary().record_count;
        for number in 0..count.min(limits.records) {
            let record = match mft.read_record(reader, number) {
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
            if !self.claim(reader, &record, limits.claim_runs, claims)? {
                self.unread += 1;
            }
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
        record: &MftRecord,
        limit: usize,
        claims: &mut Claims,
    ) -> Result<bool, Unassessed> {
        let volume = self.volume;
        let header = record.header;
        let time = change_time(record);
        let mut whole = true;
        for (place, attribute) in record.attributes().enumerate() {
            let Ok(attribute) = attribute else {
                return Ok(false);
            };
            let Body::NonResident(stream) = attribute.body else {
                continue;
            };
            let Ok(runs) = runs_of(&stream, volume) else {
                whole = false;
                continue;
            };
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
            let own = !header.in_use() && header.base.is_none();
            claims.owners.push((record.number, place));
            claims
                .by_time
                .push(if own { keyed(time) } else { untimed() });
            claims.lsn.push(if own { header.lsn } else { 0 });
        }
        Ok(whole)
    }

    /// Decides every `$DATA` stream of `record`, a deleted base record.
    pub fn decide<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        record: &MftRecord,
    ) -> Vec<Decision> {
        let attributes: Vec<(usize, Attribute<'_>)> = record
            .attributes()
            .map_while(Result::ok)
            .enumerate()
            .collect();
        let listed = attributes
            .iter()
            .any(|(_, a)| a.type_code == TYPE_ATTRIBUTE_LIST);
        let decision = |attribute, verdict| Decision {
            record: record.number,
            sequence: record.header.sequence,
            attribute,
            verdict,
        };
        let reparse = attributes
            .iter()
            .any(|(_, a)| a.type_code == TYPE_REPARSE_POINT);
        let mut decisions = Vec::new();
        for (place, attribute) in &attributes {
            if attribute.type_code != TYPE_DATA {
                continue;
            }
            let verdict = if listed {
                Verdict::NotAssessed(Unassessed::AttributeList)
            } else {
                // A hole in it may then stand for content held elsewhere.
                let may_be_elsewhere = reparse && attribute.name.is_empty();
                self.judge(reader, record.number, *place, attribute, may_be_elsewhere)
            };
            decisions.push(decision(Some(attribute.id), verdict));
        }
        if listed && decisions.is_empty() {
            let verdict = Verdict::NotAssessed(Unassessed::AttributeList);
            decisions.push(decision(None, verdict));
        }
        decisions
    }

    fn judge<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        record: u64,
        place: usize,
        attribute: &Attribute<'_>,
        may_be_elsewhere: bool,
    ) -> Verdict {
        use Verdict::{NotAssessed, Recover, Refused};
        if attribute.is_encrypted() {
            return NotAssessed(Unassessed::Encrypted);
        }
        let stream = match attribute.body {
            // A resident value is stored plain whatever the flags say.
            Body::Resident { value } => return Recover(Source::Resident(value.to_vec())),
            Body::NonResident(stream) => stream,
        };
        if attribute.is_compressed() {
            return NotAssessed(Unassessed::Compressed);
        }
        if stream.start_vcn != 0 {
            return NotAssessed(Unassessed::LaterExtent);
        }
        if let Some(why) = self.cut {
            return NotAssessed(why);
        }
        let volume = self.volume;
        let Some(bitmap) = &mut self.bitmap else {
            return NotAssessed(Unassessed::Bitmap);
        };
        let runs = match runs_of(&stream, volume) {
            Ok(runs) => runs,
            Err(e) => return Refused(Refusal::RunList(e)),
        };
        let clusters = runs
            .iter()
            .fold(0u64, |sum, run| sum.saturating_add(run.length));
        let held = clusters.saturating_mul(volume.cluster_bytes);
        if held < stream.data {
            return Refused(Refusal::ShortRuns {
                held,
                data: stream.data,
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
            read += to.min(stream.valid).saturating_sub(from);
        }
        if free < of {
            return Refused(Refusal::InUse {
                used: of - free,
                of,
            });
        }
        if let Ok(at) = self.owners.binary_search(&(record, place))
            && let Some(verdict) = self.verdicts[at]
            && verdict != ConditionTwo::Holds
        {
            return Refused(Refusal::Claimed(verdict));
        }
        if may_be_elsewhere && stream.data > read {
            return NotAssessed(Unassessed::HeldElsewhere);
        }
        // Charged here, so a run with and without content read agree.
        let Some(left) = self.holes_left.checked_sub(stream.data - read) else {
            return NotAssessed(Unassessed::HoleBound);
        };
        self.holes_left = left;
        Recover(Source::Runs {
            runs,
            data: stream.data,
            valid: stream.valid,
        })
    }

    /// Whether clusters were read for `source` and every byte of them up to the
    /// valid length is zero. Stops at the first byte that is not, and reads
    /// nothing for a resident value, a hole or what was never written: those
    /// zeros are the file's own.
    pub fn zeros_only<R: EvidenceReader>(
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
            Source::Runs { runs, data, valid } => (runs, *data, *valid),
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
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evidence::tests::MemoryImage;
    use crate::hash::Sha256Hasher;
    use crate::ntfs_mft::MftLimits;
    use crate::ntfs_mft::tests::{CLUSTER, RECORD, boot, data, extent, image, mft_record};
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

    fn recovery(image: &mut MemoryImage, limits: RecoveryLimits) -> (Recovery, Mft) {
        let mft = open(image);
        let recovery = Recovery::new(image, &mft, &test_boot(), extent(), limits);
        (recovery, mft)
    }

    /// The verdicts for record `number`'s streams.
    fn judged(image: &mut MemoryImage, number: u64, limits: RecoveryLimits) -> Vec<Verdict> {
        let (mut recovery, mft) = recovery(image, limits);
        let record = mft.read_record(image, number).unwrap();
        recovery
            .decide(image, &record)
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
        let (recovery, _) = recovery(image, limits());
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
            let (recovery, _) = recovery(&mut image, limits());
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
    fn a_record_that_cannot_be_read_is_counted() {
        let mut torn = rec(FREED, &[one(100)]);
        torn[510] ^= 1;
        let mut image = volume(&[(8, torn)], &[]);
        assert_eq!(recovery(&mut image, limits()).0.unread(), 1);
    }

    #[test]
    fn what_is_not_read_as_stored_is_not_assessed() {
        let plain = resident(TYPE_DATA, 2, &[], b"inside");
        let listing = resident(TYPE_ATTRIBUTE_LIST, 1, &[], &[0; 8]);
        let cases = [
            (vec![unnamed_compressed(100)], Unassessed::Compressed),
            (vec![flagged(one(100), 0x4000)], Unassessed::Encrypted),
            (vec![flagged(plain.clone(), 0x4000)], Unassessed::Encrypted),
            (vec![listing.clone(), one(100)], Unassessed::AttributeList),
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
            let (_, mft) = recovery(&mut image, limits());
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
        let mut recovery = Recovery::new(reader, &mft, boot, extent(), bound);
        let record = mft.read_record(reader, 8).unwrap();
        recovery.decide(reader, &record).remove(0).verdict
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
        let mut recovery = Recovery::new(&mut image, &mft, &boot, extent(), limits());
        let mut decide = |number| {
            let record = mft.read_record(&mut image, number).unwrap();
            recovery.decide(&mut image, &record).remove(0).verdict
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
            let mut recovery = Recovery::new(&mut image, &mft, &boot, extent(), limits());
            let record = mft.read_record(&mut image, 8).unwrap();
            assert_eq!(
                recovery.decide(&mut image, &record)[0].verdict,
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
        let (mut recovery, mft) = recovery(&mut image, limits);
        let mut decide = |number| {
            let record = mft.read_record(&mut image, number).unwrap();
            recovery.decide(&mut image, &record).remove(0).verdict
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
        let mut recovery = Recovery::new(&mut image, &mft, &boot, extent(), limits());
        let record = mft.read_record(&mut image, 8).unwrap();
        assert_eq!(
            recovery.decide(&mut image, &record)[0].verdict,
            Verdict::NotAssessed(Unassessed::TooManyClusters)
        );
    }

    #[test]
    fn the_bytes_for_holes_are_bounded_by_the_image_and_an_allowance() {
        assert_eq!(RecoveryLimits::new(5).hole_bytes, 5 + HOLE_ALLOWANCE);
    }

    #[test]
    fn the_file_name_is_made_of_integers() {
        let decision = Decision {
            record: 73,
            sequence: 2,
            attribute: Some(4),
            verdict: Verdict::NotAssessed(Unassessed::Encrypted),
        };
        assert_eq!(decision.file_name(1), "p1-r73-s2-a4.bin");
    }
}
