//! The NTFS master file table: finding `$MFT`, checking it, and reading any
//! record from it (stage S1, `ADR-0033`).
//!
//! Record 0 is read where the boot sector says and must be `$MFT`'s own; its
//! unnamed `$DATA` run list maps every other record. Where that list does not
//! fit record 0, its `$ATTRIBUTE_LIST` names the records holding the further
//! pieces, which are followed in order; a piece that cannot be believed ends
//! the map there (`ADR-0041`). Nothing else inside a record is interpreted and
//! nothing is decompressed. An `$MFT` whose record 0 cannot be followed is
//! refused, not guessed at. Every offset is built with checked arithmetic, and
//! a record is read piecewise because it may span two runs.

use std::fmt;
use std::ops::Range;

use crate::error::Error;
use crate::evidence::EvidenceReader;
use crate::filesystem::{VolumeExtent, le_u16, le_u32, le_u64};
use crate::ntfs_boot::NtfsBootSector;
use crate::ntfs_record::{
    ATTRIBUTE_COMPRESSED, ATTRIBUTE_ENCRYPTED, ATTRIBUTE_SPARSE, AttributeError, Body, MftRecord,
    RecordError, TYPE_ATTRIBUTE_LIST, TYPE_DATA,
};
use crate::ntfs_runs::{DataRun, RunError, decode_runs};

/// The most runs `$MFT`'s data may hold, over all its pieces. The project's
/// choice, not a limit of the format: a later piece that passes it ends the
/// map, and record 0's piece past it refuses the volume.
pub const MAX_MFT_RUNS: usize = 4096;

/// The most bytes an `$ATTRIBUTE_LIST` holds (ntfs-3g's `layout.h`).
const MAX_LIST_BYTES: u64 = 256 * 1024;

/// A list entry's fixed fields.
const LIST_ENTRY_BYTES: usize = 26;

/// Bounds of the project's own, which a test makes small.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MftLimits {
    pub runs: usize,
}

impl Default for MftLimits {
    fn default() -> Self {
        Self { runs: MAX_MFT_RUNS }
    }
}

/// The first check `$MFT` failed.
#[derive(Debug)]
pub enum MftOpenError {
    /// Record 0 could not be read: the evidence failed, which says nothing
    /// about the volume.
    Unreadable(Error),
    /// An offset or size that does not fit 64 bits.
    Offset,
    Record(RecordError),
    Attribute(AttributeError),
    NotInUse,
    NotBase,
    /// The unnamed `$DATA` is absent, resident, not from cluster 0 or
    /// compressed, encrypted or sparse; `why` says which.
    Data {
        why: &'static str,
        value: u64,
    },
    Runs(RunError),
    NoRuns,
    /// The first run is sparse, starts elsewhere than the boot sector says or
    /// does not hold record 0 (read in one piece); `why` says which.
    FirstRun {
        why: &'static str,
        found: u64,
        expected: u64,
    },
    /// The allocation is not its clusters' bytes or exceeds the volume.
    Allocation {
        why: &'static str,
        allocated: u64,
        limit: u64,
    },
    /// No whole record, or more than a record number names.
    RecordCount {
        why: &'static str,
        count: u64,
    },
    RunsOverlap,
}

impl fmt::Display for MftOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(e) => write!(f, "record 0 could not be read: {e}"),
            Self::Offset => f.write_str("an $MFT offset does not fit 64 bits"),
            Self::Record(e) => write!(f, "$MFT record 0: {e}"),
            Self::Attribute(e) => write!(f, "$MFT record 0: {e}"),
            Self::NotInUse => f.write_str("$MFT record 0 is not in use"),
            Self::NotBase => f.write_str("$MFT record 0 names a base record"),
            Self::Data { why, value } => write!(f, "$MFT's unnamed $DATA {why} ({value})"),
            Self::Runs(e) => write!(f, "$MFT's run list: {e}"),
            Self::NoRuns => f.write_str("$MFT's $DATA has no runs"),
            Self::FirstRun {
                why,
                found,
                expected,
            } => write!(
                f,
                "$MFT's first run {why} (found {found}, expected {expected})"
            ),
            Self::Allocation {
                why,
                allocated,
                limit,
            } => write!(f, "$MFT's allocation of {allocated} bytes {why} ({limit})"),
            Self::RecordCount { why, count } => write!(f, "$MFT's record count {why} ({count})"),
            Self::RunsOverlap => f.write_str("two of $MFT's runs cover the same clusters"),
        }
    }
}

/// Why a record could not be read.
#[derive(Debug)]
pub enum ReadRecordError {
    OutOfRange {
        number: u64,
        record_count: u64,
    },
    /// The record lies past where `$MFT`'s map breaks off.
    NotMapped {
        number: u64,
    },
    /// The record was never written: it lies past `$MFT`'s valid data
    /// length, which reads as zeros, or in a sparse run.
    Unwritten {
        number: u64,
        why: &'static str,
    },
    Offset,
    Unreadable(Error),
    Record(RecordError),
}

impl fmt::Display for ReadRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange {
                number,
                record_count,
            } => write!(f, "record {number} of {record_count}"),
            Self::NotMapped { number } => {
                write!(f, "record {number} is past where $MFT's map breaks off")
            }
            Self::Unwritten { number, why } => write!(f, "record {number} {why}"),
            Self::Offset => f.write_str("a record offset does not fit 64 bits"),
            Self::Unreadable(e) => write!(f, "record could not be read: {e}"),
            Self::Record(e) => write!(f, "{e}"),
        }
    }
}

/// What the report states about an `$MFT`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MftSummary {
    pub record_bytes: u32,
    pub record_count: u64,
    pub data_bytes: u64,
    pub valid_bytes: u64,
    pub run_count: usize,
    pub first_lcn: u64,
    pub first_run_clusters: u64,
    /// The records, from 0, that the pieces followed map whole.
    pub mapped_count: u64,
    /// The records that hold the map.
    pub map_records: u32,
    /// Why the map breaks off, and at which record (0 for the list itself).
    pub broken: Option<(&'static str, u64)>,
}

/// A checked `$MFT`, from which records are read.
#[derive(Debug)]
pub struct Mft {
    runs: Vec<DataRun>,
    volume_start: u64,
    cluster_bytes: u64,
    record_bytes: u32,
    record_count: u64,
    data_size: u64,
    valid_size: u64,
    mapped_count: u64,
    map_records: u32,
    broken: Option<(&'static str, u64)>,
}

/// Two runs of `runs` that have clusters name one cluster.
fn overlapping(runs: &[DataRun]) -> bool {
    let mut spans: Vec<(u64, u64)> = runs
        .iter()
        .filter_map(|run| run.lcn.map(|lcn| (lcn, run.length)))
        .collect();
    spans.sort_unstable();
    spans.windows(2).any(|pair| {
        pair[0]
            .0
            .checked_add(pair[0].1)
            .is_none_or(|end| end > pair[1].0)
    })
}

/// The unnamed `$DATA` entries of an `$ATTRIBUTE_LIST`: each piece's first
/// cluster, record number and sequence. Every entry must parse.
fn parse_list(mut list: &[u8]) -> Result<Vec<(u64, u64, u16)>, &'static str> {
    let mut pieces = Vec::new();
    while !list.is_empty() {
        let length = match list.len() {
            0..LIST_ENTRY_BYTES => 0,
            _ => usize::from(le_u16(list, 4)),
        };
        if length < LIST_ENTRY_BYTES || length % 8 != 0 || length > list.len() {
            return Err("an $ATTRIBUTE_LIST entry does not parse");
        }
        if le_u32(list, 0) == TYPE_DATA && list[6] == 0 {
            let reference = le_u64(list, 16);
            let number = reference & 0xFFFF_FFFF_FFFF;
            pieces.push((le_u64(list, 8), number, (reference >> 48) as u16));
        }
        list = &list[length..];
    }
    Ok(pieces)
}

impl Mft {
    /// Reads and checks `$MFT`'s own record, and its run list.
    pub fn open<R: EvidenceReader>(
        reader: &mut R,
        boot: &NtfsBootSector,
        extent: VolumeExtent,
        limits: MftLimits,
    ) -> Result<Self, MftOpenError> {
        use MftOpenError as E;
        // At most 4096 * 2^12 (the boot sector bounds the cluster at 2 MiB).
        let cluster_bytes = u64::from(boot.bytes_per_sector) * u64::from(boot.sectors_per_cluster);
        let volume_start = extent.start_byte().ok_or(E::Offset)?;
        let at = boot
            .mft_cluster
            .checked_mul(cluster_bytes)
            .and_then(|offset| offset.checked_add(volume_start))
            .ok_or(E::Offset)?;
        let mut bytes = vec![0u8; usize::try_from(boot.mft_record_bytes).map_err(|_| E::Offset)?];
        reader
            .read_exact_at(at, &mut bytes)
            .map_err(E::Unreadable)?;
        // Whatever number it states: its run list is checked to start here.
        let record = MftRecord::parse_anywhere(0, bytes).map_err(E::Record)?;

        if !record.header.in_use() {
            return Err(E::NotInUse);
        }
        if record.header.base.is_some() {
            return Err(E::NotBase);
        }
        let (mut data, mut list) = (None, None);
        for attribute in record.attributes() {
            let attribute = attribute.map_err(E::Attribute)?;
            match attribute.type_code {
                TYPE_ATTRIBUTE_LIST if list.is_none() => list = Some(attribute.body),
                TYPE_DATA if attribute.name.is_empty() && data.is_none() => data = Some(attribute),
                _ => {}
            }
        }
        let no_data = |why, value| E::Data { why, value };
        let data = data.ok_or(no_data("is absent", 0))?;
        let Body::NonResident(stream) = data.body else {
            return Err(no_data("is resident", 0));
        };
        if stream.start_vcn != 0 {
            return Err(no_data("does not start at cluster 0", stream.start_vcn));
        }
        if data.flags & (ATTRIBUTE_COMPRESSED | ATTRIBUTE_ENCRYPTED | ATTRIBUTE_SPARSE) != 0 {
            return Err(no_data(
                "is compressed, encrypted or sparse",
                u64::from(data.flags),
            ));
        }

        let runs = decode_runs(
            stream.run_list,
            stream.start_vcn,
            stream.end_vcn,
            boot.cluster_count,
            limits.runs,
        )
        .map_err(E::Runs)?;
        let first = runs.first().ok_or(E::NoRuns)?;
        let first_run = |why, found, expected| E::FirstRun {
            why,
            found,
            expected,
        };
        match first.lcn {
            None => return Err(first_run("is sparse", 0, boot.mft_cluster)),
            Some(lcn) if lcn != boot.mft_cluster => {
                return Err(first_run(
                    "is not at the boot sector's cluster",
                    lcn,
                    boot.mft_cluster,
                ));
            }
            Some(_) => {}
        }
        let first_bytes = first.length.checked_mul(cluster_bytes).ok_or(E::Offset)?;
        let record_bytes = u64::from(boot.mft_record_bytes);
        if first_bytes < record_bytes {
            return Err(first_run(
                "does not hold record 0",
                first_bytes,
                record_bytes,
            ));
        }

        // The runs end at the attribute's last cluster (the decoder checked),
        // so its allocation is that many clusters, within the volume; with a
        // list, further records may hold the rest of it.
        let covered = stream.end_vcn.checked_add(1).ok_or(E::Offset)?;
        let expected = covered.checked_mul(cluster_bytes).ok_or(E::Offset)?;
        let allocation = |why, limit| E::Allocation {
            why,
            allocated: stream.allocated,
            limit,
        };
        let rest = list.is_some()
            && stream.allocated > expected
            && stream.allocated.is_multiple_of(cluster_bytes);
        if stream.allocated != expected && !rest {
            return Err(allocation("is not its clusters' bytes", expected));
        }
        let volume_bytes = boot
            .cluster_count
            .checked_mul(cluster_bytes)
            .ok_or(E::Offset)?;
        if stream.allocated > volume_bytes {
            return Err(allocation("exceeds the volume", volume_bytes));
        }
        let record_count = stream.data / record_bytes;
        let count = |why| E::RecordCount {
            why,
            count: record_count,
        };
        if record_count == 0 {
            return Err(count("holds no whole record"));
        }
        if record_count > u64::from(u32::MAX) {
            return Err(count("is more than a record number names"));
        }

        // A hostile `$MFT` could map two records onto the same clusters.
        if overlapping(&runs) {
            return Err(E::RunsOverlap);
        }

        let mut mft = Self {
            runs,
            volume_start,
            cluster_bytes,
            record_bytes: boot.mft_record_bytes,
            record_count,
            data_size: stream.data,
            valid_size: stream.valid,
            mapped_count: record_count,
            map_records: 1,
            broken: None,
        };
        let total = stream.allocated / cluster_bytes;
        if let Some(list) = list
            && covered < total
        {
            let base = record.header.sequence;
            let clusters = boot.cluster_count;
            mft.follow(reader, list, base, covered..total, clusters, limits.runs);
        }
        Ok(mft)
    }

    /// Adds the further pieces `list` names, from cluster `missing.start`
    /// while clusters are missing. Where one cannot be followed the map breaks
    /// off and says why (`ADR-0041` Decision C).
    fn follow<R: EvidenceReader>(
        &mut self,
        reader: &mut R,
        list: Body<'_>,
        base: u16,
        missing: Range<u64>,
        volume_clusters: u64,
        limit: usize,
    ) {
        let (mut covered, total) = (missing.start, missing.end);
        let mut holders = vec![0];
        let pieces = self.read_list(reader, list, volume_clusters, limit);
        while covered < total {
            // At most `record_count`: the data size is within the allocation.
            let mapped = covered.saturating_mul(self.cluster_bytes) / u64::from(self.record_bytes);
            self.mapped_count = mapped.min(self.record_count);
            let next = pieces.as_ref().map_err(|&why| (why, 0)).and_then(|pieces| {
                pieces
                    .iter()
                    .find(|piece| piece.0 == covered)
                    .ok_or(("the list names no piece from the next cluster", 0))
            });
            let added = next.and_then(|&(_, number, sequence)| {
                let wanted = (base, sequence);
                self.piece(
                    reader,
                    number,
                    wanted,
                    covered..total,
                    volume_clusters,
                    limit,
                )
                .map(|runs| (number, runs))
                .map_err(|why| (why, number))
            });
            match added {
                Ok((number, runs)) => {
                    covered += runs.iter().map(|run| run.length).sum::<u64>();
                    self.runs.extend(runs);
                    if !holders.contains(&number) {
                        holders.push(number);
                    }
                }
                Err(broken) => {
                    self.broken = Some(broken);
                    break;
                }
            }
        }
        if covered == total {
            self.mapped_count = self.record_count;
        }
        self.map_records = u32::try_from(holders.len()).unwrap_or(u32::MAX);
    }

    /// The list's entries for the unnamed `$DATA`.
    fn read_list<R: EvidenceReader>(
        &self,
        reader: &mut R,
        list: Body<'_>,
        volume_clusters: u64,
        limit: usize,
    ) -> Result<Vec<(u64, u64, u16)>, &'static str> {
        let stream = match list {
            Body::Resident { value } => return parse_list(value),
            Body::NonResident(stream) => stream,
        };
        if stream.data > MAX_LIST_BYTES {
            return Err("the $ATTRIBUTE_LIST is over 262144 bytes");
        }
        if stream.start_vcn != 0 || stream.valid != stream.data {
            return Err("the $ATTRIBUTE_LIST is not whole");
        }
        let runs = decode_runs(stream.run_list, 0, stream.end_vcn, volume_clusters, limit)
            .map_err(|_| "the $ATTRIBUTE_LIST's run list is refused")?;
        // At most `MAX_LIST_BYTES`.
        let mut bytes = vec![0u8; stream.data as usize];
        read_runs(
            reader,
            &runs,
            self.volume_start,
            self.cluster_bytes,
            0,
            &mut bytes,
        )
        .map_err(|_| "the $ATTRIBUTE_LIST could not be read")?;
        parse_list(&bytes)
    }

    /// The runs of the piece that record `number` holds from cluster
    /// `missing.start`, believed on its own evidence (`ADR-0041` Decision B).
    fn piece<R: EvidenceReader>(
        &self,
        reader: &mut R,
        number: u64,
        (base, sequence): (u16, u16),
        missing: Range<u64>,
        volume_clusters: u64,
        limit: usize,
    ) -> Result<Vec<DataRun>, &'static str> {
        use ReadRecordError as E;
        // Whatever number it states: what it holds is checked below.
        let record = self.read_anywhere(reader, number).map_err(|e| match e {
            E::OutOfRange { .. } | E::NotMapped { .. } => "its record is outside the part mapped",
            E::Unreadable(_) => "its record could not be read",
            _ => "its record is not a readable record",
        })?;
        let header = record.header;
        if !header.in_use() {
            return Err("its record is not in use");
        }
        if header.base != Some((0, base)) {
            return Err("its record's base is not $MFT's record");
        }
        if header.sequence != sequence {
            return Err("its record's sequence is not the list's");
        }
        let (flags, stream) = record
            .attributes()
            .map_while(Result::ok)
            .find_map(|a| match a.body {
                Body::NonResident(stream)
                    if a.type_code == TYPE_DATA
                        && a.name.is_empty()
                        && stream.start_vcn == missing.start =>
                {
                    Some((a.flags, stream))
                }
                _ => None,
            })
            .ok_or("its record holds no $DATA from the next cluster")?;
        if flags & (ATTRIBUTE_COMPRESSED | ATTRIBUTE_ENCRYPTED | ATTRIBUTE_SPARSE) != 0 {
            return Err("its $DATA is compressed, encrypted or sparse");
        }
        let left = limit.saturating_sub(self.runs.len());
        let runs = decode_runs(
            stream.run_list,
            stream.start_vcn,
            stream.end_vcn,
            volume_clusters,
            left,
        )
        .map_err(|e| match e {
            RunError::TooManyRuns { .. } => "the bound on runs is passed",
            _ => "its run list is refused",
        })?;
        // The decoder accepts an empty piece, which would not move on.
        if runs.is_empty() {
            return Err("its piece holds no cluster");
        }
        if stream.end_vcn >= missing.end {
            return Err("its piece passes the allocation");
        }
        if overlapping(&[self.runs.as_slice(), &runs].concat()) {
            return Err("its piece covers clusters already mapped");
        }
        Ok(runs)
    }

    pub fn summary(&self) -> MftSummary {
        let first = self.runs.first();
        MftSummary {
            record_bytes: self.record_bytes,
            record_count: self.record_count,
            data_bytes: self.data_size,
            valid_bytes: self.valid_size,
            run_count: self.runs.len(),
            first_lcn: first.and_then(|run| run.lcn).unwrap_or(0),
            first_run_clusters: first.map_or(0, |run| run.length),
            mapped_count: self.mapped_count,
            map_records: self.map_records,
            broken: self.broken,
        }
    }

    /// Reads record `number`, checks it and applies its fixups.
    ///
    /// A record that lies partly past the valid data length is `Unwritten`:
    /// its tail was never written.
    pub fn read_record<R: EvidenceReader>(
        &self,
        reader: &mut R,
        number: u64,
    ) -> Result<MftRecord, ReadRecordError> {
        self.read_anywhere(reader, number)?
            .placed()
            .map_err(ReadRecordError::Record)
    }

    /// As [`Self::read_record`], for a record known by its `name`: one that
    /// states another number may be another file's, but not if it has the name.
    pub(crate) fn read_named<R: EvidenceReader>(
        &self,
        reader: &mut R,
        number: u64,
        name: &[u8],
    ) -> Result<MftRecord, ReadRecordError> {
        let record = self.read_anywhere(reader, number)?;
        if record.has_name(name) {
            return Ok(record);
        }
        record.placed().map_err(ReadRecordError::Record)
    }

    /// As [`Self::read_record`], but whatever number the record states.
    pub(crate) fn read_anywhere<R: EvidenceReader>(
        &self,
        reader: &mut R,
        number: u64,
    ) -> Result<MftRecord, ReadRecordError> {
        use ReadRecordError as E;
        if number >= self.record_count {
            return Err(E::OutOfRange {
                number,
                record_count: self.record_count,
            });
        }
        // Before the valid data: a record not mapped is never "unwritten".
        if number >= self.mapped_count {
            return Err(E::NotMapped { number });
        }
        let record_bytes = u64::from(self.record_bytes);
        let start = number.checked_mul(record_bytes).ok_or(E::Offset)?;
        let end = start.checked_add(record_bytes).ok_or(E::Offset)?;
        if end > self.valid_size {
            return Err(E::Unwritten {
                number,
                why: "is past the valid data",
            });
        }
        let mut bytes = vec![0u8; usize::try_from(self.record_bytes).map_err(|_| E::Offset)?];
        read_runs(
            reader,
            &self.runs,
            self.volume_start,
            self.cluster_bytes,
            start,
            &mut bytes,
        )
        .map_err(|e| match e {
            RunsReadError::Hole => E::Unwritten {
                number,
                why: "is in a sparse run",
            },
            RunsReadError::Offset => E::Offset,
            RunsReadError::Unreadable(e) => E::Unreadable(e),
        })?;
        MftRecord::parse_anywhere(number, bytes).map_err(E::Record)
    }
}

pub(crate) enum RunsReadError {
    /// The position is in a sparse run or past the last one.
    Hole,
    Offset,
    Unreadable(Error),
}

/// Fills `bytes` from `position` of the stream that `runs` maps, which cover
/// its clusters from 0 without a gap, in order.
pub(crate) fn read_runs<R: EvidenceReader>(
    reader: &mut R,
    runs: &[DataRun],
    volume_start: u64,
    cluster_bytes: u64,
    position: u64,
    bytes: &mut [u8],
) -> Result<(), RunsReadError> {
    use RunsReadError as E;
    let mut done = 0usize;
    while done < bytes.len() {
        let at = position.checked_add(done as u64).ok_or(E::Offset)?;
        let (vcn, within) = (at / cluster_bytes, at % cluster_bytes);
        let index = runs.partition_point(|run| run.vcn + run.length <= vcn);
        let run = runs.get(index).ok_or(E::Hole)?;
        let lcn = run.lcn.ok_or(E::Hole)?;
        let left = (run.vcn + run.length - vcn)
            .checked_mul(cluster_bytes)
            .ok_or(E::Offset)?
            - within;
        let piece = usize::try_from(left).map_or(bytes.len() - done, |l| l.min(bytes.len() - done));
        let source = (lcn + (vcn - run.vcn))
            .checked_mul(cluster_bytes)
            .and_then(|offset| offset.checked_add(within))
            .and_then(|offset| offset.checked_add(volume_start))
            .ok_or(E::Offset)?;
        reader
            .read_exact_at(source, &mut bytes[done..done + piece])
            .map_err(E::Unreadable)?;
        done += piece;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evidence::tests::MemoryImage;
    use crate::ntfs_record::tests::{non_resident_attribute, record, resident};
    use crate::ntfs_runs::tests::{list, run};

    pub(crate) const CLUSTER: u64 = 4096;
    pub(crate) const RECORD: usize = 1024;
    const START_LBA: u64 = 61;

    /// A boot sector of 512-byte sectors, `cluster_sectors` per cluster,
    /// records of `record_bytes`, and `$MFT` at `mft_cluster`.
    pub(crate) fn boot(
        cluster_sectors: u32,
        record_bytes: u32,
        mft_cluster: u64,
    ) -> NtfsBootSector {
        NtfsBootSector {
            bytes_per_sector: 512,
            sectors_per_cluster: cluster_sectors,
            total_sectors: 1 << 30,
            cluster_count: (1 << 30) / u64::from(cluster_sectors),
            mft_cluster,
            mft_mirror_cluster: mft_cluster.saturating_add(1),
            mft_record_bytes: record_bytes,
            index_record_bytes: 4096,
            volume_serial: 0,
        }
    }

    pub(crate) fn extent() -> VolumeExtent {
        VolumeExtent {
            start_lba: START_LBA,
            sector_count: 1 << 30,
        }
    }

    /// `$MFT`'s record 0 with `data` for its `$DATA`, in use.
    pub(crate) fn mft_record(data: Vec<u8>) -> Vec<u8> {
        record(RECORD, 1, &[data])
    }

    /// `$MFT`'s unnamed `$DATA` for `clusters` clusters of 4096 bytes at
    /// cluster 4, holding `records` records.
    pub(crate) fn data(clusters: u64, records: u64) -> Vec<u8> {
        non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, clusters - 1),
            (
                clusters * CLUSTER,
                records * RECORD as u64,
                records * RECORD as u64,
            ),
            &list(&[run(clusters, Some(4))]),
        )
    }

    /// An image holding `bytes` at volume cluster `lcn`.
    pub(crate) fn image(parts: &[(u64, &[u8])]) -> MemoryImage {
        let mut image = MemoryImage::new((START_LBA + (1 << 30)) * 512);
        for (lcn, bytes) in parts {
            image.write(START_LBA * 512 + lcn * CLUSTER, bytes);
        }
        image
    }

    /// A volume whose `$MFT` is `n` records, record 0 first, at cluster 4.
    pub(crate) fn volume(n: u64) -> MemoryImage {
        let mut mft = mft_record(data(1, n));
        for number in 1..n {
            mft.extend(record(
                RECORD,
                1,
                &[resident(0x10, 0, &[], &[number as u8; 4])],
            ));
        }
        image(&[(4, &mft)])
    }

    fn open(image: &mut MemoryImage) -> Result<Mft, MftOpenError> {
        Mft::open(
            image,
            &boot(8, RECORD as u32, 4),
            extent(),
            MftLimits::default(),
        )
    }

    fn open_record0(record0: Vec<u8>) -> Result<Mft, MftOpenError> {
        open(&mut image(&[(4, &record0)]))
    }

    #[test]
    fn a_wrong_number_in_record_0_does_not_cost_the_volume() {
        let mut record0 = mft_record(data(1, 4));
        record0[0x2C] = 9;
        assert!(open_record0(record0).is_ok());
    }

    #[test]
    fn a_valid_mft_opens_and_reports_its_runs() {
        let mft = open(&mut volume(4)).unwrap();
        assert_eq!(
            mft.summary(),
            MftSummary {
                record_bytes: 1024,
                record_count: 4,
                data_bytes: 4096,
                valid_bytes: 4096,
                run_count: 1,
                first_lcn: 4,
                first_run_clusters: 1,
                mapped_count: 4,
                map_records: 1,
                broken: None,
            }
        );
    }

    #[test]
    fn records_are_read_by_number_and_fixed_up() {
        let mut image = volume(4);
        let mft = open(&mut image).unwrap();
        for number in 1..4 {
            let record = mft.read_record(&mut image, number).unwrap();
            assert_eq!(record.number, number);
            let attribute = record.attributes().next().unwrap().unwrap();
            assert!(matches!(attribute.body, Body::Resident { value } if value[0] == number as u8));
        }
    }

    #[test]
    fn a_record_past_the_count_is_out_of_range() {
        let mut image = volume(4);
        let mft = open(&mut image).unwrap();
        assert!(matches!(
            mft.read_record(&mut image, 4),
            Err(ReadRecordError::OutOfRange {
                number: 4,
                record_count: 4
            })
        ));
        assert!(mft.read_record(&mut image, u64::MAX).is_err());
    }

    #[test]
    fn a_record_of_zeros_is_unused_and_a_failed_read_is_not() {
        // Records 1 and 2 are zeros: the `$MFT` bytes stop at record 0.
        let mut mft_bytes = mft_record(data(1, 4));
        mft_bytes.resize(3 * RECORD, 0);
        let mut blank = image(&[(4, &mft_bytes)]);
        let mft = open(&mut blank).unwrap();
        assert!(matches!(
            mft.read_record(&mut blank, 2),
            Err(ReadRecordError::Record(RecordError::Unused))
        ));
        // The evidence ends inside record 3.
        let mut short = MemoryImage::new(START_LBA * 512 + 4 * CLUSTER + 3 * 1024 + 100);
        short.write(START_LBA * 512 + 4 * CLUSTER, &mft_bytes);
        assert!(matches!(
            mft.read_record(&mut short, 3),
            Err(ReadRecordError::Unreadable(_))
        ));
    }

    /// Record 0 with one edit, or its `$DATA` replaced.
    fn refused(record0: Vec<u8>) -> MftOpenError {
        open_record0(record0).unwrap_err()
    }

    /// `$DATA` of `clusters` clusters from the runs `runs`, sizes 4096.
    fn data_of(runs: &[Vec<u8>], clusters: u64) -> Vec<u8> {
        let sizes = (clusters * CLUSTER, 4096, 4096);
        non_resident_attribute(TYPE_DATA, &[], (0, clusters - 1), sizes, &list(runs))
    }

    /// `$DATA` of record 0 carrying `flag`, with the longer header a flagged
    /// first extent has.
    fn flagged(flag: u16) -> Vec<u8> {
        let mut a = data(1, 4);
        a[0x0C..0x0E].copy_from_slice(&flag.to_le_bytes());
        a.resize(a.len() + 8, 0);
        let length = a.len() as u32;
        a[4..8].copy_from_slice(&length.to_le_bytes());
        let run_at = u16::from_le_bytes([a[0x20], a[0x21]]) + 8;
        a[0x20..0x22].copy_from_slice(&run_at.to_le_bytes());
        let list_start = usize::from(run_at);
        a.copy_within(list_start - 8..list_start - 8 + 4, list_start);
        a
    }

    /// Every way record 0 can fail, each refused for its own reason: the
    /// boot sector it is read with, record 0's bytes, and what the refusal
    /// must say.
    #[test]
    fn every_way_record_0_can_fail_is_refused_for_its_own_reason() {
        let standard = || boot(8, RECORD as u32, 4);
        let with = |attributes: &[Vec<u8>]| record(RECORD, 1, attributes);
        let plain = |flags| record(RECORD, flags, &[data(1, 4)]);
        // Byte 0x20 is not a sector's last two bytes, so the seal still holds.
        let mut based = plain(1);
        based[0x20] = 5;
        let named = non_resident_attribute(
            TYPE_DATA,
            &[b'a', 0],
            (0, 0),
            (4096, 1024, 1024),
            &list(&[run(1, Some(4))]),
        );
        let later =
            non_resident_attribute(TYPE_DATA, &[], (1, 1), (0, 0, 0), &list(&[run(1, Some(4))]));
        let mut over = data(1, 4);
        over[0x30..0x38].copy_from_slice(&9000u64.to_le_bytes());
        let mut mismatched = data(1, 4);
        mismatched[0x28..0x30].copy_from_slice(&8192u64.to_le_bytes());
        // One cluster on disk, then a sparse run as long as the volume.
        let volume = standard().cluster_count;
        let beyond = non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, volume),
            ((volume + 1) * CLUSTER, 4096, 4096),
            &list(&[run(1, Some(4)), run(volume, None)]),
        );
        let few = non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, 0),
            (4096, 100, 100),
            &list(&[run(1, Some(4))]),
        );
        // One cluster on disk and sparse clusters after it: 2^33 + 1 clusters.
        let sparse = 1u64 << 33;
        let size = (sparse + 1) * CLUSTER;
        let many = non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, sparse),
            (size, size, size),
            &list(&[run(1, Some(4)), run(sparse, None)]),
        );
        let mut huge = standard();
        huge.cluster_count = 1 << 34;
        // 512-byte clusters and 4096-byte records: 2 clusters are 1,024 bytes.
        let short = non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, 7),
            (4096, 4096, 4096),
            &list(&[run(2, Some(4)), run(6, Some(100))]),
        );
        // Clusters 4..6, then 3..5.
        let overlap = non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, 3),
            (4 * CLUSTER, 4096, 4096),
            &list(&[run(2, Some(4)), run(2, Some(-1))]),
        );

        // What each refusal's `Debug` must hold: its variant, or the reason a
        // merged variant carries. Two cases need another boot sector.
        let cases = [
            ("NotInUse", standard(), plain(0)),
            ("NotBase", standard(), based),
            ("is absent", standard(), with(&[])),
            ("is absent", standard(), with(&[named])),
            (
                "is resident",
                standard(),
                with(&[resident(TYPE_DATA, 0, &[], &[1])]),
            ),
            ("does not start at cluster 0", standard(), with(&[later])),
            (
                "is compressed, encrypted or sparse",
                standard(),
                with(&[flagged(0x0001)]),
            ),
            (
                "is compressed, encrypted or sparse",
                standard(),
                with(&[flagged(0x4000)]),
            ),
            (
                "is compressed, encrypted or sparse",
                standard(),
                with(&[flagged(0x8000)]),
            ),
            (
                "is not at the boot sector's cluster",
                standard(),
                mft_record(data_of(&[run(1, Some(9))], 1)),
            ),
            (
                "is sparse",
                standard(),
                mft_record(data_of(&[run(1, None), run(1, Some(4))], 2)),
            ),
            (
                "does not hold record 0",
                boot(1, 4096, 4),
                record(4096, 1, &[short]),
            ),
            ("Runs(", standard(), mft_record(data_of(&[], 1))),
            (
                "data size is over the allocation",
                standard(),
                mft_record(over),
            ),
            (
                "is not its clusters' bytes",
                standard(),
                mft_record(mismatched),
            ),
            ("exceeds the volume", standard(), mft_record(beyond)),
            ("holds no whole record", standard(), mft_record(few)),
            ("is more than a record number names", huge, mft_record(many)),
            ("RunsOverlap", standard(), mft_record(overlap)),
        ];
        for (expected, boot, record0) in cases {
            let cluster = u64::from(boot.bytes_per_sector) * u64::from(boot.sectors_per_cluster);
            let mut image = MemoryImage::new((START_LBA + (1 << 30)) * 512);
            image.write(START_LBA * 512 + boot.mft_cluster * cluster, &record0);
            let error = Mft::open(&mut image, &boot, extent(), MftLimits::default()).unwrap_err();
            assert!(
                format!("{error:?}").contains(expected),
                "{expected}: {error}"
            );
        }
    }

    #[test]
    fn more_runs_than_the_limit_are_refused() {
        let mut image = volume(4);
        assert!(matches!(
            Mft::open(
                &mut image,
                &boot(8, RECORD as u32, 4),
                extent(),
                MftLimits { runs: 0 }
            ),
            Err(MftOpenError::Runs(RunError::TooManyRuns { limit: 0 }))
        ));
    }

    #[test]
    fn a_record_split_across_two_runs_reads_as_one() {
        // 512-byte clusters, 1,024-byte records: 3 clusters at 8, 1 at 100;
        // record 1 is cluster 2 of the first run and cluster 0 of the second.
        let boot = boot(1, 1024, 8);
        let a = non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, 3),
            (2048, 2048, 2048),
            &list(&[run(3, Some(8)), run(1, Some(92))]),
        );
        let record0 = record(1024, 1, &[a]);
        let record1 = record(1024, 1, &[resident(0x10, 0, &[], &[0x5A; 4])]);
        let mut image = MemoryImage::new((START_LBA + 4096) * 512);
        let base = START_LBA * 512;
        image.write(base + 8 * 512, &record0);
        image.write(base + 10 * 512, &record1[..512]);
        image.write(base + 100 * 512, &record1[512..]);
        let mft = Mft::open(&mut image, &boot, extent(), MftLimits::default()).unwrap();
        let read = mft.read_record(&mut image, 1).unwrap();
        assert!(matches!(
            read.attributes().next().unwrap().unwrap().body,
            Body::Resident { value } if value[0] == 0x5A
        ));
    }

    #[test]
    fn a_record_in_a_sparse_run_or_past_the_valid_data_is_not_read() {
        let boot = boot(8, 1024, 4);
        let make = |valid: u64, runs: &[Vec<u8>]| {
            let a = non_resident_attribute(
                TYPE_DATA,
                &[],
                (0, 1),
                (2 * CLUSTER, 2 * CLUSTER, valid),
                &list(runs),
            );
            image(&[(4, &mft_record(a))])
        };
        let mut hole = make(2 * CLUSTER, &[run(1, Some(4)), run(1, None)]);
        let mft = Mft::open(&mut hole, &boot, extent(), MftLimits::default()).unwrap();
        assert!(matches!(
            mft.read_record(&mut hole, 4),
            Err(ReadRecordError::Unwritten {
                number: 4,
                why: "is in a sparse run"
            })
        ));
        let mut short = make(5 * 1024 + 1, &[run(2, Some(4))]);
        let mft = Mft::open(&mut short, &boot, extent(), MftLimits::default()).unwrap();
        assert!(matches!(
            mft.read_record(&mut short, 5),
            Err(ReadRecordError::Unwritten {
                number: 5,
                why: "is past the valid data"
            })
        ));
        assert!(!matches!(
            mft.read_record(&mut short, 4),
            Err(ReadRecordError::Unwritten { .. })
        ));
    }

    #[test]
    fn open_and_read_never_panic_on_a_truncated_image() {
        let mut bytes = mft_record(data(1, 4));
        for number in 1..4u8 {
            bytes.extend(record(RECORD, 1, &[resident(0x10, 0, &[], &[number; 4])]));
        }
        let start = START_LBA * 512 + 4 * CLUSTER;
        for len in (0..=4096u64).step_by(7) {
            let mut image = MemoryImage::new(start + len);
            image.write(start, &bytes[..usize::try_from(len).unwrap_or(0)]);
            if let Ok(mft) = open(&mut image) {
                for number in 0..5 {
                    let _ = mft.read_record(&mut image, number);
                }
            }
        }
    }

    #[test]
    fn a_torn_record_0_is_refused_not_misread() {
        let mut record0 = mft_record(data(1, 4));
        record0[1022] ^= 0xFF;
        assert!(matches!(
            refused(record0),
            MftOpenError::Record(RecordError::TornWrite { sector: 1 })
        ));
    }

    /// The extent's and the boot sector's fields are public: an offset no
    /// 64 bits hold is refused, never wrapped into a read of other bytes.
    #[test]
    fn an_offset_no_64_bits_hold_is_refused() {
        let mut image = volume(4);
        let far = VolumeExtent {
            start_lba: u64::MAX,
            sector_count: 1,
        };
        assert!(matches!(
            Mft::open(
                &mut image,
                &boot(8, RECORD as u32, 4),
                far,
                MftLimits::default()
            ),
            Err(MftOpenError::Offset)
        ));
        let beyond = boot(8, RECORD as u32, u64::MAX);
        assert!(matches!(
            Mft::open(&mut image, &beyond, extent(), MftLimits::default()),
            Err(MftOpenError::Offset)
        ));
    }

    #[test]
    fn an_unreadable_record_0_is_the_evidence_failing() {
        let mut image = MemoryImage::new(START_LBA * 512 + 4 * CLUSTER + 100);
        assert!(matches!(open(&mut image), Err(MftOpenError::Unreadable(_))));
    }

    // An `$MFT` in pieces (`ADR-0041`). Record 0, of sequence 7, maps cluster
    // 4 (records 0 to 3); record 1 holds the piece at cluster 6 (4 to 7) and
    // record 5, inside that piece, the one at cluster 8 (8 to 11).

    const SEQUENCE: u16 = 7;
    const BASE: u64 = (SEQUENCE as u64) << 48;

    /// A sealed record with sequence `sequence` and base reference `base`.
    pub(crate) fn extension(
        flags: u16,
        sequence: u16,
        base: u64,
        attributes: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut bytes = record(RECORD, flags, attributes);
        bytes[0x10..0x12].copy_from_slice(&sequence.to_le_bytes());
        bytes[0x20..0x28].copy_from_slice(&base.to_le_bytes());
        bytes
    }

    /// An entry of 32 bytes for the unnamed `$DATA` from cluster `vcn` in
    /// record `number`.
    pub(crate) fn entry(vcn: u64, number: u64, sequence: u16) -> Vec<u8> {
        let mut e = vec![0u8; 32];
        e[0..4].copy_from_slice(&TYPE_DATA.to_le_bytes());
        e[4] = 32;
        e[8..16].copy_from_slice(&vcn.to_le_bytes());
        e[16..24].copy_from_slice(&(number | u64::from(sequence) << 48).to_le_bytes());
        e
    }

    /// The `$DATA` of a further piece: clusters `vcns`, their runs `runs`.
    fn piece(vcns: (u64, u64), runs: &[Vec<u8>]) -> Vec<u8> {
        non_resident_attribute(TYPE_DATA, &[], vcns, (0, 0, 0), &list(runs))
    }

    /// Record 0's piece: one cluster at 4 of `total`.
    fn first_piece(total: u64) -> Vec<u8> {
        let bytes = total * CLUSTER;
        non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, 0),
            (bytes, bytes, bytes),
            &list(&[run(1, Some(4))]),
        )
    }

    fn filler() -> Vec<u8> {
        record(RECORD, 1, &[resident(0x10, 0, &[], &[9; 4])])
    }

    /// Record 1 holding `data`, as a piece must.
    fn holder(data: Vec<u8>) -> Vec<u8> {
        extension(1, 1, BASE, &[data])
    }

    fn second() -> Vec<u8> {
        holder(piece((1, 1), &[run(1, Some(6))]))
    }

    /// The volume, with record 0 holding `listing`, `total` clusters and
    /// `record1` for record 1.
    fn split(listing: Vec<u8>, total: u64, record1: Vec<u8>) -> MemoryImage {
        let record0 = extension(1, SEQUENCE, 0, &[listing, first_piece(total)]);
        let first = [record0, record1, filler(), filler()].concat();
        let third = holder(piece((2, 2), &[run(1, Some(8))]));
        let middle = [filler(), third, filler(), filler()].concat();
        let last = [filler(), filler(), filler(), filler()].concat();
        image(&[(4, &first), (6, &middle), (8, &last)])
    }

    fn resident_list(entries: &[Vec<u8>]) -> Vec<u8> {
        resident(TYPE_ATTRIBUTE_LIST, 0, &[], &entries.concat())
    }

    /// A list of `data` bytes, `valid` of them written, at cluster 20.
    fn list_at_20(data: u64, valid: u64) -> Vec<u8> {
        let clusters = data.div_ceil(CLUSTER);
        non_resident_attribute(
            TYPE_ATTRIBUTE_LIST,
            &[],
            (0, clusters - 1),
            (clusters * CLUSTER, data, valid),
            &list(&[run(clusters, Some(20))]),
        )
    }

    fn two_entries() -> Vec<Vec<u8>> {
        vec![entry(0, 0, SEQUENCE), entry(1, 1, 1)]
    }

    #[test]
    fn a_second_piece_is_followed_from_a_resident_or_a_non_resident_list() {
        // Two entries that are no piece: a named stream, another attribute.
        let mut named = entry(1, 6, 1);
        named[6] = 1;
        let mut other = entry(1, 6, 1);
        other[0] = 0xB0;
        let listed = [entry(0, 0, SEQUENCE), named, other, entry(1, 1, 1)];
        let entries = two_entries().concat();
        let resident = split(resident_list(&listed), 2, second());
        let length = entries.len() as u64;
        let mut outside = split(list_at_20(length, length), 2, second());
        outside.write(START_LBA * 512 + 20 * CLUSTER, &entries);
        for mut image in [resident, outside] {
            let mft = open(&mut image).unwrap();
            let summary = mft.summary();
            assert_eq!(
                (summary.run_count, summary.map_records, summary.mapped_count),
                (2, 2, 8)
            );
            assert_eq!(summary.broken, None);
            assert!(mft.read_record(&mut image, 7).is_ok());
        }
    }

    #[test]
    fn a_third_piece_is_read_through_the_second() {
        let entries = [entry(0, 0, SEQUENCE), entry(1, 1, 1), entry(2, 5, 1)];
        let mut image = split(resident_list(&entries), 3, second());
        let mft = open(&mut image).unwrap();
        let summary = mft.summary();
        assert_eq!(
            (summary.run_count, summary.map_records, summary.mapped_count),
            (3, 3, 12)
        );
        assert!(mft.read_record(&mut image, 11).is_ok());
    }

    #[test]
    fn a_wrong_number_in_a_pieces_record_does_not_end_the_map() {
        let mut holder = extension(1, 1, BASE, &[piece((1, 1), &[run(1, Some(6))])]);
        holder[0x2C] = 9;
        let list = resident_list(&[entry(0, 0, SEQUENCE), entry(1, 1, 1)]);
        let summary = open(&mut split(list, 2, holder)).unwrap().summary();
        assert_eq!((summary.broken, summary.mapped_count), (None, 8));
    }

    /// One record holding two pieces counts once.
    #[test]
    fn a_record_may_hold_two_pieces() {
        let both = [
            piece((1, 1), &[run(1, Some(6))]),
            piece((2, 2), &[run(1, Some(8))]),
        ];
        let entries = [entry(0, 0, SEQUENCE), entry(1, 1, 1), entry(2, 1, 1)];
        let holder = extension(1, 1, BASE, &both);
        let mut image = split(resident_list(&entries), 3, holder);
        let summary = open(&mut image).unwrap().summary();
        assert_eq!((summary.run_count, summary.map_records), (3, 2));
    }

    /// Record 5 is in the second piece, past the end of the evidence.
    #[test]
    fn a_piece_whose_record_cannot_be_read_ends_the_map() {
        let entries = [entry(0, 0, SEQUENCE), entry(1, 1, 1), entry(2, 5, 1)];
        let record0 = extension(1, SEQUENCE, 0, &[resident_list(&entries), first_piece(3)]);
        let first = [record0, second()].concat();
        let start = START_LBA * 512 + 4 * CLUSTER;
        let mut image = MemoryImage::new(start + CLUSTER);
        image.write(start, &first);
        let summary = open(&mut image).unwrap().summary();
        let why = "its record could not be read";
        assert_eq!(summary.broken, Some((why, 5)));
        assert_eq!(summary.mapped_count, 8);
    }

    /// Data shorter than what record 0 maps: no more records than it holds.
    #[test]
    fn a_broken_map_names_no_record_past_the_data() {
        let mut first = first_piece(2);
        first[0x30..0x38].copy_from_slice(&1024u64.to_le_bytes());
        first[0x38..0x40].copy_from_slice(&1024u64.to_le_bytes());
        let listed = resident_list(&[entry(0, 0, 0)]);
        let summary = open_record0(record(RECORD, 1, &[listed, first]))
            .unwrap()
            .summary();
        assert_eq!((summary.record_count, summary.mapped_count), (1, 1));
        assert!(summary.broken.is_some());
    }

    /// The list moved another attribute, so it is not read: record 0 maps all.
    #[test]
    fn a_list_beside_a_complete_map_opens() {
        let listed = resident(TYPE_ATTRIBUTE_LIST, 0, &[], &[0; 8]);
        let record0 = record(RECORD, 1, &[listed, data(1, 4)]);
        let summary = open_record0(record0).unwrap().summary();
        assert_eq!((summary.map_records, summary.broken), (1, None));
    }

    #[test]
    fn a_list_does_not_excuse_an_allocation_short_or_uneven() {
        for (clusters, allocated) in [(2, CLUSTER), (1, 2 * CLUSTER + 8)] {
            let mut first = non_resident_attribute(
                TYPE_DATA,
                &[],
                (0, clusters - 1),
                (0, 0, 0),
                &list(&[run(clusters, Some(4))]),
            );
            first[0x28..0x30].copy_from_slice(&allocated.to_le_bytes());
            first[0x30..0x38].copy_from_slice(&1024u64.to_le_bytes());
            first[0x38..0x40].copy_from_slice(&1024u64.to_le_bytes());
            let record0 = record(RECORD, 1, &[resident_list(&two_entries()), first]);
            assert!(matches!(
                open_record0(record0),
                Err(MftOpenError::Allocation { .. })
            ));
        }
    }

    /// The map breaks off after record 0's piece, for `why` at record `at`.
    fn breaks(mut image: MemoryImage, runs: usize, why: &str, at: u64) {
        let limits = MftLimits { runs };
        let boot = boot(8, RECORD as u32, 4);
        let mft = Mft::open(&mut image, &boot, extent(), limits).unwrap();
        let summary = mft.summary();
        assert_eq!(summary.broken, Some((why, at)), "{why}");
        assert_eq!(
            (summary.run_count, summary.map_records, summary.mapped_count),
            (1, 1, 4),
            "{why}"
        );
        assert!(mft.read_record(&mut image, 3).is_ok(), "{why}");
        assert!(
            matches!(
                mft.read_record(&mut image, 4),
                Err(ReadRecordError::NotMapped { number: 4 })
            ),
            "{why}"
        );
    }

    #[test]
    fn a_piece_that_cannot_be_believed_ends_the_map() {
        let data = || piece((1, 1), &[run(1, Some(6))]);
        let with_flags = |flags: u16| {
            let mut a = data();
            a[0x0C..0x0E].copy_from_slice(&flags.to_le_bytes());
            holder(a)
        };
        let named = non_resident_attribute(
            TYPE_DATA,
            &[b'a', 0],
            (1, 1),
            (0, 0, 0),
            &list(&[run(1, Some(6))]),
        );
        let mut torn = second();
        torn[1022] ^= 0xFF;
        let no_data = "its record holds no $DATA from the next cluster";
        let protected = "its $DATA is compressed, encrypted or sparse";
        let base = "its record's base is not $MFT's record";
        let cases = [
            ("its record is not in use", extension(0, 1, BASE, &[data()])),
            (base, extension(1, 1, BASE | 2, &[data()])),
            (base, extension(1, 1, 8 << 48, &[data()])),
            (
                "its record's sequence is not the list's",
                extension(1, 2, BASE, &[data()]),
            ),
            (no_data, holder(resident(0x10, 0, &[], &[0; 4]))),
            (no_data, holder(named)),
            (no_data, holder(resident(TYPE_DATA, 0, &[], &[1]))),
            (no_data, {
                let mut other = data();
                other[0] = 0xA0;
                holder(other)
            }),
            (no_data, holder(piece((2, 2), &[run(1, Some(6))]))),
            (protected, with_flags(0x0001)),
            (protected, with_flags(0x4000)),
            (protected, with_flags(0x8000)),
            ("its piece holds no cluster", holder(piece((1, 0), &[]))),
            (
                "its piece covers clusters already mapped",
                holder(piece((1, 1), &[run(1, Some(4))])),
            ),
            (
                "its piece passes the allocation",
                holder(piece((1, 2), &[run(2, Some(6))])),
            ),
            ("its run list is refused", holder(piece((1, 1), &[]))),
            ("its record is not a readable record", torn),
        ];
        for (why, record1) in cases {
            breaks(
                split(resident_list(&two_entries()), 2, record1),
                MAX_MFT_RUNS,
                why,
                1,
            );
        }
        let image = split(resident_list(&two_entries()), 2, second());
        breaks(image, 1, "the bound on runs is passed", 1);
    }

    #[test]
    fn a_list_that_cannot_be_followed_ends_the_map() {
        let followed = |entries: &[Vec<u8>]| split(resident_list(entries), 2, second());
        let first = || entry(0, 0, SEQUENCE);
        let none = "the list names no piece from the next cluster";
        let bad = "an $ATTRIBUTE_LIST entry does not parse";
        let with_length = |length: u8| {
            let mut e = entry(1, 1, 1);
            e[4] = length;
            e
        };
        breaks(followed(&[first()]), MAX_MFT_RUNS, none, 0);
        // A length of 0 would be met again for ever; 64 is past the end, 28
        // not a multiple of 8, and 8 bytes are no entry.
        // Whole but for its length: taken, it would be followed.
        let mut uneven = with_length(28);
        uneven.truncate(28);
        let short = [
            with_length(0),
            with_length(64),
            uneven,
            vec![0; 8],
            vec![0; 4],
        ];
        for bad_entry in short {
            breaks(followed(&[first(), bad_entry]), MAX_MFT_RUNS, bad, 0);
        }
        // Record 6 lies in the piece it is to map; record 0 has no base.
        let outside = "its record is outside the part mapped";
        breaks(
            followed(&[first(), entry(1, 6, 1)]),
            MAX_MFT_RUNS,
            outside,
            6,
        );
        breaks(
            followed(&[first(), entry(1, 0, SEQUENCE)]),
            MAX_MFT_RUNS,
            "its record's base is not $MFT's record",
            0,
        );

        let length = 64;
        let mut later = list_at_20(length, length);
        later[0x10] = 1;
        for (listing, why) in [
            (later, "the $ATTRIBUTE_LIST is not whole"),
            (
                list_at_20(MAX_LIST_BYTES + 8, MAX_LIST_BYTES + 8),
                "the $ATTRIBUTE_LIST is over 262144 bytes",
            ),
            (
                list_at_20(length, length - 8),
                "the $ATTRIBUTE_LIST is not whole",
            ),
        ] {
            let mut image = split(listing, 2, second());
            image.write(START_LBA * 512 + 20 * CLUSTER, &two_entries().concat());
            breaks(image, MAX_MFT_RUNS, why, 0);
        }
    }

    /// 512-byte clusters: record 0's 9 clusters end inside record 4, which is
    /// past the valid data too. It is not mapped, not never written.
    #[test]
    fn a_record_across_the_end_of_the_map_is_not_mapped() {
        let data = non_resident_attribute(
            TYPE_DATA,
            &[],
            (0, 8),
            (16 * 512, 16 * 512, 1024),
            &list(&[run(9, Some(8))]),
        );
        let record0 = record(RECORD, 1, &[resident_list(&[entry(0, 0, 0)]), data]);
        let mut image = MemoryImage::new((START_LBA + 4096) * 512);
        image.write((START_LBA + 8) * 512, &record0);
        let boot = boot(1, 1024, 8);
        let mft = Mft::open(&mut image, &boot, extent(), MftLimits::default()).unwrap();
        assert_eq!(mft.summary().mapped_count, 4);
        for number in [4, 7] {
            assert!(matches!(
                mft.read_record(&mut image, number),
                Err(ReadRecordError::NotMapped { .. })
            ));
        }
    }
}
