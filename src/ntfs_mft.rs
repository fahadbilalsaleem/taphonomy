//! The NTFS master file table: finding `$MFT`, checking it, and reading any
//! record from it (stage S1, `ADR-0033`).
//!
//! Record 0 is read where the boot sector says and must be `$MFT`'s own; its
//! unnamed `$DATA` run list maps every other record. Nothing inside a record
//! is interpreted, no `$ATTRIBUTE_LIST` is followed and nothing is
//! decompressed: those are later stages'. An `$MFT` this stage cannot follow
//! is refused, not guessed at. Every offset is built with checked
//! arithmetic, and a record is read piecewise because it may span two runs.

use std::fmt;

use crate::error::Error;
use crate::evidence::EvidenceReader;
use crate::filesystem::VolumeExtent;
use crate::ntfs_boot::NtfsBootSector;
use crate::ntfs_record::{
    ATTRIBUTE_COMPRESSED, ATTRIBUTE_ENCRYPTED, ATTRIBUTE_SPARSE, AttributeError, Body, MftRecord,
    RecordError, TYPE_ATTRIBUTE_LIST, TYPE_DATA,
};
use crate::ntfs_runs::{DataRun, RunError, decode_runs};

/// The most runs `$MFT`'s data may hold. The project's choice, not a limit of
/// the format: a 4096-byte record holds at most 2,016 runs, so this guards a
/// decoder defect and a larger record size.
pub const MAX_MFT_RUNS: usize = 4096;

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
    /// `$MFT` described by more than one record: not followed.
    AttributeList,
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
            Self::AttributeList => {
                f.write_str("$MFT has an $ATTRIBUTE_LIST, which is not followed")
            }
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
        let record = MftRecord::parse(0, bytes).map_err(E::Record)?;

        if !record.header.in_use() {
            return Err(E::NotInUse);
        }
        if record.header.base.is_some() {
            return Err(E::NotBase);
        }
        let mut data = None;
        for attribute in record.attributes() {
            let attribute = attribute.map_err(E::Attribute)?;
            match attribute.type_code {
                TYPE_ATTRIBUTE_LIST => return Err(E::AttributeList),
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
        // so its allocation is that many clusters, within the volume.
        let expected = stream
            .end_vcn
            .checked_add(1)
            .and_then(|clusters| clusters.checked_mul(cluster_bytes))
            .ok_or(E::Offset)?;
        let allocation = |why, limit| E::Allocation {
            why,
            allocated: stream.allocated,
            limit,
        };
        if stream.allocated != expected {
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
        let mut spans: Vec<(u64, u64)> = runs
            .iter()
            .filter_map(|run| run.lcn.map(|lcn| (lcn, run.length)))
            .collect();
        spans.sort_unstable();
        if spans.windows(2).any(|pair| {
            pair[0]
                .0
                .checked_add(pair[0].1)
                .is_none_or(|end| end > pair[1].0)
        }) {
            return Err(E::RunsOverlap);
        }

        Ok(Self {
            runs,
            volume_start,
            cluster_bytes,
            record_bytes: boot.mft_record_bytes,
            record_count,
            data_size: stream.data,
            valid_size: stream.valid,
        })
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
        use ReadRecordError as E;
        if number >= self.record_count {
            return Err(E::OutOfRange {
                number,
                record_count: self.record_count,
            });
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
        MftRecord::parse(number, bytes).map_err(E::Record)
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
        let listed = with(&[resident(TYPE_ATTRIBUTE_LIST, 0, &[], &[0; 8]), data(1, 4)]);

        // What each refusal's `Debug` must hold: its variant, or the reason a
        // merged variant carries. Two cases need another boot sector.
        let cases = [
            ("NotInUse", standard(), plain(0)),
            ("NotBase", standard(), based),
            ("AttributeList", standard(), listed),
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
}
