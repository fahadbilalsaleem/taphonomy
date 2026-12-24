//! Drives the NTFS `$MFT` reader over each partition of a sparse image and
//! over the whole image as one volume: the boot sector, `$MFT`'s own
//! record, up to 64 records, every attribute of each, and the run list of
//! every non-resident one (`ADR-0033`), and the listing with small bounds
//! (`ADR-0034`, `ADR-0035`).
//!
//! The whole image is tried as a volume at sector 0 because the analysis
//! reads a volume only inside a partition table, and the made volumes are
//! not wrapped in one.

#![no_main]

#[path = "sparse.rs"]
mod sparse;

use libfuzzer_sys::{fuzz_mutator, fuzz_target};
use sparse::{SECTOR, SparseImage};
use taphonomy::evidence::EvidenceReader;
use taphonomy::filesystem::{VBR_SIZE, VolumeExtent};
use taphonomy::ntfs_boot::parse_boot_sector;
use taphonomy::ntfs_list::{ListLimits, list};
use taphonomy::ntfs_mft::{MAX_MFT_RUNS, Mft, MftLimits};
use taphonomy::ntfs_record::Body;
use taphonomy::ntfs_runs::decode_runs;
use taphonomy::partition::{PartitionTable, parse_mbr};

/// Records read from one `$MFT`: the walk of every record is bounded by the
/// record, and this bounds how many.
const RECORDS: u64 = 64;

// Half the mutations keep valid fixups, so the parsers past them are
// reached; the other half leave them as mutated.
fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    let size = libfuzzer_sys::fuzzer_mutate(data, size, max_size);
    sparse::fix_up(&mut data[..size], seed);
    size
});

fuzz_target!(|data: &[u8]| {
    let Some(mut image) = SparseImage::parse(data) else {
        return;
    };
    let mut sector = [0u8; SECTOR as usize];
    if image.read_exact_at(0, &mut sector).is_err() {
        return;
    }
    let mut extents = vec![VolumeExtent {
        start_lba: 0,
        sector_count: image.len / SECTOR,
    }];
    if let Ok(outcome) = parse_mbr(&sector, image.len / SECTOR)
        && let PartitionTable::Mbr { partitions, .. } = outcome.table
    {
        extents.extend(partitions.iter().map(|p| VolumeExtent {
            start_lba: u64::from(p.start_lba),
            sector_count: u64::from(p.sector_count),
        }));
    }

    for extent in extents {
        let mut vbr = [0u8; VBR_SIZE];
        let Some(start) = extent.start_byte() else {
            continue;
        };
        if image.read_exact_at(start, &mut vbr).is_err() {
            continue;
        }
        let Ok(boot) = parse_boot_sector(&vbr, extent) else {
            continue;
        };
        let Ok(mft) = Mft::open(&mut image, &boot, extent, MftLimits::default()) else {
            continue;
        };
        let limits = ListLimits {
            records: RECORDS,
            parent_reads: 4 * RECORDS,
            depth: 8,
        };
        list(&mut image, &mft, limits, &mut |_| {});
        for number in 0..mft.summary().record_count.min(RECORDS) {
            let Ok(record) = mft.read_record(&mut image, number) else {
                continue;
            };
            for attribute in record.attributes() {
                let Ok(attribute) = attribute else {
                    break;
                };
                if let Body::NonResident(stream) = attribute.body {
                    let _ = decode_runs(
                        stream.run_list,
                        stream.start_vcn,
                        stream.end_vcn,
                        boot.cluster_count,
                        MAX_MFT_RUNS,
                    );
                }
            }
        }
    }
});
