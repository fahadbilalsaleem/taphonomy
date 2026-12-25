//! Drives the NTFS `$MFT` reader over each partition of a sparse image and
//! over the whole image as one volume: the boot sector, `$MFT`'s own
//! record, up to 128 records, every attribute of each, and the run list of
//! every non-resident one (`ADR-0033`), and the listing with small bounds
//! (`ADR-0034`, `ADR-0035`) with what extension records hold of each record
//! (`ADR-0042`) and the recovery of its deleted streams (`ADR-0037`).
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
use taphonomy::ntfs_list::{Item, ListLimits, list};
use taphonomy::ntfs_lznt1::decompress;
use taphonomy::ntfs_mft::{MAX_MFT_RUNS, Mft, MftLimits};
use taphonomy::ntfs_record::Body;
use taphonomy::ntfs_recovery::{Recovery, RecoveryLimits, Source, Verdict};
use taphonomy::ntfs_runs::decode_runs;
use taphonomy::partition::{PartitionTable, parse_mbr};

/// Records read from one `$MFT`: the walk of every record is bounded by the
/// record, and this bounds how many. On an ntfs-3g volume user files start
/// at record 64.
const RECORDS: u64 = 128;

// Half the mutations keep valid fixups, so the parsers past them are
// reached; the other half leave them as mutated.
fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    let size = libfuzzer_sys::fuzzer_mutate(data, size, max_size);
    sparse::fix_up(&mut data[..size], seed);
    size
});

fuzz_target!(|data: &[u8]| {
    // The decompressor, on the input itself too: the images reach it rarely.
    if let [low, high, unit @ ..] = data {
        let want = usize::from(u16::from_le_bytes([*low, *high]));
        let _ = decompress(unit, want, &mut vec![0; 1 << 16]);
    }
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
        // Small bounds, so that each is reached; that on `$Bitmap` holds one
        // of its 64 KiB pieces, which every larger volume needs.
        let recovery_limits = RecoveryLimits {
            records: RECORDS,
            claim_runs: 256,
            bitmap_bytes: 1 << 17,
            hole_bytes: 1 << 16,
            extensions: 16,
        };
        let (mut recovery, extensions) =
            Recovery::new(&mut image, &mft, &boot, extent, recovery_limits);
        list(&mut image, &mft, &extensions, limits, &mut |image, item| {
            let Item::Freed { record } = item else {
                return;
            };
            for decision in recovery.decide(image, &mft, record, &extensions) {
                // A recovered stream is read too, where it is small.
                if let Verdict::Recover(source) = decision.verdict
                    && !matches!(source, Source::Runs { data, .. } if data > 1 << 16)
                {
                    let _ = recovery.content_refusal(image, &source);
                    let _ = recovery.extract(image, &source, None);
                }
            }
        });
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
