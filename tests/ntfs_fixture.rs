//! The NTFS reader over a volume a real formatter made: `ntfs-mbr.img`,
//! `mkntfs` 2022.10.3 (`scripts/generate-fixtures.sh`). The command line
//! opens `$MFT` but reads no record, so `read_record` is called here.
//!
//! Run `./scripts/generate-fixtures.sh` before these tests.

use std::process::Command;

use taphonomy::EvidenceFile;
use taphonomy::filesystem::{VBR_SIZE, VolumeExtent};
use taphonomy::ntfs_boot::parse_boot_sector;
use taphonomy::ntfs_mft::{Mft, MftLimits};

const FIXTURE: &str = "fixtures/partition/ntfs-mbr.img";
const EXTENT: VolumeExtent = VolumeExtent {
    start_lba: 2048,
    sector_count: 4096,
};

#[test]
fn an_mkntfs_volume_prints_its_geometry_and_stays_a_gap() {
    let output = Command::new(env!("CARGO_BIN_EXE_taphonomy"))
        .arg(FIXTURE)
        .output()
        .expect("running the binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    let block = "partition 1   filesystem NTFS\n    bytes per sector     512\n    sectors per cluster  8\n    cluster count        511\n    MFT first cluster    4\n    MFT mirror cluster   255\n    MFT record bytes     1024\n    index record bytes   4096\n    volume id            0x34f5ee1202469ff7\n    MFT records          27 of 1024 bytes\n    MFT runs             1 (first at cluster 4, 7 clusters)\n    MFT data bytes       27648 (valid 27648)\n    NTFS: volume not analysed, the MFT is read, no file is listed\n";
    assert!(stdout.contains(block), "{stdout}");
    assert!(stdout.contains("coverage     none"), "{stdout}");
    assert!(stdout.contains("filesystems not analysed   1"), "{stdout}");
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn every_record_of_an_mkntfs_mft_reads_in_use_or_unused_as_it_was_made() {
    let mut evidence = EvidenceFile::open(FIXTURE)
        .expect("opening the fixture; run ./scripts/generate-fixtures.sh first");
    let mut vbr = [0u8; VBR_SIZE];
    evidence
        .read_exact_at(EXTENT.start_lba * 512, &mut vbr)
        .expect("reading the boot sector");
    let boot = parse_boot_sector(&vbr, EXTENT).expect("parsing the boot sector");
    let mft = Mft::open(&mut evidence, &boot, EXTENT, MftLimits::default()).expect("opening $MFT");
    assert_eq!(mft.summary().record_count, 27);

    for number in 0..mft.summary().record_count {
        let record = mft
            .read_record(&mut evidence, number)
            .unwrap_or_else(|e| panic!("record {number}: {e}"));
        // mkntfs leaves 16 to 23 formatted and free, between the system files
        // and the three under $Extend.
        let in_use = !(16..24).contains(&number);
        assert_eq!(record.header.in_use(), in_use, "record {number}");
    }
}
