//! What a run prints for an NTFS volume (`ADR-0032`, `ADR-0033`,
//! `ADR-0034`): the geometry of its boot sector, its `$MFT`, the listing's
//! counts, and a coverage that is never complete. The geometry is
//! `dfr-01-ntfs`'s, as The Sleuth Kit's `fsstat` reports it. The image is
//! built here and holds a boot sector and `$MFT`'s record 0.

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Output};

const START: u64 = 61;
const SECTORS: u64 = 586_881;

/// `$MFT`'s record 0 for four records in one cluster at cluster 4: an
/// unnamed non-resident `$DATA` of 4,096 bytes, sealed with a placeholder of 1.
fn mft_record_0() -> [u8; 1024] {
    let mut r = [0u8; 1024];
    r[0..4].copy_from_slice(b"FILE");
    r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
    r[6..8].copy_from_slice(&3u16.to_le_bytes());
    r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
    r[0x16..0x18].copy_from_slice(&1u16.to_le_bytes());
    r[0x18..0x1C].copy_from_slice(&0x88u32.to_le_bytes());
    r[0x1C..0x20].copy_from_slice(&1024u32.to_le_bytes());
    let a = 0x38;
    r[a..a + 4].copy_from_slice(&0x80u32.to_le_bytes());
    r[a + 4..a + 8].copy_from_slice(&0x48u32.to_le_bytes());
    r[a + 8] = 1;
    r[a + 0x0A..a + 0x0C].copy_from_slice(&0x40u16.to_le_bytes());
    r[a + 0x20..a + 0x22].copy_from_slice(&0x40u16.to_le_bytes());
    for (at, size) in [(0x28, 4096u64), (0x30, 4096), (0x38, 4096)] {
        r[a + at..a + at + 8].copy_from_slice(&size.to_le_bytes());
    }
    r[a + 0x40..a + 0x44].copy_from_slice(&[0x11, 0x01, 0x04, 0x00]);
    r[0x80..0x84].copy_from_slice(&[0xFF; 4]);
    r[0x30..0x32].copy_from_slice(&1u16.to_le_bytes());
    r[510..512].copy_from_slice(&1u16.to_le_bytes());
    r[1022..1024].copy_from_slice(&1u16.to_le_bytes());
    r
}

/// Records 0 and 1 of an `$MFT` in two pieces (`ADR-0041`): record 0 gets an
/// `$ATTRIBUTE_LIST` and maps one of two clusters; record 1 holds the other,
/// at cluster 5, or with `whole` false is blank.
fn mft_in_pieces(whole: bool) -> Vec<u8> {
    let single = mft_record_0();
    let mut r = single.to_vec();
    r[0x10] = 1;
    r[0x38..0x90].fill(0);
    // The list, resident: two entries of 32 bytes for the unnamed `$DATA`.
    r[0x38..0x3C].copy_from_slice(&0x20u32.to_le_bytes());
    r[0x3C..0x40].copy_from_slice(&0x58u32.to_le_bytes());
    r[0x48..0x4C].copy_from_slice(&64u32.to_le_bytes());
    r[0x4C..0x4E].copy_from_slice(&0x18u16.to_le_bytes());
    for (at, first, record) in [(0x50, 0u8, 0u8), (0x70, 1, 1)] {
        r[at] = 0x80;
        r[at + 4] = 32;
        r[at + 8] = first;
        r[at + 16] = record;
        r[at + 22] = 1;
    }
    let data = 0x90;
    r[data..data + 0x48].copy_from_slice(&single[0x38..0x80]);
    for at in [0x28, 0x30, 0x38] {
        r[data + at..data + at + 8].copy_from_slice(&8192u64.to_le_bytes());
    }
    r[data + 0x48..data + 0x4C].copy_from_slice(&[0xFF; 4]);
    r[0x18..0x1C].copy_from_slice(&0xE0u32.to_le_bytes());

    if !whole {
        r.resize(2048, 0);
        return r;
    }
    let mut holder = single;
    holder[0x10] = 1;
    // Its base: record 0, of sequence 1.
    holder[0x26] = 1;
    // Clusters 1 to 1, one cluster at 5.
    holder[0x38 + 0x10] = 1;
    holder[0x38 + 0x18] = 1;
    holder[0x38 + 0x28..0x38 + 0x40].fill(0);
    holder[0x38 + 0x42] = 5;
    r.extend(holder);
    r
}

#[test]
fn an_mft_in_pieces_says_how_far_its_map_goes() {
    let line = "    MFT map              held in ";
    for (whole, expected) in [
        (true, "2 records, 8 of 8 records mapped\n"),
        (
            false,
            "1 record, 4 of 8 records mapped; breaks off at record 1: its record is not a readable record\n",
        ),
    ] {
        let records = mft_in_pieces(whole);
        let name = format!("pieces-{whole}.img");
        let output = run_on_ntfs_partition(&name, 586_880, Some(&records));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(&format!("{line}{expected}")), "{stdout}");
    }
}

fn run_on_ntfs_partition(name: &str, total_sectors: u64, mft: Option<&[u8]>) -> Output {
    let mut mbr = [0u8; 512];
    mbr[450] = 0x07;
    mbr[454..458].copy_from_slice(&(START as u32).to_le_bytes());
    mbr[458..462].copy_from_slice(&(SECTORS as u32).to_le_bytes());
    mbr[510..512].copy_from_slice(&[0x55, 0xAA]);

    let mut boot = [0u8; 512];
    boot[0] = 0xEB;
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    boot[0x0D] = 8;
    boot[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
    boot[0x30..0x38].copy_from_slice(&4u64.to_le_bytes());
    boot[0x38..0x40].copy_from_slice(&36_680u64.to_le_bytes());
    boot[0x40] = 0xF6;
    boot[0x44] = 0x01;
    boot[0x48..0x50].copy_from_slice(&0x1FC9_0532_7871_D29Fu64.to_le_bytes());
    boot[510..512].copy_from_slice(&[0x55, 0xAA]);

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ntfs-boot");
    fs::create_dir_all(&dir).expect("creating the scratch directory");
    let path = dir.join(name);
    // A sparse file: only the two sectors that matter are written.
    let mut image = File::create(&path).expect("creating the image");
    image.write_all(&mbr).expect("writing the MBR");
    image
        .seek(SeekFrom::Start(START * 512))
        .expect("seeking to the volume");
    image.write_all(&boot).expect("writing the boot sector");
    if let Some(records) = mft {
        image
            .seek(SeekFrom::Start(START * 512 + 4 * 4096))
            .expect("seeking to the MFT");
        image.write_all(records).expect("writing the MFT");
    }
    image
        .set_len((START + SECTORS) * 512)
        .expect("setting the image length");
    drop(image);

    Command::new(env!("CARGO_BIN_EXE_taphonomy"))
        .arg(&path)
        .output()
        .expect("running the binary")
}

#[test]
fn an_ntfs_volume_prints_its_geometry_and_stays_a_gap() {
    let output = run_on_ntfs_partition("good.img", 586_880, Some(&mft_record_0()));
    let stdout = String::from_utf8_lossy(&output.stdout);

    let block = "partition 1   filesystem NTFS\n    bytes per sector     512\n    sectors per cluster  8\n    cluster count        73360\n    MFT first cluster    4\n    MFT mirror cluster   36680\n    MFT record bytes     1024\n    index record bytes   4096\n    volume id            0x1fc905327871d29f\n    MFT records          4 of 1024 bytes\n    MFT runs             1 (first at cluster 4, 1 clusters)\n    MFT data bytes       4096 (valid 4096)\n      r5        counted: root is not a directory in use\n    NTFS records         0 not in use, 3 unused, 0 unwritten, 0 extension, 1 without a name, 0 orphan names\n    NTFS not listed      0 refused, 0 not read, 0 with an $ATTRIBUTE_LIST, 1 unusable root, 0 past a bound\n    NTFS: deleted files listed; a deleted file's folders are named as they are now\n";
    assert!(stdout.contains(block), "{stdout}");
    assert!(stdout.contains("coverage     incomplete"), "{stdout}");
    assert!(stdout.contains("volumes analysed           1"), "{stdout}");
    assert!(stdout.contains("NTFS records not listed    1"), "{stdout}");
    assert!(stdout.contains("NTFS reused records        1"), "{stdout}");
    assert!(!stdout.contains("filesystems not analysed"), "{stdout}");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn a_refused_ntfs_mft_is_reported_and_counted_instead_of_unsupported() {
    let output = run_on_ntfs_partition("no-mft.img", 586_880, None);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("    MFT REFUSED: $MFT record 0: record is unused\n"),
        "{stdout}"
    );
    assert!(stdout.contains("NTFS MFTs refused          1"), "{stdout}");
    assert!(!stdout.contains("filesystems not analysed"), "{stdout}");
    assert!(!stdout.contains("NTFS: deleted files"), "{stdout}");
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn a_refused_ntfs_boot_sector_is_reported_and_counted() {
    let output = run_on_ntfs_partition("too-long.img", 586_882, None);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("    BOOT SECTOR REJECTED: volume declares 300483584 bytes but its extent holds 300483072"),
        "{stdout}"
    );
    assert!(stdout.contains("boot sectors rejected      1"), "{stdout}");
    assert_eq!(output.status.code(), Some(3));
}
