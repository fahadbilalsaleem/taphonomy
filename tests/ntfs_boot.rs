//! What a run prints for an NTFS volume (`ADR-0032`): the geometry of its
//! boot sector, the line saying nothing inside is read, and a coverage that
//! is never complete. The geometry is `dfr-01-ntfs`'s, as The Sleuth Kit's
//! `fsstat` reports it. The image is built here and holds only a boot sector.

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Output};

const START: u64 = 61;
const SECTORS: u64 = 586_881;

fn run_on_ntfs_partition(name: &str, total_sectors: u64) -> Output {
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
    let output = run_on_ntfs_partition("good.img", 586_880);
    let stdout = String::from_utf8_lossy(&output.stdout);

    let block = "partition 1   filesystem NTFS\n    bytes per sector     512\n    sectors per cluster  8\n    cluster count        73360\n    MFT first cluster    4\n    MFT mirror cluster   36680\n    MFT record bytes     1024\n    index record bytes   4096\n    volume id            0x1fc905327871d29f\n    NTFS: volume not analysed, only its boot sector is read\n";
    assert!(stdout.contains(block), "{stdout}");
    assert!(stdout.contains("coverage     none"), "{stdout}");
    assert!(stdout.contains("filesystems not analysed   1"), "{stdout}");
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn a_refused_ntfs_boot_sector_is_reported_and_counted() {
    let output = run_on_ntfs_partition("too-long.img", 586_882);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("    BOOT SECTOR REJECTED: volume declares 300483584 bytes but its extent holds 300483072"),
        "{stdout}"
    );
    assert!(stdout.contains("boot sectors rejected      1"), "{stdout}");
    assert_eq!(output.status.code(), Some(3));
}
