//! The NTFS reader over a volume a real formatter made: `ntfs-mbr.img`,
//! `mkntfs` 2022.10.3 (`scripts/generate-fixtures.sh`). The command line
//! lists the records in use; `read_record` is called here on every one.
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
fn an_mkntfs_volume_is_listed_and_stays_a_gap() {
    let output = Command::new(env!("CARGO_BIN_EXE_taphonomy"))
        .arg(FIXTURE)
        .output()
        .expect("running the binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    let block = "partition 1   filesystem NTFS\n    bytes per sector     512\n    sectors per cluster  8\n    cluster count        511\n    MFT first cluster    4\n    MFT mirror cluster   255\n    MFT record bytes     1024\n    index record bytes   4096\n    volume id            0x34f5ee1202469ff7\n    MFT records          27 of 1024 bytes\n    MFT runs             1 (first at cluster 4, 7 clusters)\n    MFT data bytes       27648 (valid 27648)\n      r0        file              27648 bytes  /$MFT\n      r1        file              4096 bytes  /$MFTMirr\n      r2        file              262144 bytes  /$LogFile\n      r3        file              0 bytes  /$Volume\n      r4        file              2560 bytes  /$AttrDef\n      r6        file              64 bytes  /$Bitmap\n      r7        file              8192 bytes  /$Boot\n      r8        file              0 bytes  /$BadClus\n      r8        stream            2093056 bytes  $Bad\n      r9        file              no data  /$Secure\n      r9        stream            262396 bytes  $SDS\n      r10       file              131072 bytes  /$UpCase\n      r10       stream            32 bytes  $Info\n      r11       directory         /$Extend\n      r24       file              no data  /$Extend/$Quota\n      r25       file              no data  /$Extend/$ObjId\n      r26       file              no data  /$Extend/$Reparse\n    NTFS records         8 not in use, 0 unused, 0 unwritten, 0 extension, 4 without a name, 0 orphan names\n    NTFS not listed      0 refused, 0 not read, 0 with an $ATTRIBUTE_LIST, 0 unusable root, 0 past a bound\n    NTFS: deleted files listed; a deleted file's folders are named as they are now\n";
    assert!(stdout.contains(block), "{stdout}");
    assert!(stdout.contains("coverage     incomplete"), "{stdout}");
    assert!(stdout.contains("NTFS reused records        1"), "{stdout}");
    assert_eq!(output.status.code(), Some(0));
}

/// `$Volume`, whose `$DATA` is inside its record and empty, is marked not in
/// use, as a deletion leaves a record: the one deleted file of the volume.
#[test]
fn a_deleted_file_is_recovered_through_the_command_line() {
    let mut image = std::fs::read(FIXTURE)
        .expect("reading the fixture; run ./scripts/generate-fixtures.sh first");
    let record = EXTENT.start_lba as usize * 512 + 4 * 8 * 512 + 3 * 1024;
    assert_eq!(&image[record..record + 4], b"FILE");
    image[record + 0x16] &= !1;
    let folder = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("ntfs-deleted");
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(folder.join("out")).expect("creating the folder");
    let path = folder.join("card.img");
    std::fs::write(&path, image).expect("writing the image");
    let run = |options: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_taphonomy"))
            .arg(&path)
            .args(options)
            .output()
            .expect("running the binary");
        assert_eq!(output.status.code(), Some(0));
        String::from_utf8(output.stdout).expect("utf-8")
    };

    let line = "recoverable, 0 bytes, resident\n";
    let caveat = "A deleted NTFS file's clusters are free and no\n";
    let plain = run(&[]);
    assert!(plain.contains(line) && plain.contains(caveat), "{plain}");
    assert!(plain.contains("No content read. Pass --recover"), "{plain}");
    let carved = run(&["--carve"]);
    assert!(
        carved.contains("No deleted entry's content read by --recover."),
        "{carved}"
    );

    let out = folder.join("out");
    let recovered = run(&["--recover", "--output", out.to_str().expect("utf-8")]);
    assert!(recovered.contains("1 UNVERIFIED"), "{recovered}");
    assert!(recovered.contains(caveat), "{recovered}");
    let names: Vec<_> = std::fs::read_dir(&out)
        .expect("listing the output")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    let name = names[0].to_str().expect("utf-8");
    assert!(name.starts_with("p1-r3-s3-a"), "{name}");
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
