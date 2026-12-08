//! A deleted FAT12 or FAT16 file is assessed and recovered as a FAT32 one is
//! (`ADR-0028` stage 3, Decision H): `ADR-0010`'s contiguity rule,
//! `ADR-0026`'s shared-run rule, `RECONSTRUCTED`.
//!
//! Every test runs the binary on a generated fixture with `--recover
//! --output` and reads the report and the destination. The truth is the
//! generator's (`scripts/generate-fixtures.sh`, fixtures 31 to 36): each
//! file's content is regenerated here from the tag format its blocks carry,
//! `TAPH-F1 <path> block <six digits>` padded to 512 bytes, never read from
//! the tool, and each file written is compared with it byte for byte. A
//! deleted file is judged by its truth row: recovered with the true bytes,
//! or refused with the reason the chains predict. The tests use the
//! generated fixtures, which are not committed. Run
//! `./scripts/generate-fixtures.sh` first.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A generated fixture by name, so a missing one fails as a missing fixture.
fn fixture(name: &str) -> String {
    let path = format!("fixtures/partition/{name}");
    assert!(
        Path::new(&path).exists(),
        "fixture missing: {path}\nrun ./scripts/generate-fixtures.sh first"
    );
    path
}

/// An empty directory of this test's own, in the folder Cargo sets aside for
/// integration tests, removed first so a previous run cannot decide this one.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fat1216-recovery-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("creating the scratch directory");
    dir
}

/// What `--recover --output` reports for `name`, the exit status, and the
/// files it wrote, in name order, with their bytes.
fn recover(name: &str) -> (String, bool, Vec<(String, Vec<u8>)>) {
    let dir = scratch(name);
    let output = Command::new(env!("CARGO_BIN_EXE_taphonomy"))
        .args([
            &fixture(name),
            "--recover",
            "--output",
            dir.to_str().expect("a utf-8 scratch path"),
        ])
        .output()
        .expect("running the binary");

    let mut written: Vec<(String, Vec<u8>)> = fs::read_dir(&dir)
        .expect("reading the destination")
        .map(|entry| {
            let entry = entry.expect("a directory entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).expect("reading a written file"),
            )
        })
        .collect();
    written.sort();

    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.success(),
        written,
    )
}

/// The content the generator gave `path`: `blocks` blocks of 512 bytes, each
/// a line padded with spaces to 511 bytes and a newline.
fn payload(path: &str, blocks: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    for b in 0..blocks {
        let line = format!("{:<511}\n", format!("TAPH-F1 {path} block {b:06}"));
        bytes.extend_from_slice(line.as_bytes());
    }
    bytes
}

/// Asserts that exactly `expected` was written, each file with the true
/// bytes, and that the run was a success with no deleted file left unjudged.
fn assert_written(
    name: &str,
    text: &str,
    ok: bool,
    written: &[(String, Vec<u8>)],
    expected: &[(&str, &str, usize)],
) {
    assert!(ok, "{name}: the run failed: {text}");
    let mut want: Vec<(String, Vec<u8>)> = expected
        .iter()
        .map(|(file, path, blocks)| (file.to_string(), payload(path, *blocks)))
        .collect();
    want.sort();
    let names: Vec<&str> = written.iter().map(|(n, _)| n.as_str()).collect();
    let want_names: Vec<&str> = want.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, want_names, "{name}: files written\n{text}");
    for ((file, got), (_, truth)) in written.iter().zip(&want) {
        assert!(
            got == truth,
            "{name}: {file} is not the file's true content ({} bytes, expected {})",
            got.len(),
            truth.len()
        );
    }
    assert!(!text.contains("NOT ASSESSED"), "{name}: {text}");
}

/// The basic layout: `GONE1.TXT` (clusters 3 and 4, five blocks) in the root
/// at slot 2, and `GONE2.TXT` (cluster 10, four blocks) in `/SUB`, cluster 8,
/// at slot 3. Both runs are free and no other run shares a cluster, so both
/// are recovered with their true bytes.
const BASIC: [(&str, &str, usize); 2] = [
    ("-root-s2-first-3.bin", "/GONE1.TXT", 5),
    ("-c8-s3-first-10.bin", "/SUB/GONE2.TXT", 4),
];

fn basic_expected(partition: &str) -> Vec<(String, &'static str, usize)> {
    BASIC
        .iter()
        .map(|(suffix, path, blocks)| (format!("p{partition}{suffix}"), *path, *blocks))
        .collect()
}

fn assert_basic(name: &str, partition: &str) {
    let (text, ok, written) = recover(name);
    let expected = basic_expected(partition);
    let borrowed: Vec<(&str, &str, usize)> = expected
        .iter()
        .map(|(f, p, b)| (f.as_str(), *p, *b))
        .collect();
    assert_written(name, &text, ok, &written, &borrowed);
    assert!(text.contains("coverage     complete"), "{name}: {text}");
    assert!(
        text.contains("artifacts    2 RECONSTRUCTED"),
        "{name}: the level is the inferred run's, as FAT32's is\n{text}"
    );
}

#[test]
fn a_fat12_volume_recovers_its_deleted_files_with_the_true_bytes() {
    assert_basic("fat12-deleted.img", "1");
}

#[test]
fn a_fat16_volume_recovers_its_deleted_files_with_the_true_bytes() {
    assert_basic("fat16-deleted.img", "1");
}

/// The volume has no partition table; the report numbers it partition 0, as
/// it does for a FAT32 volume there.
#[test]
fn a_fat12_volume_at_sector_zero_recovers_alike() {
    assert_basic("fat12-at-sector-0.img", "0");
}

/// `D.TXT` is fragmented around the live `C.TXT`: its entry implies clusters
/// 4 to 6, and cluster 5 is `C.TXT`'s. The run is refused, naming cluster 5,
/// and nothing is written: the truth row says `D.TXT`'s data is intact but
/// the chain is `4,6-7`, which the entry cannot say.
#[test]
fn a_fragmented_fat12_file_is_refused_as_a_broken_run() {
    let name = "fat12-fragmented-deleted.img";
    let (text, ok, written) = recover(name);

    assert_written(name, &text, ok, &written, &[]);
    assert!(
        text.contains("root s2   run 4-6, 6144 bytes, REFUSED: cluster 5 is in use"),
        "{text}"
    );
    assert!(text.contains("unrecovered  1 refused\n"), "{text}");
}

/// Sixty-four root entries and no terminator; five are deleted, one in the
/// last slot, each a single free cluster: all five are recovered, the one at
/// slot 63 included.
#[test]
fn a_full_fat16_root_recovers_every_deleted_file_in_it() {
    let name = "fat16-root-full.img";
    let (text, ok, written) = recover(name);

    assert_written(
        name,
        &text,
        ok,
        &written,
        &[
            ("p1-root-s2-first-4.bin", "/R03.TXT", 1),
            ("p1-root-s6-first-8.bin", "/R07.TXT", 1),
            ("p1-root-s11-first-13.bin", "/R12.TXT", 1),
            ("p1-root-s32-first-34.bin", "/R33.TXT", 1),
            ("p1-root-s63-first-65.bin", "/R64.TXT", 1),
        ],
    );
    assert!(text.contains("artifacts    5 RECONSTRUCTED"), "{text}");
}

/// The volume's last three clusters, 4082 to 4084, held `LAST.TXT`, deleted:
/// the run ends at the last cluster the format can address and is recovered.
#[test]
fn a_file_in_the_last_clusters_of_the_largest_fat12_volume_is_recovered() {
    let name = "fat12-boundary.img";
    let (text, ok, written) = recover(name);

    assert_written(
        name,
        &text,
        ok,
        &written,
        &[("p1-root-s3-first-4082.bin", "/LAST.TXT", 6)],
    );
}

/// `ADR-0028` Decision G. A deleted FAT12 entry whose `DIR_FstClusHI` is not
/// zero is refused, naming the field, and nothing is written for it; it is
/// counted on the `unrecovered` line, and the file beside it is recovered.
///
/// `fat12-deleted.img` is copied into the folder Cargo sets aside for
/// integration tests and one byte pair of the copy is set: the volume starts
/// at sector 2048 and its root region at volume sector 28, the deleted
/// `GONE1.TXT` is root slot 2, and `DIR_FstClusHI` is at offset 20 of its
/// 32 bytes. Those offsets are worked out from the generator's layout and
/// checked by the test (the slot's first byte must be `0xE5`).
#[test]
fn a_deleted_fat12_entry_with_a_high_word_is_refused_and_counted() {
    const ENTRY: usize = (2048 + 28) * 512 + 2 * 32;
    const OFF_FST_CLUS_HI: usize = 20;

    let dir = scratch("high-word");
    let image = dir.join("fat12-deleted-high-word.img");
    let mut bytes = fs::read(fixture("fat12-deleted.img")).expect("reading the fixture");
    assert_eq!(bytes[ENTRY], 0xE5, "root slot 2 is the deleted GONE1.TXT");
    assert_eq!(
        bytes[ENTRY + OFF_FST_CLUS_HI..ENTRY + OFF_FST_CLUS_HI + 2],
        [0, 0]
    );
    bytes[ENTRY + OFF_FST_CLUS_HI..ENTRY + OFF_FST_CLUS_HI + 2]
        .copy_from_slice(&1u16.to_le_bytes());
    fs::write(&image, &bytes).expect("writing the patched copy");

    let out = dir.join("out");
    fs::create_dir_all(&out).expect("creating the destination");
    let output = Command::new(env!("CARGO_BIN_EXE_taphonomy"))
        .args([
            image.to_str().expect("a utf-8 path"),
            "--recover",
            "--output",
            out.to_str().expect("a utf-8 path"),
        ])
        .output()
        .expect("running the binary");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{text}");

    // The report line, exactly, and the summary part, exactly.
    assert!(
        text.contains(
            "        root s2   no content: DIR_FstClusHI is 0x0001, which FAT12 and FAT16 \
             do not use, so the cluster its data began at cannot be told\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("unrecovered  1 high word not zero\n"),
        "{text}"
    );
    // The listing also says so, as an observation of the directory.
    assert!(text.contains("DIR_FstClusHI is 0x0001"), "{text}");

    // Nothing is written for the refused entry; the file beside it is.
    let mut written: Vec<String> = fs::read_dir(&out)
        .expect("reading the destination")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    written.sort();
    assert_eq!(written, ["p1-c8-s3-first-10.bin"], "{text}");
}
