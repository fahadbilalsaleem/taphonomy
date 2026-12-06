//! `ADR-0026`: a deleted FAT32 file whose implied run shares a cluster with
//! another deleted entry's run is refused, naming the other entry, and what
//! is not refused is written as before.
//!
//! Every test runs the binary on a generated fixture and reads the report
//! and the destination, so the claim that two entries share a cluster is
//! the layout `scripts/generate-fixtures.sh` builds and not anything the
//! code under test decided. The fixtures are generated and not committed.
//! Run `./scripts/generate-fixtures.sh` first.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A generated fixture by name, so a missing one fails as a missing fixture
/// rather than deep inside a later assertion.
fn fixture(name: &str) -> String {
    let path = format!("fixtures/partition/{name}");
    assert!(
        Path::new(&path).exists(),
        "fixture missing: {path}\nrun ./scripts/generate-fixtures.sh first"
    );
    path
}

/// An empty directory of this test's own, removed first so a previous run
/// cannot make this one pass or fail.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("taphonomy-shared-runs-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("creating the scratch directory");
    dir
}

/// What `--recover --output` reports for `name`, and the names of the files
/// it wrote, in order.
fn recover(name: &str, scratch_name: &str) -> (String, Vec<String>) {
    let dir = scratch(scratch_name);
    let output = Command::new(env!("CARGO_BIN_EXE_taphonomy"))
        .args([
            &fixture(name),
            "--recover",
            "--output",
            dir.to_str().expect("a utf-8 scratch path"),
        ])
        .output()
        .expect("running the binary");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut written: Vec<String> = fs::read_dir(&dir)
        .expect("reading the destination")
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    written.sort();

    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        written,
    )
}

/// The deleted entries of `fat32-fragmented-deleted.img` are, in slot order,
/// `FRAG.BIN` (clusters 4, 6 and 8, implying 4 to 6) and four spacer files of
/// one cluster each: 5, 6, 7 and 8. The implied run 4 to 6 shares cluster 5
/// with the spacer at slot 3 and cluster 6 with the spacer at slot 4, so
/// those three are refused, each naming a rival. Slots 5 and 6, whose
/// clusters 7 and 8 no other run holds, are written as before.
#[test]
fn the_entries_of_runs_that_share_clusters_are_refused_and_the_others_written() {
    let (text, written) = recover("fat32-fragmented-deleted.img", "fragmented");

    for line in [
        "c2 s2     run 4-6, 1536 bytes, REFUSED: cluster 5 is also claimed by c2 s3",
        "c2 s3     run 5-5, 512 bytes, REFUSED: cluster 5 is also claimed by c2 s2",
        "c2 s4     run 6-6, 512 bytes, REFUSED: cluster 6 is also claimed by c2 s2",
    ] {
        assert!(text.contains(line), "{line:?} missing from: {text}");
    }
    // With `--recover` the two free runs are read, so none is "not read".
    assert!(text.contains("unrecovered  3 refused\n"), "{text}");

    assert_eq!(
        written,
        ["p1-c2-s5-first-7.bin", "p1-c2-s6-first-8.bin"],
        "{text}"
    );
}

/// Where the clusters between the fragments are still held by live files, the
/// run 4 to 6 is refused by the FAT, which names cluster 5, and is still a
/// claim: the spacer at slot 4 names cluster 6, which that run holds, so it
/// is refused too, naming the broken run's entry. Slot 6, whose cluster 8
/// nothing else claims, is written.
#[test]
fn a_run_the_fat_refuses_still_counts_as_a_claim() {
    let (text, written) = recover("fat32-fragmented-live-gap.img", "live-gap");

    for line in [
        "c2 s2     run 4-6, 1536 bytes, REFUSED: cluster 5 is in use",
        "c2 s4     run 6-6, 512 bytes, REFUSED: cluster 6 is also claimed by c2 s2",
    ] {
        assert!(text.contains(line), "{line:?} missing from: {text}");
    }
    assert!(text.contains("unrecovered  2 refused\n"), "{text}");

    assert_eq!(written, ["p1-c2-s6-first-8.bin"], "{text}");
}

/// Nothing is refused on an image whose deleted entries share no cluster:
/// the report names no shared cluster and the files written are those the
/// image has always yielded.
#[test]
fn an_image_whose_runs_share_nothing_is_unchanged() {
    let (text, written) = recover("fat32-recover-run.img", "unshared");

    assert!(!text.contains("is also claimed by"), "{text}");
    assert_eq!(
        written,
        ["p1-c2-s1-first-3.bin", "p1-c2-s4-first-9.bin"],
        "{text}"
    );
}
