//! FAT12 and FAT16 volumes are analysed and listed, and no deleted file of
//! one is assessed (`ADR-0028`, stage 2).
//!
//! Each fixture has a truth table the generator wrote
//! (`scripts/generate-fixtures.sh`, fixtures 31 to 36): every entry it
//! created, with its size, state, first cluster and chain. The tables are
//! carried here as constants, with the place and slot each entry occupies,
//! and the tests assert the listing against them. The listing is the
//! library's own (`taphonomy::analysis::run`), and every figure below is the
//! generator's, never read from the tool's output. The test
//! `the_truth_tables_match_the_generator` (ignored unless asked for) shows
//! that the constants are what the generator writes.
//!
//! The tests use the generated fixtures, which are not committed. Run
//! `./scripts/generate-fixtures.sh` first.

use std::fs;
use std::path::{Path, PathBuf};

use taphonomy::EvidenceFile;
use taphonomy::analysis::{self, Coverage, Event, Options, Reached, RunCounts, Sink};
use taphonomy::fat_directory::{DeletedKind, EntryKind, Place, RootRegion};

/// The truth table of the three fixtures of the basic layout: `fat12-deleted`,
/// `fat16-deleted` and `fat12-at-sector-0`.
const BASIC_TRUTH: &str = "path\tkind\tsize\tstate\tfirst\tchain\tdata_intact
/LIVE1.TXT\tF\t1536\tlive\t2\t2\tyes
/GONE1.TXT\tF\t2560\tdeleted\t3\t3-4\tyes
/LIVE2.TXT\tF\t512\tlive\t5\t5\tyes
/LIVE3.TXT\tF\t3072\tlive\t6\t6-7\tyes
/SUB\tD\t0\tlive\t8\t8\tyes
/SUB/KEEP.TXT\tF\t1024\tlive\t9\t9\tyes
/SUB/GONE2.TXT\tF\t2048\tdeleted\t10\t10\tyes
";

/// Where each of the basic layout's entries is: the label takes root slot 0,
/// and a subdirectory's `.` and `..` take its first two slots.
const BASIC_PLACES: &[(&str, Place, usize)] = &[
    ("/LIVE1.TXT", Place::Root, 1),
    ("/GONE1.TXT", Place::Root, 2),
    ("/LIVE2.TXT", Place::Root, 3),
    ("/LIVE3.TXT", Place::Root, 4),
    ("/SUB", Place::Root, 5),
    ("/SUB/KEEP.TXT", Place::Cluster(8), 2),
    ("/SUB/GONE2.TXT", Place::Cluster(8), 3),
];

/// `fat12-fragmented-deleted`: `D.TXT` took `B.TXT`'s deleted slot, so `B.TXT`
/// has no entry.
const FRAGMENTED_TRUTH: &str = "path\tkind\tsize\tstate\tfirst\tchain\tdata_intact
/A.TXT\tF\t4096\tlive\t2\t2-3\tyes
/B.TXT\tF\t2048\treplaced\t4\t4\tno
/C.TXT\tF\t2048\tlive\t5\t5\tyes
/D.TXT\tF\t6144\tdeleted\t4\t4,6-7\tyes
";

const FRAGMENTED_PLACES: &[(&str, Place, usize)] = &[
    ("/A.TXT", Place::Root, 1),
    ("/D.TXT", Place::Root, 2),
    ("/C.TXT", Place::Root, 3),
];

/// `fat12-boundary`.
const BOUNDARY_TRUTH: &str = "path\tkind\tsize\tstate\tfirst\tchain\tdata_intact
/LIVE.TXT\tF\t1024\tlive\t2\t2\tyes
/FILL.BIN\tF\t4176896\tlive\t3\t3-4081\tyes
/LAST.TXT\tF\t3072\tdeleted\t4082\t4082-4084\tyes
";

const BOUNDARY_PLACES: &[(&str, Place, usize)] = &[
    ("/LIVE.TXT", Place::Root, 1),
    ("/FILL.BIN", Place::Root, 2),
    ("/LAST.TXT", Place::Root, 3),
];

/// `fat16-root-full`: sixty-four one-block files in sixty-four slots, no
/// label. `R<n>.TXT` is at slot `n - 1` and took cluster `n + 1`; five of
/// them are deleted.
const ROOT_FULL_DELETED: [usize; 5] = [3, 7, 12, 33, 64];

fn root_full_truth() -> String {
    let mut text = String::from("path\tkind\tsize\tstate\tfirst\tchain\tdata_intact\n");
    for n in 1..=64usize {
        let state = if ROOT_FULL_DELETED.contains(&n) {
            "deleted"
        } else {
            "live"
        };
        let cluster = n + 1;
        text.push_str(&format!(
            "/R{n:02}.TXT\tF\t512\t{state}\t{cluster}\t{cluster}\tyes\n"
        ));
    }
    text
}

fn root_full_places() -> Vec<(String, Place, usize)> {
    (1..=64usize)
        .map(|n| (format!("/R{n:02}.TXT"), Place::Root, n - 1))
        .collect()
}

/// One entry of a listing, as the test needs it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Found {
    place: Place,
    slot: usize,
    deleted: bool,
    directory: bool,
    first_cluster: u32,
    size: u32,
}

/// Every finding the tests below need, recorded as owned values.
#[derive(Default)]
struct Recording {
    /// The short entries of every directory read, live and deleted.
    found: Vec<Found>,
    /// The fixed root region of every FAT12 or FAT16 volume.
    regions: Vec<RootRegion>,
    /// Whether the root listing was a fixed region (no cluster chain).
    root_chain_lengths: Vec<usize>,
    /// `(place, slot)` of every deleted entry reported as not assessed.
    not_assessed: Vec<(Place, usize)>,
    /// Whether any event other than a listing said something about a run:
    /// an assessment, a refusal or an extraction.
    assessed_a_run: bool,
}

impl Sink for Recording {
    fn record(&mut self, event: Event<'_>) {
        match event {
            Event::Directory { reached, directory } => {
                if matches!(reached, Reached::Root) {
                    self.root_chain_lengths.push(directory.clusters.len());
                }
                if let Some(region) = directory.region {
                    self.regions.push(region);
                }
                for entry in &directory.entries {
                    let found = match &entry.kind {
                        EntryKind::ShortName {
                            directory,
                            first_cluster,
                            file_size,
                            ..
                        } => (false, *directory, *first_cluster, *file_size),
                        EntryKind::Deleted {
                            was:
                                DeletedKind::ShortName {
                                    directory,
                                    first_cluster,
                                    file_size,
                                    ..
                                },
                        } => (true, *directory, *first_cluster, *file_size),
                        _ => continue,
                    };
                    // `.` and `..` are not in a truth table.
                    if let EntryKind::ShortName { raw_name, .. } = &entry.kind
                        && (raw_name == b".          " || raw_name == b"..         ")
                    {
                        continue;
                    }
                    self.found.push(Found {
                        place: entry.place,
                        slot: entry.slot,
                        deleted: found.0,
                        directory: found.1,
                        first_cluster: found.2,
                        size: found.3,
                    });
                }
            }
            Event::Fat1216NotAssessed { entry, .. } => {
                self.not_assessed.push((entry.place, entry.slot));
            }
            Event::Recoverable { .. }
            | Event::RunBroken { .. }
            | Event::SharedRun { .. }
            | Event::ClaimsBoundReached { .. }
            | Event::RunNotCollected { .. }
            | Event::Extracted { .. } => self.assessed_a_run = true,
            _ => {}
        }
    }
}

fn fixture(name: &str) -> String {
    let path = format!("fixtures/partition/{name}");
    assert!(
        Path::new(&path).exists(),
        "fixture missing: {path}\nrun ./scripts/generate-fixtures.sh first"
    );
    path
}

fn analyse_with(name: &str, options: Options<'_>) -> (RunCounts, Recording) {
    let mut evidence = EvidenceFile::open(fixture(name)).expect("opening the fixture");
    let length = evidence.reported_size();
    let mut sink = Recording::default();
    let counts = analysis::run(&mut evidence, length, options, &mut sink);
    (counts, sink)
}

fn analyse(name: &str) -> (RunCounts, Recording) {
    analyse_with(
        name,
        Options {
            recover: false,
            reference: None,
            output: None,
        },
    )
}

/// A truth row.
struct Row<'a> {
    path: &'a str,
    directory: bool,
    size: u32,
    state: &'a str,
    first: u32,
}

fn rows(truth: &str) -> Vec<Row<'_>> {
    truth
        .lines()
        .skip(1)
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            Row {
                path: c[0],
                directory: c[1] == "D",
                size: c[2].parse().expect("a size"),
                state: c[3],
                first: c[4].parse().expect("a first cluster"),
            }
        })
        .collect()
}

/// Asserts that the listing holds exactly the entries `truth` lists as live
/// or deleted, each at the place and slot `places` gives, with the state,
/// first cluster and size the truth gives; and that the number of deleted
/// entries the volume's run did not assess equals the deleted files.
fn assert_listing(
    name: &str,
    truth: &str,
    places: &[(&str, Place, usize)],
) -> (RunCounts, Recording) {
    let (counts, sink) = analyse(name);
    let rows = rows(truth);
    let mut accounted = 0;
    let mut deleted_files = Vec::new();

    for row in &rows {
        if row.state == "replaced" {
            // No entry remains; the slot is another row's.
            assert!(
                !places.iter().any(|(p, _, _)| *p == row.path),
                "{name}: {} has no entry, so no place",
                row.path
            );
            continue;
        }
        let &(_, place, slot) = places
            .iter()
            .find(|(p, _, _)| *p == row.path)
            .unwrap_or_else(|| panic!("{name}: no place given for {}", row.path));
        let found = sink
            .found
            .iter()
            .find(|f| f.place == place && f.slot == slot)
            .unwrap_or_else(|| {
                panic!("{name}: nothing listed at {place} s{slot} for {}", row.path)
            });
        assert_eq!(
            *found,
            Found {
                place,
                slot,
                deleted: row.state == "deleted",
                directory: row.directory,
                first_cluster: row.first,
                size: row.size,
            },
            "{name}: {}",
            row.path
        );
        accounted += 1;
        if row.state == "deleted" && !row.directory {
            deleted_files.push((place, slot));
        }
    }

    assert_eq!(
        sink.found.len(),
        accounted,
        "{name}: the listing holds entries the truth table does not: {:?}",
        sink.found
    );

    // The gap: every deleted file is reported as not assessed, and counted.
    deleted_files.sort();
    let mut reported = sink.not_assessed.clone();
    reported.sort();
    assert_eq!(
        reported, deleted_files,
        "{name}: deleted files not assessed"
    );
    assert_eq!(counts.fat1216_not_assessed(), deleted_files.len(), "{name}");
    (counts, sink)
}

/// The guard that matters: a volume with a deleted file never reports
/// complete coverage, and no run was assessed, refused or read.
fn assert_not_complete(name: &str, counts: &RunCounts, sink: &Recording) {
    assert_eq!(counts.volumes_analysed(), 1, "{name}");
    assert_eq!(
        counts.unsupported(),
        0,
        "{name}: no longer an unsupported filesystem"
    );
    assert_eq!(counts.boot_rejected(), 0, "{name}");
    assert_eq!(counts.root_unread(), 0, "{name}");
    assert_eq!(counts.coverage(), Coverage::Incomplete, "{name}");
    assert!(!sink.assessed_a_run, "{name}: a run was assessed");
    assert_eq!(counts.free_runs(), 0, "{name}");
}

#[test]
fn a_fat12_volume_lists_its_root_and_subdirectory() {
    let name = "fat12-deleted.img";
    let (counts, sink) = assert_listing(name, BASIC_TRUTH, BASIC_PLACES);
    assert_not_complete(name, &counts, &sink);
    assert_eq!(sink.regions.len(), 1);
    // The root listing had no chain: a fixed region, 32 sectors after the
    // two 12-sector FATs and four reserved sectors, 512 entries.
    assert_eq!(sink.root_chain_lengths, [0]);
    assert_eq!(
        sink.regions[0],
        RootRegion {
            first_sector: 28,
            sectors: 32,
            entries: 512
        }
    );
}

#[test]
fn a_fat16_volume_lists_the_same_layout() {
    let name = "fat16-deleted.img";
    let (counts, sink) = assert_listing(name, BASIC_TRUTH, BASIC_PLACES);
    assert_not_complete(name, &counts, &sink);
    assert_eq!(sink.root_chain_lengths, [0]);
}

#[test]
fn a_fat12_volume_at_sector_zero_is_listed_like_one_in_a_partition() {
    let name = "fat12-at-sector-0.img";
    let (counts, sink) = assert_listing(name, BASIC_TRUTH, BASIC_PLACES);
    assert_not_complete(name, &counts, &sink);
}

/// `D.TXT`'s entry is in `B.TXT`'s old slot and names cluster 4; the volume
/// still has `C.TXT` live at cluster 5, so the run `D.TXT` implies (4 to 6)
/// is wrong. Stage 2 says nothing about the run: it lists the entry and
/// reports it not assessed.
#[test]
fn a_deleted_fat12_file_that_was_fragmented_is_listed_and_not_assessed() {
    let name = "fat12-fragmented-deleted.img";
    let (counts, sink) = assert_listing(name, FRAGMENTED_TRUTH, FRAGMENTED_PLACES);
    assert_not_complete(name, &counts, &sink);
}

/// The root holds sixty-four entries and no terminator: a reader that waited
/// for a terminator would run past the region. The last slot is a deleted
/// entry.
#[test]
fn a_full_fat16_root_is_read_to_the_end_of_its_region() {
    let name = "fat16-root-full.img";
    let truth = root_full_truth();
    let places = root_full_places();
    let borrowed: Vec<(&str, Place, usize)> = places
        .iter()
        .map(|(p, pl, s)| (p.as_str(), *pl, *s))
        .collect();
    let (counts, sink) = assert_listing(name, &truth, &borrowed);
    assert_not_complete(name, &counts, &sink);
    assert_eq!(sink.found.len(), 64);
    assert!(
        sink.found
            .iter()
            .any(|f| f.place == Place::Root && f.slot == 63 && f.deleted),
        "the entry in the region's last slot is listed"
    );
}

/// 4083 clusters is FAT12, as the specification's boundary is 4085; the last
/// file is deleted in the volume's last clusters.
#[test]
fn the_largest_fat12_volume_is_read_as_fat12() {
    let name = "fat12-boundary.img";
    let (counts, sink) = assert_listing(name, BOUNDARY_TRUTH, BOUNDARY_PLACES);
    assert_not_complete(name, &counts, &sink);
}

/// `--recover` on a FAT12 or FAT16 volume writes nothing: no run is assessed,
/// so none is extracted (`ADR-0028`: recovery is stage 3).
#[test]
fn recover_writes_nothing_from_a_fat12_or_fat16_volume() {
    for name in ["fat12-deleted.img", "fat16-deleted.img"] {
        let dir: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("fat1216-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("creating the scratch directory");

        let (counts, sink) = analyse_with(
            name,
            Options {
                recover: true,
                reference: None,
                output: Some(&dir),
            },
        );

        assert_eq!(counts.fat1216_not_assessed(), 2, "{name}");
        assert_eq!(
            counts.artifacts(Options {
                recover: true,
                reference: None,
                output: Some(&dir)
            }),
            0,
            "{name}"
        );
        assert!(!sink.assessed_a_run, "{name}");
        let written: Vec<_> = fs::read_dir(&dir).expect("reading").collect();
        assert!(written.is_empty(), "{name}: wrote {written:?}");
    }
}

/// The truth constants above are what the generator writes. Ignored unless
/// asked for, because it needs the generator's output:
///
/// `FIXTURE_TRUTH_DIR=<dir> ./scripts/generate-fixtures.sh <out>` then
/// `FIXTURE_TRUTH_DIR=<dir> cargo test --test fat1216_listing -- --ignored`
#[test]
#[ignore = "needs FIXTURE_TRUTH_DIR from a generator run"]
fn the_truth_tables_match_the_generator() {
    let dir = std::env::var("FIXTURE_TRUTH_DIR").expect("FIXTURE_TRUTH_DIR is set");
    let read = |name: &str| {
        fs::read_to_string(Path::new(&dir).join(format!("{name}.truth.tsv")))
            .unwrap_or_else(|e| panic!("reading the {name} table: {e}"))
    };
    for name in ["fat12-deleted", "fat16-deleted", "fat12-at-sector-0"] {
        assert_eq!(read(name), BASIC_TRUTH, "{name}");
    }
    assert_eq!(read("fat12-fragmented-deleted"), FRAGMENTED_TRUTH);
    assert_eq!(read("fat12-boundary"), BOUNDARY_TRUTH);
    assert_eq!(read("fat16-root-full"), root_full_truth());
}
