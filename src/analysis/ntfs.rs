//! What the analysis does with a read NTFS `$MFT`: list it, and decide and
//! recover its deleted streams (`ADR-0034`, `ADR-0035`, `ADR-0037`).
//!
//! The deciding and the reading are `ntfs_recovery`'s; here they are counted
//! and reported.

use super::{Event, MAX_DEPTH, Options, RunCounts, Sink, Site, delivery};
use crate::evidence::EvidenceReader;
use crate::ntfs_boot::NtfsBootSector;
use crate::ntfs_list::{self, Item, ListLimits};
use crate::ntfs_mft::Mft;
use crate::ntfs_recovery::{Decision, ExtractError, Recovery, RecoveryLimits, Verdict};
use crate::partition::SECTOR_SIZE;
use crate::validation::{Outcome, validate};

pub(super) fn report_listing<R: EvidenceReader>(
    evidence: &mut R,
    mft: &Mft,
    boot: &NtfsBootSector,
    site: &Site,
    options: Options<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    // Whatever its records hold: a record used again leaves no trace.
    counts.ntfs_reused_records += 1;
    let image_bytes = site.image_sectors.saturating_mul(SECTOR_SIZE as u64);
    let limits = RecoveryLimits::new(image_bytes);
    let (mut recovery, extensions) = Recovery::new(evidence, mft, boot, site.extent, limits);
    let partition = site.number;
    let limits = ListLimits::new(MAX_DEPTH);
    let listed =
        ntfs_list::list(
            evidence,
            mft,
            &extensions,
            limits,
            &mut |evidence, item| match item {
                Item::Freed { record } => {
                    for decision in recovery.decide(evidence, mft, record, &extensions) {
                        report_decision(
                            evidence, &recovery, decision, partition, options, counts, sink,
                        );
                    }
                }
                item => sink.record(Event::NtfsEntry(&item)),
            },
        );
    sink.record(Event::NtfsListed(&listed));
    if recovery.unread() > 0 {
        sink.record(Event::NtfsClaimsUnread(recovery.unread()));
    }
    let left = usize::try_from(listed.not_listed()).unwrap_or(usize::MAX);
    counts.ntfs_records_not_listed = counts.ntfs_records_not_listed.saturating_add(left);
}

/// Counts and reports one stream's decision and, with `recover`, its content.
fn report_decision<R: EvidenceReader>(
    evidence: &mut R,
    recovery: &Recovery,
    mut decision: Decision,
    partition: u16,
    options: Options<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    // Before any file is opened, as `ADR-0022` Decision G has it for exFAT. A
    // stream that cannot be read here is not extracted: the failure is met
    // once.
    let mut unread = None;
    if let Verdict::Recover(source) = &decision.verdict
        && options.recover
        && !sink.stopped()
    {
        match recovery.content_refusal(evidence, source) {
            Ok(Some(why)) => decision.verdict = Verdict::Refused(why),
            Ok(None) => {}
            Err(cause) => unread = Some(cause),
        }
    }
    sink.record(Event::NtfsContent(&decision));
    let source = match &decision.verdict {
        Verdict::Recover(source) => source,
        Verdict::Refused(_) => {
            counts.ntfs_refused += 1;
            return;
        }
        Verdict::NotAssessed(_) => {
            counts.ntfs_not_assessed += 1;
            return;
        }
    };
    if !options.recover {
        counts.ntfs_passed += 1;
        return;
    }
    // `ADR-0018` Decision F: a stopped sink gets no further file.
    if sink.stopped() {
        return;
    }
    counts.ntfs_recoverable += 1;
    let extracted = match unread {
        Some(cause) => Err(ExtractError { cause, left: None }),
        None => {
            let path = options
                .output
                .map(|directory| directory.join(decision.file_name(partition)));
            recovery.extract(evidence, source, path)
        }
    };
    match extracted {
        Ok(extraction) => {
            let (delivered, readback_matches) = delivery(&extraction);
            if !delivered {
                counts.ntfs_not_delivered += 1;
            }
            let validation = validate(
                extraction.digest,
                extraction.bytes_hashed,
                options.reference,
            );
            if validation.outcome == Outcome::Match {
                counts.ntfs_matched += 1;
            }
            sink.record(Event::NtfsExtracted {
                extraction: &extraction,
                validation,
                readback_matches,
            });
        }
        Err(error) => {
            counts.ntfs_not_extracted += 1;
            sink.record(Event::NtfsNotExtracted(&error));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::error::Error;
    use crate::evidence::tests::MemoryImage;
    use crate::exfat_recovery::tests::scratch;
    use crate::filesystem::VolumeExtent;
    use crate::hash::{Sha256Digest, Sha256Hasher};
    use crate::ntfs_mft::tests::{CLUSTER, RECORD, extent};
    use crate::ntfs_record::tests::resident;
    use crate::ntfs_recovery::Refusal;
    use crate::ntfs_recovery::tests::{FREED, one, one_compressed, packed, rec, test_boot, volume};

    /// Fails every read that starts at `bad`.
    struct Failing {
        image: MemoryImage,
        bad: u64,
    }

    impl EvidenceReader for Failing {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
            if offset == self.bad {
                return Err(Error::NotFound { path: "bad".into() });
            }
            self.image.read_exact_at(offset, buf)
        }
    }

    /// The events heard; the second field says the sink has stopped.
    struct Names(Vec<&'static str>, bool);

    impl Sink for Names {
        fn stopped(&self) -> bool {
            self.1
        }

        fn record(&mut self, event: Event<'_>) {
            self.0.push(match event {
                Event::NtfsContent(Decision {
                    verdict: Verdict::Refused(Refusal::ZerosOnly),
                    ..
                }) => "zeros",
                Event::NtfsContent(_) => "content",
                Event::NtfsExtracted { .. } => "extracted",
                Event::NtfsNotExtracted(_) => "not extracted",
                Event::NtfsClaimsUnread(1) => "one unread",
                _ => return,
            });
        }
    }

    /// Record 8 is resident, 9 is in use, 10 is encrypted, 11 is one free
    /// cluster whose content cannot be read, 12 is torn, and 13 is one free
    /// cluster of zeros.
    fn run(options: Options<'_>) -> (RunCounts, Vec<&'static str>) {
        run_until(options, false)
    }

    fn run_until(options: Options<'_>, stopped: bool) -> (RunCounts, Vec<&'static str>) {
        let mut encrypted = one(102);
        encrypted[0x0C..0x0E].copy_from_slice(&0x4000u16.to_le_bytes());
        let mut torn = rec(FREED, &[one(103)]);
        torn[RECORD / 2 - 2] ^= 1;
        let records = [
            (8, rec(FREED, &[resident(0x80, 2, &[], b"inside")])),
            (9, rec(FREED, &[one(101)])),
            (10, rec(FREED, &[encrypted])),
            (11, rec(FREED, &[one(105)])),
            (12, torn),
            (13, rec(FREED, &[one(106)])),
        ];
        let mut reader = Failing {
            image: volume(&records, &[101]),
            bad: extent().start_byte().unwrap() + 105 * CLUSTER,
        };
        report(&mut reader, options, stopped)
    }

    fn report<R: EvidenceReader>(
        reader: &mut R,
        options: Options<'_>,
        stopped: bool,
    ) -> (RunCounts, Vec<&'static str>) {
        let boot = test_boot();
        let mft = Mft::open(reader, &boot, extent(), Default::default()).unwrap();
        let VolumeExtent { sector_count, .. } = extent();
        let site = Site {
            extent: extent(),
            number: 1,
            partition: Some(1),
            image_sectors: sector_count,
        };
        let mut counts = RunCounts::default();
        let mut heard = Names(Vec::new(), stopped);
        report_listing(reader, &mft, &boot, &site, options, &mut counts, &mut heard);
        (counts, heard.0)
    }

    fn inside() -> Sha256Digest {
        let mut hasher = Sha256Hasher::new();
        hasher.update(b"inside");
        hasher.finish().digest
    }

    #[test]
    fn without_recover_a_stream_that_passes_is_not_read() {
        let (counts, heard) = run(Options {
            recover: false,
            reference: None,
            output: None,
        });
        assert_eq!(counts.ntfs_passed(), 3);
        assert_eq!(counts.ntfs_refused(), 1);
        assert_eq!(counts.ntfs_not_assessed(), 1);
        assert_eq!(counts.ntfs_artifacts(), 0);
        assert_eq!(counts.ntfs_reused_records(), 1);
        assert_eq!(
            heard,
            [
                "content",
                "content",
                "content",
                "content",
                "content",
                "one unread"
            ]
        );
    }

    /// Record 8 is a compressed stream of one unit held in cluster 200.
    fn compressed() -> MemoryImage {
        let mut image = one_compressed(&[(1, Some(200)), (15, None)], CLUSTER, CLUSTER);
        image.write(
            extent().start_byte().unwrap() + 200 * CLUSTER,
            &packed(b'x'),
        );
        image
    }

    fn recovering(output: &std::path::Path) -> Options<'_> {
        Options {
            recover: true,
            reference: None,
            output: Some(output),
        }
    }

    #[test]
    fn a_unit_that_does_not_decompress_is_counted_refused_and_opens_no_file() {
        let output = scratch("ntfs-refused-unit");
        let mut image = compressed();
        image.write(extent().start_byte().unwrap() + 200 * CLUSTER, b"no chunk");
        let (counts, _) = report(&mut image, recovering(&output), false);
        assert_eq!(counts.ntfs_refused(), 1);
        assert_eq!(counts.ntfs_artifacts(), 0);
        assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
    }

    #[test]
    fn a_stream_of_zeros_is_refused_and_leaves_the_folder_empty() {
        let output = scratch("ntfs-zeros");
        let mut image = volume(&[(8, rec(FREED, &[one(100)]))], &[]);
        let (counts, heard) = report(&mut image, recovering(&output), false);
        assert_eq!(counts.ntfs_refused(), 1);
        assert_eq!(heard, ["zeros"]);
        assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
    }

    /// Fails the first read that starts at `bad`, and no later one.
    struct FailsOnce(Failing);

    impl EvidenceReader for FailsOnce {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
            let result = self.0.read_exact_at(offset, buf);
            if result.is_err() {
                self.0.bad = u64::MAX;
            }
            result
        }
    }

    #[test]
    fn a_stream_the_pass_cannot_read_is_not_extracted() {
        let output = scratch("ntfs-unread");
        let mut reader = FailsOnce(Failing {
            image: compressed(),
            bad: extent().start_byte().unwrap() + 200 * CLUSTER,
        });
        let (counts, heard) = report(&mut reader, recovering(&output), false);
        assert_eq!(counts.ntfs_not_extracted(), 1);
        assert_eq!(heard, ["content", "not extracted"]);
        assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
    }

    #[test]
    fn a_stopped_sink_gets_no_further_file() {
        let options = Options {
            recover: true,
            reference: None,
            output: None,
        };
        let (counts, _) = run_until(options, true);
        assert_eq!(counts.ntfs_artifacts(), 0);
        assert_eq!(counts.ntfs_not_extracted(), 0);
    }

    #[test]
    fn with_recover_each_artifact_is_counted_written_and_compared() {
        let output = scratch("ntfs-analysis");
        let options = Options {
            recover: true,
            reference: Some(inside()),
            output: Some(&output),
        };
        let (counts, heard) = run(options);
        assert_eq!(counts.ntfs_artifacts(), 1);
        assert_eq!(counts.ntfs_refused(), 2);
        assert_eq!(counts.ntfs_passed(), 0);
        assert_eq!(counts.ntfs_not_extracted(), 1);
        assert_eq!(counts.ntfs_matched(), 1);
        assert_eq!(counts.ntfs_differed(options), 0);
        assert_eq!(counts.ntfs_not_delivered(), 0);
        assert_eq!(
            heard,
            [
                "content",
                "extracted",
                "content",
                "content",
                "content",
                "not extracted",
                "zeros",
                "one unread"
            ]
        );
        let written = output.join("p1-r8-s0-a2.bin");
        assert_eq!(fs::read(written).unwrap(), b"inside");
        assert_eq!(fs::read_dir(&output).unwrap().count(), 1);

        // The name is taken now: read, and not handed to the operator.
        let (counts, _) = run(options);
        assert_eq!(counts.ntfs_not_delivered(), 1);
    }
}
