//! Finding JPEG photos by their content, with no filesystem (`ADR-0036`).
//!
//! Every 512-byte sector start of the image is tried for `FF D8 FF`. A
//! candidate is checked whole by [`crate::jpeg`] before anything is written,
//! then read a second time and written through the one artifact writer
//! (`ADR-0003` section 3.1: a candidate is never written).

use std::path::PathBuf;

use crate::analysis::{Options, delivery};
use crate::evidence::EvidenceReader;
use crate::extraction::{ArtifactWriter, Extraction};
use crate::hash::{Sha256Digest, Sha256Hasher};
use crate::jpeg::{ByteSource, Fault, Reject, Stop, Whole, check};
use crate::validation::{Outcome, Validation, validate};

const SECTOR: u64 = 512;

/// Bytes read from the evidence at a time, at most.
const CHUNK: u64 = 64 * 1024;

/// Bounds of this project's choosing (`ADR-0036` Decision H).
#[derive(Clone, Copy)]
pub struct Bounds {
    /// Bytes of one candidate.
    pub candidate: u64,
    /// Bytes read for all candidates together.
    pub work: u64,
}

impl Bounds {
    /// 256 MiB a candidate; four times the image and 64 MiB for them all.
    pub fn for_image(length: u64) -> Self {
        Self {
            candidate: 256 << 20,
            work: length.saturating_mul(4).saturating_add(64 << 20),
        }
    }
}

/// One candidate's outcome. `inside` is the offset of a candidate that is
/// not whole and whose header holds this one.
pub enum Event<'a> {
    Whole {
        offset: u64,
        inside: Option<u64>,
        whole: Whole,
        extraction: &'a Extraction,
        validation: Validation,
        readback_matches: Option<bool>,
    },
    /// Failed or not checked; `reject`'s offsets are offsets in the image.
    NotWhole {
        offset: u64,
        inside: Option<u64>,
        reject: Reject,
    },
    /// Passed the check, and the second read did not give the same bytes.
    Lost {
        offset: u64,
        why: &'static str,
        /// A partial file that could not be removed, and why.
        leftover: Option<String>,
    },
}

/// What one search found and left unsearched.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Counts {
    pub whole: usize,
    pub not_whole: usize,
    pub not_checked: usize,
    pub lost: usize,
    /// Headers at sector starts inside a whole photo, not tried.
    pub inside_whole: usize,
    pub not_delivered: usize,
    pub matched: usize,
    pub differed: usize,
    pub unreadable_sectors: usize,
    /// Candidates a bound stopped.
    pub bounded: usize,
    /// The search ended before the image did: the work bound, or a report
    /// that could no longer be written.
    pub stopped: bool,
}

impl Counts {
    pub const fn found(&self) -> usize {
        self.whole + self.not_whole + self.not_checked + self.lost
    }

    /// Every sector start was tried.
    pub const fn searched(&self) -> bool {
        !self.stopped && self.unreadable_sectors == 0
    }

    /// Nothing was left undone by a bound or a read.
    pub const fn complete(&self) -> bool {
        self.searched() && self.bounded == 0 && self.lost == 0
    }
}

/// The bytes of one candidate, read as they are asked for and hashed.
struct Window<'a, R> {
    evidence: &'a mut R,
    length: u64,
    start: u64,
    /// The offset no byte at or past which is given, and why.
    limit: (u64, Stop),
    chunk: Vec<u8>,
    /// Image offset of `chunk[0]`.
    base: u64,
    at: usize,
    hasher: Sha256Hasher,
}

impl<R: EvidenceReader> Window<'_, R> {
    fn refill(&mut self) -> Result<(), Stop> {
        self.hasher.update(&self.chunk);
        self.base += self.chunk.len() as u64;
        self.at = 0;
        // A false start costs one small read; a photo soon reads in chunks.
        let wanted = (self.base - self.start).clamp(8 * SECTOR, CHUNK);
        for size in [wanted, SECTOR] {
            self.chunk
                .resize(size.min(self.length - self.base) as usize, 0);
            if self
                .evidence
                .read_exact_at(self.base, &mut self.chunk)
                .is_ok()
            {
                return Ok(());
            }
        }
        self.chunk.clear();
        Err(Stop::Unreadable)
    }

    /// The digest of the bytes given so far.
    fn digest(mut self) -> Sha256Digest {
        self.hasher.update(&self.chunk[..self.at]);
        self.hasher.finish().digest
    }
}

impl<R: EvidenceReader> ByteSource for Window<'_, R> {
    fn byte(&mut self) -> Result<u8, Stop> {
        let offset = self.offset();
        if offset >= self.length {
            return Err(Stop::End);
        }
        if offset >= self.limit.0 {
            return Err(self.limit.1);
        }
        if self.at == self.chunk.len() {
            self.refill()?;
        }
        self.at += 1;
        Ok(self.chunk[self.at - 1])
    }

    fn offset(&self) -> u64 {
        self.base + self.at as u64
    }
}

/// Searches `evidence`, reporting each candidate to `report`, which returns
/// `true` once it can take no more. Of `options`, the destination and the
/// reference digest are used.
pub fn run<R: EvidenceReader>(
    evidence: &mut R,
    length: u64,
    options: Options<'_>,
    bounds: Bounds,
    report: &mut dyn FnMut(Event<'_>) -> bool,
) -> Counts {
    let mut counts = Counts::default();
    let mut work = bounds.work;
    let mut scan = vec![0u8; CHUNK as usize];
    // Sector starts below this are inside a whole photo.
    let mut whole_until = 0;
    // The last candidate not whole whose header was not inside another's.
    let mut outer = (0, 0);

    'image: for first in (0..length).step_by(CHUNK as usize) {
        let size = CHUNK.min(length - first) as usize;
        let read = evidence.read_exact_at(first, &mut scan[..size]).is_ok();
        for at in (0..size).step_by(SECTOR as usize) {
            let offset = first + at as u64;
            let sector = &mut scan[at..size.min(at + SECTOR as usize)];
            if !read && evidence.read_exact_at(offset, sector).is_err() {
                counts.unreadable_sectors += 1;
                continue;
            }
            if !sector.starts_with(&[0xff, 0xd8, 0xff]) {
                continue;
            }
            if offset < whole_until {
                counts.inside_whole += 1;
                continue;
            }
            if work == 0 {
                counts.stopped = true;
                break 'image;
            }
            let inside = (offset < outer.1).then_some(outer.0);
            let limit = if work < bounds.candidate {
                (offset.saturating_add(work), Stop::WorkBound)
            } else {
                (offset.saturating_add(bounds.candidate), Stop::TooLong)
            };
            let mut window = Window {
                evidence: &mut *evidence,
                length,
                start: offset,
                limit,
                chunk: Vec::new(),
                base: offset,
                at: 0,
                hasher: Sha256Hasher::new(),
            };
            let verdict = check(&mut window);
            work = work.saturating_sub(window.offset() - offset);
            let stop = match verdict {
                Ok(whole) => {
                    let digest = window.digest();
                    whole_until = offset + whole.len;
                    let path = options
                        .output
                        .map(|directory| directory.join(format!("carve-{offset:020}.jpg")));
                    match write(evidence, offset, whole.len, digest, path) {
                        Ok(extraction) => {
                            counts.whole += 1;
                            let (delivered, readback_matches) = delivery(&extraction);
                            counts.not_delivered += usize::from(!delivered);
                            let validation = validate(digest, whole.len, options.reference);
                            counts.matched += usize::from(validation.outcome == Outcome::Match);
                            counts.differed += usize::from(validation.outcome == Outcome::Differs);
                            report(Event::Whole {
                                offset,
                                inside,
                                whole,
                                extraction: &extraction,
                                validation,
                                readback_matches,
                            })
                        }
                        Err((why, leftover)) => {
                            counts.lost += 1;
                            report(Event::Lost {
                                offset,
                                why,
                                leftover,
                            })
                        }
                    }
                }
                Err(reject) => {
                    match reject.fault {
                        Fault::NotChecked(_) => counts.not_checked += 1,
                        Fault::HeaderTooLong | Fault::Stopped(Stop::TooLong | Stop::WorkBound) => {
                            counts.not_checked += 1;
                            counts.bounded += 1;
                        }
                        _ => counts.not_whole += 1,
                    }
                    if inside.is_none() {
                        outer = (offset, reject.header_end);
                    }
                    report(Event::NotWhole {
                        offset,
                        inside,
                        reject,
                    })
                }
            };
            if stop {
                counts.stopped = true;
                break 'image;
            }
        }
    }
    counts
}

/// Reads the `length` bytes of a photo that passed, and writes them where
/// `path` names one. The file is removed where the evidence fails or gives
/// other bytes than were checked (`ADR-0015` Decision G).
fn write<R: EvidenceReader>(
    evidence: &mut R,
    offset: u64,
    length: u64,
    checked: Sha256Digest,
    path: Option<PathBuf>,
) -> Result<Extraction, (&'static str, Option<String>)> {
    let mut writer = ArtifactWriter::begin(path);
    let mut hasher = Sha256Hasher::new();
    let mut buffer = vec![0u8; CHUNK as usize];
    let mut done = 0;
    let mut why = None;
    while done < length && why.is_none() {
        let size = CHUNK.min(length - done) as usize;
        match evidence.read_exact_at(offset + done, &mut buffer[..size]) {
            Ok(()) => {
                writer.push(&buffer[..size]);
                hasher.update(&buffer[..size]);
                done += size as u64;
            }
            Err(_) => why = Some("the second read failed"),
        }
    }
    if why.is_none() && hasher.finish().digest != checked {
        why = Some("the second read gave other bytes");
    }
    match why {
        None => Ok(writer.finish(0)),
        Some(why) => Err((
            why,
            writer
                .abort()
                .map(|left| format!("{} left: {}", left.path.display(), left.removal)),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use crate::Error;
    use crate::evidence::tests::MemoryImage;
    use crate::extraction::Output;
    use crate::extraction::tests::scratch;
    use crate::jpeg::{MAX_HEADER, Unchecked};
    use crate::test_jpeg::{Spec, encode, marker_at, with_app1};

    /// What a search reported: offset, `inside`, and the outcome.
    type Seen = Vec<(u64, Option<u64>, Option<Fault>)>;

    fn search<R: EvidenceReader>(evidence: &mut R, length: u64, bounds: Bounds) -> (Counts, Seen) {
        let mut seen = Vec::new();
        let options = Options {
            recover: false,
            output: None,
            reference: None,
        };
        let counts = run(evidence, length, options, bounds, &mut |event| {
            seen.push(match event {
                Event::Whole { offset, inside, .. } => (offset, inside, None),
                Event::NotWhole {
                    offset,
                    inside,
                    reject,
                } => (offset, inside, Some(reject.fault)),
                Event::Lost { offset, .. } => (offset, None, None),
            });
            false
        });
        (counts, seen)
    }

    fn image(len: u64, pieces: &[(u64, &[u8])]) -> MemoryImage {
        let mut image = MemoryImage::new(len);
        for (at, bytes) in pieces {
            image.write(*at, bytes);
        }
        image
    }

    fn found(len: u64, pieces: &[(u64, &[u8])]) -> (Counts, Seen) {
        search(&mut image(len, pieces), len, Bounds::for_image(len))
    }

    fn photo(seed: u64) -> Vec<u8> {
        encode(&Spec {
            seed,
            ..Spec::default()
        })
    }

    #[test]
    fn photos_at_sector_starts_are_found_wherever_they_lie() {
        let (a, b) = (photo(1), photo(2));
        let second = 512 * (a.len() as u64).div_ceil(512);
        // Across a chunk's edge, and ending at an image end off a sector.
        let third = CHUNK - 512;
        let last = 2 * CHUNK;
        let len = last + a.len() as u64;
        let (counts, seen) = found(len, &[(0, &a), (second, &b), (third, &a), (last, &a)]);
        let offsets: Vec<u64> = seen.iter().map(|s| s.0).collect();
        assert_eq!(offsets, [0, second, third, last]);
        assert_eq!((counts.whole, counts.complete()), (4, true));
    }

    #[test]
    fn a_photo_off_a_sector_start_is_not_found() {
        let (counts, _) = found(8192, &[(513, &photo(1))]);
        assert_eq!(counts.found(), 0);
    }

    #[test]
    fn a_thumbnail_is_not_counted_as_its_photo() {
        let thumbnail = photo(2);
        // The APP1 payload starts 6 bytes into the parent.
        let payload = [&[0; 506][..], &thumbnail].concat();
        let parent = with_app1(&photo(1), &payload);
        let (counts, seen) = found(8192, &[(0, &parent)]);
        assert_eq!(seen, [(0, None, None)]);
        assert_eq!(counts.inside_whole, 1);

        let mut progressive = parent.clone();
        let sof = marker_at(&photo(1), 0xc0) + payload.len() + 4;
        progressive[sof + 1] = 0xc2;
        let (counts, seen) = found(8192, &[(0, &progressive)]);
        let not_checked = Some(Fault::NotChecked(Unchecked::Progressive));
        assert_eq!(seen, [(0, None, not_checked), (512, Some(0), None)]);
        assert_eq!((counts.whole, counts.not_checked), (1, 1));

        // A broken one inside does not take the label from the next.
        let broken = [0xff, 0xd8, 0xff, 0x00];
        let payload = [&[0; 506][..], &broken, &[0; 508], &thumbnail].concat();
        let mut outer = with_app1(&photo(1), &payload);
        outer[marker_at(&photo(1), 0xc0) + payload.len() + 4 + 1] = 0xc2;
        let (_, seen) = found(16384, &[(0, &outer)]);
        let inside: Vec<_> = seen.iter().map(|s| (s.0, s.1)).collect();
        assert_eq!(inside, [(0, None), (512, Some(0)), (1024, Some(0))]);
    }

    /// Limit of the method, pinned: the head of one photo joined to the
    /// tail of another of the same size and tables can pass.
    #[test]
    fn one_recorded_splice_passes() {
        let spec = |seed| Spec {
            width: 64,
            height: 64,
            seed,
            ..Spec::default()
        };
        let (a, b) = (encode(&spec(SPLICE.0)), encode(&spec(SPLICE.1)));
        let joined = [&a[..SPLICE.2], &b[SPLICE.3..]].concat();
        assert!(joined != a && joined != b);
        let (counts, _) = found(65536, &[(0, &joined)]);
        assert_eq!(counts.whole, 1);
    }

    /// Seeds of the two photos, where the first is cut and the second
    /// joins, found by trying cuts until one passed.
    const SPLICE: (u64, u64, usize, usize) = (1, 2, 539, 547);

    #[test]
    fn a_bound_is_reported_and_leaves_the_search_incomplete() {
        let a = photo(1);
        let len = 8192;
        let one = |candidate, work| {
            let bounds = Bounds { candidate, work };
            search(&mut image(len, &[(0, &a), (4096, &a)]), len, bounds)
        };
        let (counts, seen) = one(100, 1 << 20);
        assert_eq!(seen[0].2, Some(Fault::Stopped(Stop::TooLong)));
        assert_eq!(
            (counts.bounded, counts.searched(), counts.complete()),
            (2, true, false)
        );
        let (counts, seen) = one(1 << 20, 100);
        assert_eq!(seen[0].2, Some(Fault::Stopped(Stop::WorkBound)));
        assert_eq!(
            (seen.len(), counts.stopped, counts.searched()),
            (1, true, false)
        );
    }

    /// `ADR-0036` Decision F: a bound reached leaves the search incomplete.
    #[test]
    fn a_header_past_its_bound_leaves_the_search_incomplete() {
        let a = photo(1);
        let filler = [&[0xff, 0xe1, 0xfd, 0xea][..], &[0; 65_000]].concat();
        let segments = filler.repeat((MAX_HEADER / 65_000) as usize + 1);
        let long = [&a[..2], &segments, &a[2..]].concat();
        let (counts, seen) = found(long.len() as u64, &[(0, &long)]);
        assert_eq!(seen, [(0, None, Some(Fault::HeaderTooLong))]);
        assert_eq!((counts.not_checked, counts.bounded), (1, 1));
        assert!(counts.searched() && !counts.complete());
    }

    /// An image whose bytes in `bad` cannot be read, and whose byte
    /// `changes` is different from the second read of it on.
    struct Faulty {
        inner: MemoryImage,
        bad: std::ops::Range<u64>,
        changes: Option<u64>,
        /// Reads of `changes` still to give unchanged.
        clean: u32,
        fails: bool,
    }

    impl EvidenceReader for Faulty {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
            let end = offset + buf.len() as u64;
            let failed = || Error::from_io(Path::new("<faulty>"), std::io::ErrorKind::Other.into());
            if offset < self.bad.end && self.bad.start < end {
                return Err(failed());
            }
            self.inner.read_exact_at(offset, buf)?;
            if let Some(at) = self.changes.filter(|at| (offset..end).contains(at)) {
                if self.clean == 0 {
                    if self.fails {
                        return Err(failed());
                    }
                    buf[(at - offset) as usize] ^= 1;
                }
                self.clean = self.clean.saturating_sub(1);
            }
            Ok(())
        }
    }

    #[test]
    fn an_unreadable_sector_is_counted_and_the_rest_searched() {
        let a = photo(1);
        let len = 8192;
        let mut evidence = Faulty {
            inner: image(len, &[(0, &a), (4096, &a)]),
            bad: 2048..2560,
            changes: None,
            clean: 0,
            fails: false,
        };
        let (counts, seen) = search(&mut evidence, len, Bounds::for_image(len));
        assert_eq!(seen, [(0, None, None), (4096, None, None)]);
        assert_eq!((counts.unreadable_sectors, counts.searched()), (1, false));

        evidence.bad = 512..1024;
        let (_, seen) = search(&mut evidence, len, Bounds::for_image(len));
        assert_eq!(seen[0].2, Some(Fault::Stopped(Stop::Unreadable)));
    }

    /// The scan reads byte 100 once, the check once, and the write again.
    #[test]
    fn a_second_read_that_differs_or_fails_leaves_no_file() {
        let a = photo(1);
        let dir = scratch("carve-second-read");
        for fails in [false, true] {
            let mut evidence = Faulty {
                inner: image(8192, &[(0, &a)]),
                bad: 0..0,
                changes: Some(100),
                clean: 2,
                fails,
            };
            let options = Options {
                recover: false,
                output: Some(&dir),
                reference: None,
            };
            let mut lost = 0;
            let counts = run(
                &mut evidence,
                8192,
                options,
                Bounds::for_image(8192),
                &mut |event| {
                    if let Event::Lost { why, leftover, .. } = event {
                        assert_eq!(why.ends_with("failed"), fails, "{why}");
                        assert_eq!(leftover, None);
                        lost += 1;
                    }
                    false
                },
            );
            assert_eq!((lost, counts.lost, counts.whole), (1, 1, 0), "{fails}");
            assert!(!counts.complete());
            assert_eq!(std::fs::read_dir(&dir).expect("dir").count(), 0);
        }
    }

    #[test]
    fn a_whole_photo_is_written_and_an_existing_file_kept() {
        let a = photo(1);
        let dir = scratch("carve-written");
        let digest = {
            let mut hasher = Sha256Hasher::new();
            hasher.update(&a);
            hasher.finish().digest
        };
        let options = Options {
            recover: false,
            output: Some(&dir),
            reference: Some(digest),
        };
        for first in [true, false] {
            let mut outputs = Vec::new();
            let counts = run(
                &mut image(8192, &[(512, &a)]),
                8192,
                options,
                Bounds::for_image(8192),
                &mut |event| {
                    if let Event::Whole { extraction, .. } = event {
                        outputs.push(extraction.output.clone());
                    }
                    false
                },
            );
            assert_eq!(counts.matched, 1);
            assert_eq!(counts.not_delivered, usize::from(!first));
            let written = matches!(outputs[..], [Some(Output::Written { .. })]);
            assert_eq!(written, first);
        }
        let file = dir.join("carve-00000000000000000512.jpg");
        assert_eq!(std::fs::read(file).expect("written"), a);
    }

    #[test]
    fn a_report_that_stops_ends_the_search() {
        let a = photo(1);
        let mut events = 0;
        let options = Options {
            recover: false,
            output: None,
            reference: None,
        };
        let counts = run(
            &mut image(8192, &[(0, &a), (4096, &a)]),
            8192,
            options,
            Bounds::for_image(8192),
            &mut |_| {
                events += 1;
                true
            },
        );
        assert_eq!((events, counts.stopped), (1, true));
    }
}
