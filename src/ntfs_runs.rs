//! The NTFS run list: the bytes of a non-resident attribute that say which
//! clusters hold its data (stage S1, `ADR-0033`).
//!
//! A pure decoder over a slice, fuzzed alone and called by every later stage.
//! A header byte gives the byte counts of the run's length (unsigned) and of
//! its offset (signed, relative to the previous run; none is a sparse run);
//! a zero byte ends the list. What is refused follows what The Sleuth Kit,
//! `ntfs3`, `ntfs-3g` and `libfsntfs` decide, none of their code. Every
//! number is evidence: sums are checked and fields are read by slices that fail.

use std::fmt;

/// The widest length or offset field. A format limit: both are read into
/// 64 bits.
const MAX_FIELD_BYTES: usize = 8;

/// A run of clusters of one attribute.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DataRun {
    pub vcn: u64,
    /// Never 0.
    pub length: u64,
    /// `None` for a sparse run, which has no clusters on disk.
    pub lcn: Option<u64>,
}

/// The first check a run list failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RunError {
    /// A length field of 0 bytes (the length is compulsory) or a field wider
    /// than 8 bytes.
    FieldWidth {
        field: &'static str,
        width: u8,
    },
    /// A header's fields run past the end of the list.
    FieldPastEnd,
    ZeroLength,
    /// A run longer than the volume.
    LengthExceedsVolume {
        length: u64,
        cluster_count: u64,
    },
    /// A delta of 0 on any run after the first.
    ZeroDelta,
    NegativeLcn {
        lcn: i64,
    },
    /// A run that ends past the volume's last cluster.
    PastVolume {
        lcn: u64,
        length: u64,
    },
    /// A sum that does not fit 64 bits.
    Overflow,
    /// The list ends without its terminating zero byte.
    Unterminated,
    /// The runs do not add up to the attribute's clusters.
    CoverMismatch {
        covered_end: u64,
        expected_end: u64,
    },
    TooManyRuns {
        limit: usize,
    },
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FieldWidth { field, width } => {
                write!(f, "run list {field} field of {width} bytes is not 1 to 8")
            }
            Self::FieldPastEnd => f.write_str("run list field runs past the end of the attribute"),
            Self::ZeroLength => f.write_str("run list holds a run of 0 clusters"),
            Self::LengthExceedsVolume {
                length,
                cluster_count,
            } => write!(
                f,
                "run of {length} clusters is longer than the volume's {cluster_count}"
            ),
            Self::ZeroDelta => f.write_str("run list repeats the previous run's first cluster"),
            Self::NegativeLcn { lcn } => write!(f, "run list reaches cluster {lcn}"),
            Self::PastVolume { lcn, length } => {
                write!(f, "run of {length} clusters at {lcn} ends past the volume")
            }
            Self::Overflow => f.write_str("run list arithmetic overflows 64 bits"),
            Self::Unterminated => f.write_str("run list has no terminating zero byte"),
            Self::CoverMismatch {
                covered_end,
                expected_end,
            } => write!(
                f,
                "runs end at virtual cluster {covered_end}, the attribute ends at {expected_end}"
            ),
            Self::TooManyRuns { limit } => write!(f, "run list holds more than {limit} runs"),
        }
    }
}

/// `bytes` (at most 8) as a little-endian unsigned number.
fn unsigned(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte))
}

/// `bytes` (at most 8) as a little-endian two's-complement number: shifted to
/// the top of 64 bits and back, so the top bit of the last byte extends.
fn signed(bytes: &[u8]) -> i64 {
    let shift = 64 - 8 * u32::try_from(bytes.len().min(MAX_FIELD_BYTES)).unwrap_or(8);
    i64::from_le_bytes(unsigned(bytes).wrapping_shl(shift).to_le_bytes()).wrapping_shr(shift)
}

/// Decodes `list`, the bytes of a non-resident attribute after its header,
/// into runs, checking them against the volume and the attribute.
///
/// `start_vcn` and `end_vcn` are the attribute's own (an `end_vcn` of
/// `u64::MAX` is the empty attribute); the runs must cover exactly the
/// clusters from the first to the second inclusive. `cluster_count` is the
/// volume's. `limit` is the most runs accepted: a project bound, see
/// `ntfs_mft::MAX_MFT_RUNS`.
///
/// The first run's offset is absolute, so a first run of 0 is cluster 0,
/// which `$Boot` uses; a zero offset on a later run would start where the
/// previous run did and is refused.
pub fn decode_runs(
    list: &[u8],
    start_vcn: u64,
    end_vcn: u64,
    cluster_count: u64,
    limit: usize,
) -> Result<Vec<DataRun>, RunError> {
    let mut runs = Vec::new();
    decode_runs_into(&mut runs, list, start_vcn, end_vcn, cluster_count, limit)?;
    Ok(runs)
}

/// As [`decode_runs`], into `runs`, which is empty. Where the list is
/// refused, `runs` holds those read before the fault: each lies on the
/// volume, and none is known to be right.
pub fn decode_runs_into(
    runs: &mut Vec<DataRun>,
    list: &[u8],
    start_vcn: u64,
    end_vcn: u64,
    cluster_count: u64,
    limit: usize,
) -> Result<(), RunError> {
    let mut at = 0usize;
    let mut vcn = start_vcn;
    let mut lcn = 0i64;
    loop {
        let header = *list.get(at).ok_or(RunError::Unterminated)?;
        if header == 0 {
            break;
        }
        let (length_width, offset_width) = (header & 0x0F, header >> 4);
        if !(1..=MAX_FIELD_BYTES as u8).contains(&length_width) {
            return Err(RunError::FieldWidth {
                field: "length",
                width: length_width,
            });
        }
        if offset_width > MAX_FIELD_BYTES as u8 {
            return Err(RunError::FieldWidth {
                field: "offset",
                width: offset_width,
            });
        }
        let (length_bytes, offset_bytes) = (usize::from(length_width), usize::from(offset_width));
        // Both slices are checked against the list's end, and the byte after
        // them must be there too, for the terminator: a list whose last field
        // ends at the end is `Unterminated` on the next turn.
        let length_at = at + 1;
        let offset_at = length_at + length_bytes;
        let fields = list
            .get(length_at..offset_at)
            .zip(list.get(offset_at..offset_at + offset_bytes));
        let (length_field, offset_field) = fields.ok_or(RunError::FieldPastEnd)?;

        let length = unsigned(length_field);
        if length == 0 {
            return Err(RunError::ZeroLength);
        }
        if length > cluster_count {
            return Err(RunError::LengthExceedsVolume {
                length,
                cluster_count,
            });
        }
        let run_lcn = if offset_bytes == 0 {
            None
        } else {
            let delta = signed(offset_field);
            if delta == 0 && !runs.is_empty() {
                return Err(RunError::ZeroDelta);
            }
            lcn = lcn.checked_add(delta).ok_or(RunError::Overflow)?;
            let first = u64::try_from(lcn).map_err(|_| RunError::NegativeLcn { lcn })?;
            if first
                .checked_add(length)
                .is_none_or(|end| end > cluster_count)
            {
                return Err(RunError::PastVolume { lcn: first, length });
            }
            Some(first)
        };
        if runs.len() >= limit {
            return Err(RunError::TooManyRuns { limit });
        }
        runs.push(DataRun {
            vcn,
            length,
            lcn: run_lcn,
        });
        vcn = vcn.checked_add(length).ok_or(RunError::Overflow)?;
        at = offset_at + offset_bytes;
    }

    // `u64::MAX + 1` wraps to 0: the empty attribute ends before cluster 0.
    let expected_end = end_vcn.wrapping_add(1);
    if vcn != expected_end {
        return Err(RunError::CoverMismatch {
            covered_end: vcn,
            expected_end,
        });
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const VOLUME: u64 = 1000;

    /// One run's bytes: its length, and its delta (`None` for sparse), each
    /// in the fewest bytes that hold it.
    pub(crate) fn run(length: u64, delta: Option<i64>) -> Vec<u8> {
        let length_bytes: Vec<u8> = length
            .to_le_bytes()
            .into_iter()
            .take(8 - (length.leading_zeros() / 8) as usize)
            .collect();
        let delta_bytes: Vec<u8> = match delta {
            None => Vec::new(),
            Some(d) => {
                let all = d.to_le_bytes();
                // Drop a high byte while the one below keeps the sign.
                let mut n = 8;
                while n > 1
                    && (all[n - 1] == 0 && all[n - 2] & 0x80 == 0
                        || all[n - 1] == 0xFF && all[n - 2] & 0x80 != 0)
                {
                    n -= 1;
                }
                all[..n].to_vec()
            }
        };
        let mut out = vec![(delta_bytes.len() as u8) << 4 | length_bytes.len() as u8];
        out.extend(length_bytes);
        out.extend(delta_bytes);
        out
    }

    pub(crate) fn list(runs: &[Vec<u8>]) -> Vec<u8> {
        let mut out: Vec<u8> = runs.concat();
        out.push(0);
        out
    }

    fn decode(list: &[u8], end_vcn: u64) -> Result<Vec<DataRun>, RunError> {
        decode_runs(list, 0, end_vcn, VOLUME, 16)
    }

    #[test]
    fn a_single_run_decodes() {
        let runs = decode(&list(&[run(5, Some(10))]), 4).unwrap();
        assert_eq!(
            runs,
            [DataRun {
                vcn: 0,
                length: 5,
                lcn: Some(10)
            }]
        );
    }

    #[test]
    fn a_negative_delta_moves_back_from_the_previous_run() {
        let runs = decode(&list(&[run(3, Some(100)), run(2, Some(-40))]), 4).unwrap();
        assert_eq!(runs[1].lcn, Some(60));
        assert_eq!(runs[1].vcn, 3);
    }

    #[test]
    fn a_sparse_run_has_no_cluster_and_keeps_the_previous_one() {
        let runs = decode(
            &list(&[run(4, None), run(2, Some(7)), run(1, None), run(1, Some(3))]),
            7,
        )
        .unwrap();
        assert_eq!(runs[0].lcn, None);
        assert_eq!(runs[1].lcn, Some(7));
        assert_eq!(runs[3].lcn, Some(10));
    }

    #[test]
    fn an_empty_attribute_has_no_runs() {
        assert_eq!(decode_runs(&[0], 0, u64::MAX, VOLUME, 16), Ok(Vec::new()));
        assert_eq!(
            decode_runs(&[0], 0, 0, VOLUME, 16),
            Err(RunError::CoverMismatch {
                covered_end: 0,
                expected_end: 1
            })
        );
    }

    #[test]
    fn a_field_wider_than_eight_bytes_is_refused() {
        assert_eq!(
            decode(&[0x19, 1, 1, 1, 1, 1, 1, 1, 1, 1, 5, 0], 0),
            Err(RunError::FieldWidth {
                field: "length",
                width: 9
            })
        );
        assert_eq!(
            decode(&[0x91, 1, 5, 5, 5, 5, 5, 5, 5, 5, 5, 0], 0),
            Err(RunError::FieldWidth {
                field: "offset",
                width: 9
            })
        );
    }

    #[test]
    fn a_length_field_of_no_bytes_is_refused() {
        assert_eq!(
            decode(&[0x10, 5, 0], 0),
            Err(RunError::FieldWidth {
                field: "length",
                width: 0
            })
        );
    }

    #[test]
    fn a_field_ending_one_byte_past_the_list_is_refused() {
        // Needs three bytes; two are there.
        assert_eq!(decode(&[0x11, 5], 4), Err(RunError::FieldPastEnd));
        // Fits exactly, and leaves no byte for the terminator.
        assert_eq!(decode(&[0x11, 5, 10], 4), Err(RunError::Unterminated));
    }

    #[test]
    fn a_run_of_no_clusters_is_refused() {
        // The encoder writes no bytes for a length of 0, so the run is by hand.
        assert_eq!(decode(&[0x11, 0, 5, 0], 0), Err(RunError::ZeroLength));
    }

    #[test]
    fn a_zero_first_delta_is_cluster_zero_and_a_later_one_is_refused() {
        let runs = decode(&list(&[run(2, Some(0)), run(1, Some(9))]), 2).unwrap();
        assert_eq!(runs[0].lcn, Some(0));
        assert_eq!(runs[1].lcn, Some(9));
        assert_eq!(
            decode(&list(&[run(2, Some(4)), run(1, Some(0))]), 2),
            Err(RunError::ZeroDelta)
        );
    }

    /// `$Boot`'s run starts at cluster 0; a negative delta after it must be
    /// read as negative, not as a large positive one.
    #[test]
    fn a_negative_delta_after_a_run_at_cluster_zero_is_a_negative_cluster() {
        assert_eq!(
            decode(&list(&[run(2, Some(0)), run(1, Some(-1))]), 2),
            Err(RunError::NegativeLcn { lcn: -1 })
        );
    }

    #[test]
    fn a_first_run_before_the_volume_is_refused() {
        assert_eq!(
            decode(&list(&[run(1, Some(-5))]), 0),
            Err(RunError::NegativeLcn { lcn: -5 })
        );
    }

    #[test]
    fn a_sum_that_overflows_is_refused() {
        let big = run(1, Some(i64::MAX));
        assert_eq!(
            decode_runs(&list(&[big, run(1, Some(1))]), 0, 1, u64::MAX, 16),
            Err(RunError::Overflow)
        );
        // Two sparse runs of 2^63 clusters: the virtual cluster count wraps.
        let half = run(1 << 63, None);
        assert_eq!(
            decode_runs(&list(&[half.clone(), half]), 0, 0, u64::MAX, 16),
            Err(RunError::Overflow)
        );
    }

    #[test]
    fn a_run_past_the_volume_or_longer_than_it_is_refused() {
        assert_eq!(
            decode(&list(&[run(11, Some(995))]), 10),
            Err(RunError::PastVolume {
                lcn: 995,
                length: 11
            })
        );
        assert_eq!(
            decode(&list(&[run(1001, None)]), 1000),
            Err(RunError::LengthExceedsVolume {
                length: 1001,
                cluster_count: VOLUME
            })
        );
    }

    #[test]
    fn a_list_without_its_terminator_is_refused() {
        assert_eq!(decode(&[], 0), Err(RunError::Unterminated));
        assert_eq!(decode(&run(1, Some(5)), 0), Err(RunError::Unterminated));
    }

    #[test]
    fn more_runs_than_the_limit_are_refused() {
        let two = list(&[run(1, Some(5)), run(1, Some(5))]);
        assert_eq!(
            decode_runs(&two, 0, 1, VOLUME, 1),
            Err(RunError::TooManyRuns { limit: 1 })
        );
        assert!(decode_runs(&two, 0, 1, VOLUME, 2).is_ok());
    }

    #[test]
    fn runs_that_do_not_cover_the_attribute_exactly_are_refused() {
        let one = list(&[run(5, Some(10))]);
        for end in [3, 5] {
            assert_eq!(
                decode(&one, end),
                Err(RunError::CoverMismatch {
                    covered_end: 5,
                    expected_end: end + 1
                })
            );
        }
    }

    #[test]
    fn a_refused_list_leaves_the_runs_before_the_fault() {
        let first = run(5, Some(10));
        let cases = [
            (list(&[first.clone(), run(1, Some(5))]), 9, 2),
            (list(&[first.clone(), run(1, Some(-11))]), 5, 1),
            (list(&[first.clone(), run(1, Some(VOLUME as i64))]), 5, 1),
            (first, 4, 1),
        ];
        for (bytes, end, kept) in cases {
            let mut runs = Vec::new();
            assert!(decode_runs_into(&mut runs, &bytes, 0, end, VOLUME, 16).is_err());
            assert_eq!(runs.len(), kept);
            assert_eq!((runs[0].lcn, runs[0].length), (Some(10), 5));
        }
    }

    #[test]
    fn a_run_list_decodes_from_a_later_start() {
        let runs = decode_runs(&list(&[run(2, Some(10))]), 8, 9, VOLUME, 16).unwrap();
        assert_eq!(runs[0].vcn, 8);
    }

    #[test]
    fn the_encoder_round_trips_signed_deltas() {
        for delta in [
            0,
            1,
            -1,
            127,
            128,
            -128,
            -129,
            32767,
            -32768,
            i64::MAX,
            i64::MIN,
        ] {
            let bytes = run(1, Some(delta));
            let width = usize::from(bytes[0] >> 4);
            assert_eq!(signed(&bytes[2..2 + width]), delta);
        }
    }
}
