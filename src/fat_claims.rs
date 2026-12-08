//! Which deleted FAT32 entries claim a cluster another entry also claims
//! (ADR-0026 Decisions A and B).
//!
//! Pure: it takes the runs the walk collected and reads no evidence, so the
//! rule can be tested apart from any volume.
//!
//! # Algorithm
//!
//! Comparing every pair of runs is quadratic, and a hostile volume can make
//! every entry claim the same clusters. One sweep over the runs in order of
//! their first cluster cuts the cluster range into segments over which the
//! set of claimants does not change, and keeps each segment that two or more
//! claimants cover, with the two lowest `(place, slot)` owners among them.
//! A run is shared where the first such segment at or after its first
//! cluster begins inside it. Building is O(n log n) and a query is
//! O(log n), whatever the number of runs sharing a cluster.
//!
//! # What bounds the number of claims
//!
//! A claim is made for an entry of a directory listing the walk or the
//! orphan search read. Neither reads a cluster twice (`seen` in
//! `analysis.rs`), a listing holds at most [`crate::fat_directory::MAX_ENTRIES`]
//! entries, and an entry is 32 bytes of a data cluster, so the claims are
//! at most the volume's data bytes divided by 32. That is too many to hold
//! on a hostile volume (`SECURITY.md`, excessive allocations), so the walk
//! stops collecting at [`MAX_CLAIMS`], and a volume that reaches it has no
//! free run decided by this rule: see [`Claims::bound_reached`].

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap};

use crate::fat_directory::Place;

/// The most claims collected for one volume.
///
/// A bound the project chose, to keep the memory of the first walk in
/// proportion on a hostile volume; it is not a limit of the FAT32
/// specification. A claim takes 24 bytes, its owner 16 more, and the sweep
/// up to two stretches of 40 bytes a claim, so it holds the first walk to
/// roughly 120 MiB. The walk takes the bound as a parameter so that a test
/// can make it small.
pub const MAX_CLAIMS: usize = 1_048_576;

/// The deleted entry that owns a claim: where its directory entry is.
///
/// `place` is `Entry::place`, the directory cluster or root region that
/// holds the entry, and `slot` is `Entry::slot`, its position there. Two
/// entries never have the same owner, because no cluster is read twice and
/// the root region is read once. The order is the order rivals are chosen
/// in: by place, then slot.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Rival {
    /// Directory cluster or root region the entry was read from.
    pub place: Place,
    /// Position within that place, counting from zero.
    pub slot: usize,
}

/// The run of clusters one entry implies, and whose entry it is.
///
/// `first` and `last` are the run's first and last cluster, both inclusive,
/// with `first` at most `last`: a run is never empty (`ClusterRun`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Claim {
    /// First cluster of the run.
    pub first: u32,
    /// Last cluster of the run.
    pub last: u32,
    /// The entry that implies the run.
    pub owner: Rival,
}

/// A cluster another entry's run shares, and whose entry that is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Shared {
    /// The lowest cluster of the run that another run also holds.
    pub cluster: u32,
    /// Of the entries holding that cluster, the lowest by `(place, slot)`.
    pub rival: Rival,
}

/// A stretch of clusters held by the same two or more claims throughout.
#[derive(Clone, Copy, Debug)]
struct Segment {
    start: u32,
    end: u32,
    /// The two lowest owners among the claims covering the stretch. At
    /// least two cover it, so a run that is one of them still has another.
    lowest: Rival,
    second: Rival,
}

/// Every claim of one volume, ready to say which runs share a cluster.
#[derive(Clone, Default, Debug)]
pub struct Claims {
    /// Stretches covered at least twice, in order and without overlap.
    segments: Vec<Segment>,

    /// Whether the volume held more claims than [`MAX_CLAIMS`], so these
    /// claims are incomplete and say nothing about which runs are shared.
    bound_reached: bool,

    /// The owner of every claim collected, in order, one per claim; `None`
    /// for claims that do not track their owners ([`Claims::default`]).
    /// A run whose owner is not here was not collected, and is not decided:
    /// see [`Claims::is_missing`].
    owners: Option<Vec<Rival>>,
}

impl Claims {
    /// The claims of a volume that held more than the bound. They are not
    /// kept: with some missing, no run can be called unshared.
    pub fn bound_reached() -> Self {
        Claims {
            segments: Vec::new(),
            bound_reached: true,
            owners: None,
        }
    }

    /// Whether `owner`'s run was left out of these claims, so that the
    /// absence of a shared cluster says nothing about it.
    ///
    /// ADR-0026. The two walks of a volume should collect the same runs, but
    /// a run one of them did not reach would otherwise be called unshared
    /// where exactly one other run holds its clusters, because no stretch is
    /// covered twice. Always false for claims that do not track their owners
    /// ([`Claims::default`], which `assess_listed` uses and which decides
    /// nothing by claims).
    pub fn is_missing(&self, owner: Rival) -> bool {
        self.owners
            .as_ref()
            .is_some_and(|owners| owners.binary_search(&owner).is_err())
    }

    /// Whether the bound was reached, so that no run can be decided.
    pub fn is_bound_reached(&self) -> bool {
        self.bound_reached
    }

    /// Builds the claims of one volume. Claims with `first` above `last`
    /// cover nothing and are skipped.
    pub fn new(mut claims: Vec<Claim>) -> Self {
        claims.retain(|c| c.first <= c.last);
        claims.sort_unstable_by_key(|c| (c.first, c.owner));

        // One owner per claim, which is within the bound's memory.
        let mut owners: Vec<Rival> = claims.iter().map(|c| c.owner).collect();
        owners.sort_unstable();

        let mut segments = Vec::new();
        let mut active: BTreeSet<Rival> = BTreeSet::new();
        // The claims still active, soonest to end first. The end is held as
        // one past the last cluster, in 64 bits, so cluster `u32::MAX` ends.
        let mut ending: BinaryHeap<Reverse<(u64, Rival)>> = BinaryHeap::new();
        let mut next = 0;
        let mut at = 0u64;

        loop {
            let starting = claims.get(next).map(|c| c.first as u64);
            let ends = ending.peek().map(|Reverse((end, _))| *end);
            let boundary = match (starting, ends) {
                (Some(s), Some(e)) => s.min(e),
                (Some(b), None) | (None, Some(b)) => b,
                (None, None) => break,
            };

            // The claims over `at..boundary` are the active ones.
            if active.len() >= 2 && at < boundary {
                let mut owners = active.iter().copied();
                if let (Some(lowest), Some(second)) = (owners.next(), owners.next()) {
                    segments.push(Segment {
                        start: at as u32,
                        end: (boundary - 1) as u32,
                        lowest,
                        second,
                    });
                }
            }

            while let Some(Reverse((end, owner))) = ending.peek().copied() {
                if end != boundary {
                    break;
                }
                ending.pop();
                active.remove(&owner);
            }
            while let Some(claim) = claims.get(next).filter(|c| c.first as u64 == boundary) {
                active.insert(claim.owner);
                ending.push(Reverse((claim.last as u64 + 1, claim.owner)));
                next += 1;
            }
            at = boundary;
        }

        Claims {
            segments,
            bound_reached: false,
            owners: Some(owners),
        }
    }

    /// The lowest cluster of the run `first..=last` that a claim other than
    /// `owner`'s also holds, and the lowest entry holding it; `None` where
    /// the run shares no cluster. Adjacent runs do not share.
    ///
    /// The run must be one of the claims given to [`Claims::new`], under its
    /// own `owner`: a run that is not one is not seen to conflict with a
    /// single other run.
    pub fn shared(&self, first: u32, last: u32, owner: Rival) -> Option<Shared> {
        let index = self.segments.partition_point(|s| s.end < first);
        let segment = self.segments.get(index)?;
        let cluster = segment.start.max(first);
        if cluster > last {
            return None;
        }
        let rival = if segment.lowest == owner {
            segment.second
        } else {
            segment.lowest
        };
        Some(Shared { cluster, rival })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(cluster: u32, slot: usize) -> Rival {
        Rival {
            place: Place::Cluster(cluster),
            slot,
        }
    }

    fn claim(first: u32, last: u32, cluster: u32, slot: usize) -> Claim {
        Claim {
            first,
            last,
            owner: owner(cluster, slot),
        }
    }

    fn shared_of(claims: &[Claim], index: usize) -> Option<Shared> {
        let c = claims[index];
        Claims::new(claims.to_vec()).shared(c.first, c.last, c.owner)
    }

    #[test]
    fn a_shared_cluster_is_found_from_both_sides() {
        let claims = [claim(4, 6, 2, 2), claim(6, 6, 2, 4)];

        let one = shared_of(&claims, 0).expect("run 4-6 shares cluster 6");
        assert_eq!((one.cluster, one.rival), (6, owner(2, 4)));
        let other = shared_of(&claims, 1).expect("run 6-6 shares cluster 6");
        assert_eq!((other.cluster, other.rival), (6, owner(2, 2)));
    }

    #[test]
    fn adjacent_runs_do_not_share() {
        let claims = [claim(4, 6, 2, 2), claim(7, 9, 2, 3)];

        assert_eq!(shared_of(&claims, 0), None);
        assert_eq!(shared_of(&claims, 1), None);
    }

    #[test]
    fn a_run_does_not_conflict_with_itself() {
        let claims = [claim(4, 6, 2, 2), claim(20, 25, 2, 3)];

        assert_eq!(shared_of(&claims, 0), None);
        assert_eq!(shared_of(&claims, 1), None);
    }

    /// Two entries with the same slot in different directories are two
    /// owners, and each is the other's rival.
    #[test]
    fn entries_at_one_slot_of_different_directories_conflict() {
        let claims = [claim(5, 5, 3, 2), claim(5, 5, 4, 2)];

        assert_eq!(shared_of(&claims, 0).map(|s| s.rival), Some(owner(4, 2)));
        assert_eq!(shared_of(&claims, 1).map(|s| s.rival), Some(owner(3, 2)));
    }

    /// The rival named is the one holding the lowest shared cluster, not the
    /// lowest owner: here the run 10-19 meets owner (9, 9) at 15 first, and
    /// owner (2, 0) only at 18.
    #[test]
    fn the_lowest_shared_cluster_decides_the_rival() {
        let claims = [
            claim(10, 19, 5, 5),
            claim(18, 30, 2, 0),
            claim(15, 16, 9, 9),
        ];

        let found = shared_of(&claims, 0).expect("shares clusters");
        assert_eq!((found.cluster, found.rival), (15, owner(9, 9)));
    }

    /// Where several rivals hold the same lowest cluster, the lowest by
    /// `(cluster, slot)` is named, and a run that begins before them shares
    /// from their first cluster.
    #[test]
    fn rivals_holding_one_cluster_are_named_by_cluster_then_slot() {
        let claims = [
            claim(1, 20, 7, 0),
            claim(10, 12, 4, 9),
            claim(10, 30, 4, 3),
            claim(10, 11, 6, 0),
        ];

        let found = shared_of(&claims, 0).expect("shares clusters");
        assert_eq!((found.cluster, found.rival), (10, owner(4, 3)));
        // A run that is itself the lowest owner is told the next lowest.
        let found = shared_of(&claims, 2).expect("shares clusters");
        assert_eq!((found.cluster, found.rival), (10, owner(4, 9)));
    }

    /// Claims past the bound are not kept, so none can be said to be unshared:
    /// the type says so, and decides no run.
    #[test]
    fn claims_past_the_bound_say_so_and_decide_nothing() {
        let claims = Claims::bound_reached();

        assert!(claims.is_bound_reached());
        assert_eq!(claims.shared(4, 6, owner(2, 2)), None);
        assert!(!Claims::new(vec![claim(4, 6, 2, 2)]).is_bound_reached());
    }

    /// An owner none of the claims belongs to is missing; each owner that
    /// does is not. Claims that do not track owners miss none.
    #[test]
    fn an_owner_left_out_of_the_claims_is_missing() {
        let claims = Claims::new(vec![claim(4, 6, 2, 2), claim(10, 12, 3, 0)]);

        assert!(!claims.is_missing(owner(2, 2)));
        assert!(!claims.is_missing(owner(3, 0)));
        assert!(claims.is_missing(owner(2, 3)));
        assert!(claims.is_missing(owner(9, 2)));
        assert!(Claims::new(Vec::new()).is_missing(owner(2, 2)));
        assert!(!Claims::default().is_missing(owner(2, 2)));
    }

    /// Claims are ordered by where they start, owners by where they are
    /// listed; the two orders differ, and no owner may be lost to that.
    #[test]
    fn an_owner_is_found_whatever_order_its_run_starts_in() {
        let claims = Claims::new(vec![
            claim(4, 5, 5, 0),
            claim(10, 11, 4, 0),
            claim(20, 21, 3, 0),
        ]);

        for cluster in [3, 4, 5] {
            assert!(!claims.is_missing(owner(cluster, 0)));
        }
    }

    /// A run that starts inside another begins sharing at its own first
    /// cluster, not at the start of the stretch the sweep found.
    #[test]
    fn a_run_inside_another_shares_from_its_own_first_cluster() {
        let claims = [claim(1, 50, 2, 0), claim(30, 40, 2, 1)];

        assert_eq!(shared_of(&claims, 1).map(|s| s.cluster), Some(30));
        assert_eq!(shared_of(&claims, 0).map(|s| s.cluster), Some(30));
    }

    /// Runs ending at the last cluster a `u32` holds still end.
    #[test]
    fn a_run_ending_at_the_largest_cluster_is_handled() {
        let claims = [claim(u32::MAX - 1, u32::MAX, 2, 0), claim(5, 6, 2, 1)];

        assert_eq!(shared_of(&claims, 0), None);
        assert_eq!(shared_of(&claims, 1), None);
    }

    /// The sweep agrees with comparing every pair, on every small set of
    /// runs a simple generator makes.
    #[test]
    fn the_sweep_agrees_with_comparing_every_pair() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };

        for _ in 0..300 {
            let count = 1 + next(12) as usize;
            let claims: Vec<Claim> = (0..count)
                .map(|i| {
                    let first = 2 + next(30) as u32;
                    claim(first, first + next(8) as u32, 2 + next(4) as u32, i)
                })
                .collect();
            let all = Claims::new(claims.clone());

            for c in &claims {
                // The reference: the lowest cluster of the run that another
                // run holds, and the lowest owner among those holding it.
                let lowest = (c.first..=c.last).find(|x| {
                    claims
                        .iter()
                        .any(|o| o.owner != c.owner && o.first <= *x && *x <= o.last)
                });
                let expected = lowest.map(|x| {
                    let rival = claims
                        .iter()
                        .filter(|o| o.owner != c.owner && o.first <= x && x <= o.last)
                        .map(|o| o.owner)
                        .min()
                        .expect("a run holds this cluster");
                    Shared { cluster: x, rival }
                });

                assert_eq!(
                    all.shared(c.first, c.last, c.owner),
                    expected,
                    "claims {claims:?}, run {c:?}"
                );
            }
        }
    }
}
