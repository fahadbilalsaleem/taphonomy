//! Recovery of a deleted file's data from a FAT12, FAT16 or FAT32 volume.
//!
//! # What a deleted entry says, and what it does not
//!
//! Deletion overwrites the first byte of the name with `0xE5` and zeroes the
//! cluster chain in every FAT. It leaves `DIR_FstClusHI`, `DIR_FstClusLO`
//! and `DIR_FileSize` intact, so a start and a length survive. EXP-0003.
//!
//! A start and a length imply a run of consecutive clusters. Nothing in the
//! evidence says the file occupied that run, because the entry that would
//! have said so is the one deletion destroyed. This module computes the run
//! the entry implies and reports it as an implication, not as a finding.
//!
//! Neither field is verified. A first cluster below 65,536 read from a
//! deleted entry cannot be distinguished from one whose high word was
//! destroyed, and `KNOWN_ISSUES.md` records that no fixture can exercise the
//! difference. `DIR_FileSize` is untrusted input under `SECURITY.md`
//! section 16 and is bounded here before it is used.
//!
//! # Scope
//!
//! ADR-0010 Decision A held that nothing in this module writes a file.
//! ADR-0015 supersedes it for M10: [`extract`] writes the artifact when the
//! caller supplies a [`Destination`], streaming it in the same pass that
//! hashes it, and reads it back to state whether what landed matches what
//! was read. Without a destination the behaviour is unchanged.
//!
//! Eligibility and the implied run are computed from the entry and the
//! volume's geometry alone, reading nothing, so they can be tested against
//! entries built by hand. [`assess`] reads the active FAT to check the run
//! against it. [`extract`] reads the run's data clusters, streaming one
//! cluster at a time, and returns a digest of the file's bytes without the
//! bytes themselves.
//!
//! # Which failures stop a run
//!
//! ADR-0015 Decision G. A read failure in the evidence voids the
//! extraction: the hasher did not see every byte, so there is no digest and
//! the error is returned. A failure on the destination does not. The run
//! read the evidence and hashed it, and a full disk says nothing about the
//! evidence, so the digest is reported together with a statement that
//! nothing was delivered. Everything in [`Output`] is a statement about the
//! destination.

use std::fmt;
use std::path::PathBuf;

use crate::error::Error;
use crate::evidence::EvidenceReader;
use crate::extraction::{ArtifactWriter, Leftover};
use crate::fat::FIRST_DATA_CLUSTER;
use crate::fat_claims::{Claims, Rival};
use crate::fat_directory::{
    DeletedKind, DirectoryError, Entry, EntryKind, FatWidth, cluster_offset, read_fat_entry,
};
use crate::fat32::FatBootSector;
use crate::filesystem::VolumeExtent;

pub use crate::extraction::{Destination, Extraction, Output};

/// The run of clusters a deleted entry implies for its content.
///
/// Every field is as the entry states it or is derived from what the entry
/// states. None of it has been checked against the FAT, and a run being
/// computable says nothing about whether the bytes in it are the file's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClusterRun {
    /// First cluster, assembled from the entry's high and low words.
    pub first_cluster: u32,
    /// Number of clusters `file_size` requires at this volume's cluster
    /// size. Always at least one, because an empty file is refused.
    pub cluster_count: u32,
    /// Size in bytes, as the entry states it.
    pub file_size: u32,
    /// Bytes of the final cluster lying past the file's end.
    ///
    /// This is file slack. It belongs to whatever occupied the cluster
    /// before, is evidence in its own right, and is not part of the file.
    /// ADR-0010 Decision E excludes it from the content and the digest.
    pub slack_bytes: u32,
}

impl ClusterRun {
    /// The last cluster the run covers.
    ///
    /// Saturating, because the fields are public and a run this module did
    /// not produce could hold anything. A run this module produced has been
    /// bounds checked and cannot saturate.
    pub const fn last_cluster(&self) -> u32 {
        self.first_cluster
            .saturating_add(self.cluster_count)
            .saturating_sub(1)
    }
}

/// Why a deleted entry's content cannot be located.
///
/// Every reason is named. ADR-0010 Decision D: an omitted field reads as an
/// absence of interest rather than an absence of evidence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ineligible {
    /// A deleted subdirectory. M7 recovers the data of a file.
    Directory,

    /// A deleted volume label, which locates no content.
    VolumeLabel,

    /// One component of a deleted long-name set, which locates no content.
    LongNameComponent,

    /// Both the directory and volume-id attribute bits are set, so the
    /// entry describes nothing the specification defines.
    InvalidEntry {
        /// The attribute byte as stored.
        attr: u8,
    },

    /// The entry states a size of zero, so there is no content to locate.
    EmptyFile,

    /// A FAT12 or FAT16 entry whose `DIR_FstClusHI` is not zero
    /// (`ADR-0028` Decision G). The specification says it is always zero
    /// there, so the cluster the data began at cannot be told.
    HighWordNotZero {
        /// The high word as stored.
        high: u16,
    },

    /// The entry names cluster 0 or 1, which the specification reserves.
    ///
    /// Cluster 0 is also what a live entry holds for an empty file, and
    /// what remains when a first cluster has been zeroed.
    ReservedFirstCluster {
        /// The cluster the entry names.
        cluster: u32,
    },

    /// The implied run extends past the volume's last data cluster.
    ///
    /// The size is evidence, not a fact, and a size large enough to run off
    /// the end of the volume is refused before any offset is computed from
    /// it.
    RunOutOfRange {
        /// Last cluster the run would cover. Held as `u64` because a run
        /// computed from an unchecked size can exceed `u32`.
        last_cluster: u64,
        /// Number of data clusters the volume declares.
        data_clusters: u32,
    },
}

impl fmt::Display for Ineligible {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ineligible::Directory => f.write_str("a deleted directory, not a file"),
            Ineligible::VolumeLabel => f.write_str("a deleted volume label"),
            Ineligible::LongNameComponent => f.write_str("a deleted long-name component"),
            Ineligible::InvalidEntry { attr } => {
                write!(f, "attribute {attr:#04x} describes no defined entry")
            }
            Ineligible::EmptyFile => f.write_str("size is zero, no content to locate"),
            Ineligible::HighWordNotZero { high } => write!(
                f,
                "DIR_FstClusHI is {high:#06x}, which FAT12 and FAT16 do not use, \
                 so the cluster its data began at cannot be told"
            ),
            Ineligible::ReservedFirstCluster { cluster } => {
                write!(f, "first cluster {cluster} is reserved")
            }
            Ineligible::RunOutOfRange {
                last_cluster,
                data_clusters,
            } => write!(
                f,
                "run would end at cluster {last_cluster}, past the {data_clusters} data clusters"
            ),
        }
    }
}

/// How the directory an entry was read from was reached.
///
/// ADR-0017 Decision C. In a listing the walk reached, only a deleted
/// entry's content is lost. In an orphaned listing, which nothing the run
/// read names, a live file entry's content is lost too: EXP-0007 measured
/// that a quick format leaves those entries unmarked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Listing {
    /// Reached by the walk from the root.
    Walked,

    /// Found by the orphan search, named by nothing the run read.
    Orphaned,
}

/// What a deleted entry's fields imply about its content.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Eligibility {
    /// The content cannot be located, for the reason given.
    Refused(Ineligible),

    /// The run the entry implies. Not yet checked against the FAT.
    Run(ClusterRun),
}

/// What the entry's own fields imply about where its content lay.
///
/// Returns `None` when the entry is not a deleted file, in which case the
/// question does not arise. A live entry's content is not lost, and
/// reporting it as unrecoverable would be false. This follows `associate`,
/// which answers the same way for the same reason.
///
/// ADR-0017 Decision C makes one exception: a live short-name file in an
/// orphaned listing. Its directory is named by nothing, so its content is
/// lost as a deleted file's is, and it is asked about under the same
/// conditions. A live directory there is not: Decision B reports it.
///
/// Reads no evidence. The answer is a function of the entry and the volume's
/// geometry, so a wrong answer here is a wrong answer about arithmetic and
/// not about what is on the disk.
fn eligibility(entry: &Entry, listing: Listing, boot: &FatBootSector) -> Option<Eligibility> {
    let refuse = |reason| Some(Eligibility::Refused(reason));

    let (directory, first_cluster, fst_clus_hi, file_size) = match (&entry.kind, listing) {
        (EntryKind::Deleted { was }, _) => match was {
            DeletedKind::LongName { .. } => return refuse(Ineligible::LongNameComponent),
            DeletedKind::VolumeLabel { .. } => return refuse(Ineligible::VolumeLabel),
            DeletedKind::Invalid { attr } => {
                return refuse(Ineligible::InvalidEntry { attr: *attr });
            }
            DeletedKind::ShortName {
                directory,
                first_cluster,
                fst_clus_hi,
                file_size,
                ..
            } => (*directory, *first_cluster, *fst_clus_hi, *file_size),
        },
        (
            EntryKind::ShortName {
                directory: false,
                first_cluster,
                fst_clus_hi,
                file_size,
                ..
            },
            Listing::Orphaned,
        ) => (false, *first_cluster, *fst_clus_hi, *file_size),
        _ => return None,
    };

    if directory {
        return refuse(Ineligible::Directory);
    }

    if file_size == 0 {
        return refuse(Ineligible::EmptyFile);
    }

    // `ADR-0028` Decision G. On FAT12 and FAT16 the high word is always zero
    // and `first_cluster` is the low word alone; where it is not zero, which
    // cluster the data began at cannot be told, and the first-cluster test
    // is the whole of the evidence for a deleted file. Refused before any
    // run is computed, so no claim is collected and no FAT entry is read.
    // Always zero on FAT32, whose `first_cluster` holds both words.
    if fst_clus_hi != 0 {
        return refuse(Ineligible::HighWordNotZero { high: fst_clus_hi });
    }

    if first_cluster < FIRST_DATA_CLUSTER {
        return refuse(Ineligible::ReservedFirstCluster {
            cluster: first_cluster,
        });
    }

    // In 64-bit arithmetic throughout. A size close to the 32-bit maximum
    // rounded up to a cluster boundary does not fit in 32 bits, and the
    // implied last cluster of an unchecked size need not either.
    let cluster_bytes = boot.geometry.cluster_bytes() as u64;
    let size = file_size as u64;

    let clusters_needed = size.div_ceil(cluster_bytes);
    let slack_bytes = (clusters_needed * cluster_bytes - size) as u32;

    // The bound is written as `enumerate_root` writes it, so that the two
    // cannot disagree about which clusters exist.
    let last_cluster = boot.geometry.cluster_count as u64 + FIRST_DATA_CLUSTER as u64;
    let last_in_run = first_cluster as u64 + clusters_needed - 1;

    if last_in_run >= last_cluster {
        return refuse(Ineligible::RunOutOfRange {
            last_cluster: last_in_run,
            data_clusters: boot.geometry.cluster_count,
        });
    }

    Some(Eligibility::Run(ClusterRun {
        first_cluster,
        cluster_count: clusters_needed as u32,
        file_size,
        slack_bytes,
    }))
}

/// The run an entry implies, whatever the FAT says of it.
///
/// `None` where the entry is not asked about or implies no run, for the
/// reasons [`eligibility`] gives. ADR-0026 Decision A: the claims of every
/// run are collected with this, so a run is computed in one place, and a run
/// the FAT shows broken is collected as well as one it shows free.
pub(crate) fn implied_run(
    entry: &Entry,
    listing: Listing,
    boot: &FatBootSector,
) -> Option<ClusterRun> {
    match eligibility(entry, listing, boot) {
        Some(Eligibility::Run(run)) => Some(run),
        Some(Eligibility::Refused(_)) | None => None,
    }
}

/// A run every cluster of which the active FAT reports as unallocated.
///
/// Constructible only by [`assess`], and only after every cluster in the run
/// has been read and found free. Extraction takes one of these, so a call
/// that extracts a run the FAT says is in use cannot be written: the
/// argument cannot be obtained. ADR-0010 Decision C, enforced by the
/// compiler rather than by discipline.
///
/// A free run is a necessary condition for attempting an extraction and not
/// a sufficient one for believing the result. Clusters can be written and
/// freed again, leaving the FAT zero and the content foreign. ADR-0003
/// section 4.2 forbids raising a level on the absence of contrary evidence,
/// and nothing here raises anything.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnallocatedRun(ClusterRun);

impl UnallocatedRun {
    /// The run, for reporting.
    ///
    /// Read-only. A `ClusterRun` copied out of this cannot be used to
    /// extract, because extraction requires the wrapper and not its
    /// contents.
    pub const fn run(&self) -> &ClusterRun {
        &self.0
    }
}

/// What the volume says about a deleted entry's content.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Assessment {
    /// The content cannot be located, for the reason given.
    Ineligible(Ineligible),

    /// A cluster inside the implied run is allocated, so the run is broken.
    ///
    /// Either the file was fragmented, or its clusters have been reused
    /// since it was deleted. In both cases the bytes at those offsets are
    /// not this file's. Where the first cluster itself is allocated, the
    /// entry may instead be the remains of a move within the volume, with a
    /// live entry elsewhere describing the same clusters and a better size.
    RunBroken {
        /// The run the entry implies.
        run: ClusterRun,
        /// The first cluster of the run that the FAT reports as in use.
        first_allocated: u32,
    },

    /// Every cluster in the implied run reads as unallocated, and another
    /// deleted entry's run shares a cluster with it.
    ///
    /// ADR-0026. Two entries cannot both be right about a cluster, and
    /// directory metadata does not say which. Both are refused, and each is
    /// told of the other. Only [`assess_claimed`] returns it, and only for a
    /// run that reads free: a run the FAT shows broken is [`RunBroken`]
    /// whatever else claims it.
    ///
    /// [`RunBroken`]: Assessment::RunBroken
    SharedRun {
        /// The run the entry implies.
        run: ClusterRun,
        /// The lowest cluster of the run that another run also holds.
        shared_cluster: u32,
        /// The entry holding it; of several, the lowest by `(place, slot)`.
        rival: Rival,
    },

    /// Every cluster in the implied run reads as unallocated, and whether
    /// another run shares one could not be decided: the volume held more
    /// claims than `fat_claims::MAX_CLAIMS`, so the claims are incomplete.
    ///
    /// ADR-0026. Recovering without the check would be unsafe; refusing is
    /// not. Returned by [`assess_claimed`] for every run that reads free,
    /// where `claims` says its bound was reached.
    ClaimsBoundReached {
        /// The run the entry implies.
        run: ClusterRun,
    },

    /// Every cluster in the implied run reads as unallocated, and the first
    /// walk of the volume did not collect this entry's run, so whether
    /// another run shares a cluster with it is not known.
    ///
    /// ADR-0026. A separate variant from [`ClaimsBoundReached`] because the
    /// reason differs and a report must not state one that did not happen:
    /// here the bound was not reached, and the claims are otherwise
    /// complete. It means the two walks disagreed; refusing is safe where
    /// deciding would not be, since a run no other claim overlaps looks
    /// unshared only because it was left out. Returned by
    /// [`assess_claimed`] where `claims` tracks its owners and this entry's
    /// is not among them.
    ///
    /// [`ClaimsBoundReached`]: Assessment::ClaimsBoundReached
    RunNotCollected {
        /// The run the entry implies.
        run: ClusterRun,
    },

    /// Every cluster in the implied run reads as unallocated, and no other
    /// run shares one.
    Recoverable(UnallocatedRun),
}

/// A failure that stopped an assessment from being made.
///
/// Distinct from [`Ineligible`], which is a fact about the evidence and
/// travels in the `Ok` arm. This is a fault in reading the evidence, not
/// something the evidence says.
#[derive(Debug)]
pub enum RecoveryError {
    /// An offset computation or a FAT read failed.
    ///
    /// Named for the module the shared helpers live in rather than for the
    /// kind of failure: `read_fat_entry` and `cluster_offset` return
    /// `DirectoryError` and stay in `fat_directory`. ADR-0010 Appendix B6.
    Directory(DirectoryError),

    /// A read of a data cluster failed.
    ///
    /// Distinct from the variant above, which reaches this module through
    /// the shared helpers. This one is a read this module made itself, and
    /// keeping them apart records where the failure happened.
    Evidence(Error),

    /// The evidence failed part way through an artifact, and the partial
    /// file could not be removed.
    ///
    /// ADR-0015 section 9 requires both failures to be reported. The
    /// evidence failure is the cause and voids the digest, so it is kept
    /// and is this error's source; the removal failure is a statement
    /// about the destination, carried beside it rather than in its place.
    PartialLeft {
        /// The evidence failure.
        cause: Box<RecoveryError>,
        /// The partial file that remains in the destination.
        path: PathBuf,
        /// Why it could not be removed.
        removal: String,
    },
}

impl From<DirectoryError> for RecoveryError {
    fn from(e: DirectoryError) -> Self {
        RecoveryError::Directory(e)
    }
}

impl From<Error> for RecoveryError {
    fn from(e: Error) -> Self {
        RecoveryError::Evidence(e)
    }
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecoveryError::Directory(e) => write!(f, "{e}"),
            RecoveryError::Evidence(e) => write!(f, "{e}"),
            RecoveryError::PartialLeft {
                cause,
                path,
                removal,
            } => write!(
                f,
                "{cause}; partial file {} left: {removal}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for RecoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RecoveryError::Directory(e) => Some(e),
            RecoveryError::Evidence(e) => Some(e),
            RecoveryError::PartialLeft { cause, .. } => Some(&**cause),
        }
    }
}

/// What the volume says about where a deleted entry's content lay.
///
/// Returns `None` when the entry is not a deleted file, in which case the
/// question does not arise.
///
/// Reads the active FAT and nothing else. No data cluster is touched, so
/// this costs one four-byte read per cluster of the implied run and reveals
/// nothing about the content.
///
/// The FAT can only refuse. Every cluster reading free does not establish
/// that the run holds this file's bytes; it establishes only that nothing
/// has claimed those clusters since the entry was deleted.
pub fn assess<R: EvidenceReader>(
    entry: &Entry,
    boot: &FatBootSector,
    extent: VolumeExtent,
    reader: &mut R,
) -> Result<Option<Assessment>, RecoveryError> {
    assess_listed(entry, Listing::Walked, boot, extent, reader)
}

/// [`assess`], for an entry read from a listing reached as `listing` says.
///
/// ADR-0017 Decision C. The run is inferred and checked exactly as it is
/// for a deleted entry; only which entries are asked about differs.
pub fn assess_listed<R: EvidenceReader>(
    entry: &Entry,
    listing: Listing,
    boot: &FatBootSector,
    extent: VolumeExtent,
    reader: &mut R,
) -> Result<Option<Assessment>, RecoveryError> {
    assess_claimed(entry, listing, boot, extent, reader, &Claims::default())
}

/// [`assess_listed`], with every other entry's claim known.
///
/// ADR-0026. A run that reads free is refused where `claims` holds another
/// run sharing a cluster with it. `claims` should hold this entry's own run,
/// as the entry implies it, under the entry's own `(place, slot)`: an
/// entry never conflicts with itself. Where claims that track their owners
/// do not, the run is refused undecided ([`Assessment::RunNotCollected`]),
/// and where they reached their bound it is
/// ([`Assessment::ClaimsBoundReached`]). Claims that do not track owners
/// ([`Claims::default`]) decide nothing by claims. Nothing here reads a
/// timestamp.
pub fn assess_claimed<R: EvidenceReader>(
    entry: &Entry,
    listing: Listing,
    boot: &FatBootSector,
    extent: VolumeExtent,
    reader: &mut R,
    claims: &Claims,
) -> Result<Option<Assessment>, RecoveryError> {
    let run = match eligibility(entry, listing, boot) {
        None => return Ok(None),
        Some(Eligibility::Refused(reason)) => return Ok(Some(Assessment::Ineligible(reason))),
        Some(Eligibility::Run(run)) => run,
    };

    // Derived here, never passed in. Where mirroring is disabled the other
    // FATs are stale, and an allocation answer read from a stale FAT would
    // be confidently wrong. `unwrap_or(0)` is not a fallback for a missing
    // answer: when mirroring is enabled every FAT is current.
    let fat_index = boot.active_fat().unwrap_or(0);

    let width = FatWidth::of(boot);

    for cluster in run.first_cluster..=run.last_cluster() {
        if read_fat_entry(reader, boot, extent, fat_index, width, cluster)? != 0 {
            return Ok(Some(Assessment::RunBroken {
                run,
                first_allocated: cluster,
            }));
        }
    }

    if claims.is_bound_reached() {
        return Ok(Some(Assessment::ClaimsBoundReached { run }));
    }

    let owner = Rival {
        place: entry.place,
        slot: entry.slot,
    };
    if claims.is_missing(owner) {
        return Ok(Some(Assessment::RunNotCollected { run }));
    }
    if let Some(shared) = claims.shared(run.first_cluster, run.last_cluster(), owner) {
        return Ok(Some(Assessment::SharedRun {
            run,
            shared_cluster: shared.cluster,
            rival: shared.rival,
        }));
    }

    Ok(Some(Assessment::Recoverable(UnallocatedRun(run))))
}

/// Reads a run's content and returns a digest of it.
///
/// Requires an [`UnallocatedRun`], which only [`assess`] produces and only
/// after every cluster in the run has read as free. A run the FAT reports as
/// in use cannot reach this function.
///
/// A digest is not a verdict. It states what these bytes are, not that these
/// bytes are the file's. Nothing here establishes that the run held this
/// file's content, and ADR-0003 section 3.1 governs what may be done with a
/// result no validator has seen.
///
/// Streams. One cluster-sized buffer is allocated and reused, so memory does
/// not scale with the declared size, which is untrusted evidence under
/// `SECURITY.md` section 16.
///
/// The final cluster is read whole, because a cluster is the unit the volume
/// addresses, and its slack is then excluded from the digest.
///
/// With a [`Destination`] the same bytes the hasher takes are written, in
/// the same pass, so no artifact is held in memory. ADR-0015 Decisions E
/// and F: exactly `file_size` bytes reach the file, and slack does not,
/// which is what makes the written file comparable to the digest.
pub fn extract<R: EvidenceReader>(
    found: &UnallocatedRun,
    boot: &FatBootSector,
    extent: VolumeExtent,
    reader: &mut R,
    destination: Option<Destination<'_>>,
) -> Result<Extraction, RecoveryError> {
    let run = found.run();
    let cluster_bytes = boot.geometry.cluster_bytes() as usize;

    let mut writer = ArtifactWriter::begin(destination.map(|d| d.path(run.first_cluster)));

    // One buffer for the whole run. `file_size` is never allocated.
    let mut buffer = vec![0u8; cluster_bytes];

    if let Err(e) = stream(found, boot, extent, reader, &mut buffer, &mut writer) {
        // ADR-0015 Decision G. The evidence failed, so there is no digest
        // to report and nothing may be left behind that looks like one.
        // Where something is left behind anyway, section 9 requires both
        // failures to be reported.
        return Err(match writer.abort() {
            Some(Leftover { path, removal }) => RecoveryError::PartialLeft {
                cause: Box::new(e),
                path,
                removal,
            },
            None => e,
        });
    }

    Ok(writer.finish(run.slack_bytes))
}

/// Reads the run, hashing every byte and writing those the file declares.
///
/// Split out so that a failure returns here and the caller can remove a
/// partial file before propagating it.
fn stream<R: EvidenceReader>(
    found: &UnallocatedRun,
    boot: &FatBootSector,
    extent: VolumeExtent,
    reader: &mut R,
    buffer: &mut [u8],
    writer: &mut ArtifactWriter,
) -> Result<(), RecoveryError> {
    let run = found.run();
    let cluster_bytes = buffer.len();
    let mut remaining = run.file_size as u64;

    for cluster in run.first_cluster..=run.last_cluster() {
        let offset = cluster_offset(boot, extent, cluster)?;
        reader.read_exact_at(offset, buffer)?;

        // The last cluster contributes only the bytes the file declares.
        // Every earlier one contributes all of them, because the run length
        // was computed from the same size.
        let take = remaining.min(cluster_bytes as u64) as usize;
        writer.push(&buffer[..take]);
        remaining -= take as u64;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::tests::MemoryImage;
    use crate::extraction::tests::scratch;
    use crate::fat_directory::{NAME_LEN, Place};
    use crate::hash::Sha256Digest;

    const START_LBA: u32 = 2048;
    const TOTAL_SECTORS: u32 = 129_024;

    /// Byte offset of the first FAT, and of the second.
    const FAT0_BASE: u64 = 1_064_960;
    const FAT1_BASE: u64 = 1_573_376;

    /// Byte offset of cluster 2, the first data cluster.
    const CLUSTER2_BASE: u64 = 2_081_792;

    /// Bytes in one cluster of the synthetic volume.
    const CLUSTER_BYTES: usize = 512;

    /// Bytes in the whole evidence image.
    const IMAGE_BYTES: u64 = 67_108_864;

    /// Data clusters in the synthetic volume, from its declared geometry:
    /// 129,024 total less 32 reserved and two FATs of 993 sectors each, at
    /// one sector per cluster. Asserted in `the_synthetic_geometry_holds`
    /// so that every boundary test below rests on a checked number.
    const DATA_CLUSTERS: u32 = 127_006;

    fn extent() -> VolumeExtent {
        VolumeExtent {
            start_lba: START_LBA,
            sector_count: TOTAL_SECTORS,
        }
    }

    /// A parsed boot sector for the synthetic volume, with mirroring on.
    fn boot() -> FatBootSector {
        boot_flags(0)
    }

    /// A parsed boot sector for the synthetic volume with the given
    /// `BPB_ExtFlags`.
    fn boot_flags(ext_flags: u16) -> FatBootSector {
        use crate::fat32::{
            OFF_BACKUP_BOOT_SECTOR, OFF_EXT_FLAGS, OFF_FS_INFO_SECTOR, OFF_ROOT_CLUSTER,
            parse_boot_sector,
        };

        let mut s = crate::fat::tests::fat32_sector();
        s[OFF_ROOT_CLUSTER..OFF_ROOT_CLUSTER + 4].copy_from_slice(&2u32.to_le_bytes());
        s[OFF_FS_INFO_SECTOR..OFF_FS_INFO_SECTOR + 2].copy_from_slice(&1u16.to_le_bytes());
        s[OFF_BACKUP_BOOT_SECTOR..OFF_BACKUP_BOOT_SECTOR + 2].copy_from_slice(&6u16.to_le_bytes());
        s[OFF_EXT_FLAGS..OFF_EXT_FLAGS + 2].copy_from_slice(&ext_flags.to_le_bytes());

        parse_boot_sector(&s, extent()).expect("the synthetic boot sector is valid FAT32")
    }

    /// Writes one FAT entry into the FAT beginning at `fat_base`.
    fn write_fat(image: &mut MemoryImage, fat_base: u64, cluster: u32, value: u32) {
        image.write(fat_base + cluster as u64 * 4, &value.to_le_bytes());
    }

    fn deleted(was: DeletedKind) -> Entry {
        Entry {
            place: Place::Cluster(2),
            slot: 0,
            kind: EntryKind::Deleted { was },
        }
    }

    fn deleted_file(first_cluster: u32, file_size: u32) -> Entry {
        deleted(DeletedKind::ShortName {
            surviving_name: [b'X'; NAME_LEN - 1],
            directory: false,
            first_cluster,
            fst_clus_hi: 0,
            file_size,
            nt_res: 0,
        })
    }

    fn run_of(entry: &Entry) -> ClusterRun {
        match eligibility(entry, Listing::Walked, &boot()) {
            Some(Eligibility::Run(run)) => run,
            other => panic!("expected a run, got {other:?}"),
        }
    }

    fn refusal_of(entry: &Entry) -> Ineligible {
        match eligibility(entry, Listing::Walked, &boot()) {
            Some(Eligibility::Refused(reason)) => reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// Every boundary test below is stated in terms of `DATA_CLUSTERS`. If
    /// the synthetic geometry ever changes, this fails first and says so,
    /// rather than the boundary tests failing for a reason that looks like
    /// an arithmetic bug.
    #[test]
    fn the_synthetic_geometry_holds() {
        let boot = boot();
        assert_eq!(boot.geometry.cluster_count, DATA_CLUSTERS);
        assert_eq!(boot.geometry.cluster_bytes(), 512);
        assert_eq!(
            (START_LBA as u64 + boot.geometry.reserved_sectors as u64) * 512,
            FAT0_BASE
        );
        assert_eq!(FAT0_BASE + boot.geometry.fat_size as u64 * 512, FAT1_BASE);
        assert_eq!(
            FAT1_BASE + boot.geometry.fat_size as u64 * 512,
            CLUSTER2_BASE
        );
        assert_eq!(boot.geometry.cluster_bytes() as usize, CLUSTER_BYTES);
    }

    #[test]
    fn a_live_entry_is_not_asked_about() {
        let live = Entry {
            place: Place::Cluster(2),
            slot: 0,
            kind: EntryKind::ShortName {
                name: Some("KEEP    TXT".to_string()),
                raw_name: [b'K'; NAME_LEN],
                directory: false,
                first_cluster: 7,
                fst_clus_hi: 0,
                file_size: 30,
                nt_res: 0,
            },
        };

        assert_eq!(eligibility(&live, Listing::Walked, &boot()), None);
    }

    /// ADR-0017 Decision C. In an orphaned listing a live file is asked
    /// about under a deleted file's conditions, including their refusals,
    /// and a live directory is still not asked about. The same live file in
    /// a walked listing is not asked about at all.
    #[test]
    fn an_orphaned_listing_offers_its_live_files() {
        let live = |directory, file_size| Entry {
            place: Place::Cluster(4),
            slot: 2,
            kind: EntryKind::ShortName {
                name: Some("IMG_0001.JPG".to_string()),
                raw_name: *b"IMG_0001JPG",
                directory,
                first_cluster: 5,
                fst_clus_hi: 0,
                file_size,
                nt_res: 0,
            },
        };

        match eligibility(&live(false, 13), Listing::Orphaned, &boot()) {
            Some(Eligibility::Run(run)) => {
                assert_eq!(run.first_cluster, 5);
                assert_eq!(run.cluster_count, 1);
                assert_eq!(run.file_size, 13);
            }
            other => panic!("expected a run, got {other:?}"),
        }
        assert_eq!(
            eligibility(&live(false, 0), Listing::Orphaned, &boot()),
            Some(Eligibility::Refused(Ineligible::EmptyFile))
        );
        assert_eq!(
            eligibility(&live(true, 0), Listing::Orphaned, &boot()),
            None
        );
        assert_eq!(
            eligibility(&live(false, 13), Listing::Walked, &boot()),
            None
        );
    }

    /// ADR-0017 Decision C. A deleted entry is asked about the same way
    /// whichever listing it was read from.
    #[test]
    fn a_deleted_file_is_asked_about_in_either_listing() {
        let entry = deleted_file(4, 30);
        assert_eq!(
            eligibility(&entry, Listing::Orphaned, &boot()),
            eligibility(&entry, Listing::Walked, &boot())
        );
    }

    #[test]
    fn a_terminator_is_not_asked_about() {
        let entry = Entry {
            place: Place::Cluster(2),
            slot: 0,
            kind: EntryKind::Terminator,
        };

        assert_eq!(eligibility(&entry, Listing::Walked, &boot()), None);
    }

    #[test]
    fn a_deleted_long_name_component_is_refused() {
        let entry = deleted(DeletedKind::LongName { checksum: 0x5A });
        assert_eq!(refusal_of(&entry), Ineligible::LongNameComponent);
    }

    #[test]
    fn a_deleted_volume_label_is_refused() {
        let entry = deleted(DeletedKind::VolumeLabel {
            surviving_name: [b'X'; NAME_LEN - 1],
        });
        assert_eq!(refusal_of(&entry), Ineligible::VolumeLabel);
    }

    #[test]
    fn a_deleted_invalid_entry_is_refused_with_its_attribute() {
        let entry = deleted(DeletedKind::Invalid { attr: 0x18 });
        assert_eq!(
            refusal_of(&entry),
            Ineligible::InvalidEntry { attr: 0x18 },
            "the attribute must be carried, not summarised away"
        );
    }

    #[test]
    fn a_deleted_directory_is_refused() {
        let entry = deleted(DeletedKind::ShortName {
            surviving_name: [b'X'; NAME_LEN - 1],
            directory: true,
            first_cluster: 5,
            fst_clus_hi: 0,
            file_size: 0,
            nt_res: 0,
        });

        assert_eq!(
            refusal_of(&entry),
            Ineligible::Directory,
            "a directory is refused for being a directory, not for its zero size"
        );
    }

    #[test]
    fn a_deleted_empty_file_is_refused() {
        assert_eq!(refusal_of(&deleted_file(3, 0)), Ineligible::EmptyFile);
    }

    #[test]
    fn a_reserved_first_cluster_is_refused() {
        for cluster in [0, 1] {
            assert_eq!(
                refusal_of(&deleted_file(cluster, 30)),
                Ineligible::ReservedFirstCluster { cluster },
                "cluster {cluster} is reserved"
            );
        }
    }

    #[test]
    fn a_file_shorter_than_a_cluster_occupies_one() {
        let run = run_of(&deleted_file(4, 30));

        assert_eq!(run.first_cluster, 4);
        assert_eq!(run.cluster_count, 1);
        assert_eq!(run.file_size, 30);
        assert_eq!(run.slack_bytes, 482);
        assert_eq!(run.last_cluster(), 4);
    }

    #[test]
    fn a_file_that_fills_a_cluster_exactly_has_no_slack() {
        let run = run_of(&deleted_file(4, 512));

        assert_eq!(run.cluster_count, 1);
        assert_eq!(run.slack_bytes, 0);
        assert_eq!(run.last_cluster(), 4);
    }

    #[test]
    fn one_byte_past_a_cluster_needs_a_second() {
        let run = run_of(&deleted_file(4, 513));

        assert_eq!(run.cluster_count, 2);
        assert_eq!(run.slack_bytes, 511);
        assert_eq!(run.last_cluster(), 5);
    }

    /// The highest cluster the volume has is `DATA_CLUSTERS + 1`, because
    /// numbering starts at two. A one-cluster run there is inside the
    /// volume and must be accepted.
    #[test]
    fn a_run_ending_on_the_last_data_cluster_is_accepted() {
        let last = DATA_CLUSTERS + FIRST_DATA_CLUSTER - 1;
        let run = run_of(&deleted_file(last, 1));

        assert_eq!(run.last_cluster(), last);
    }

    /// One cluster further is outside it and must be refused. This and the
    /// test above are the pair that would catch an off-by-one; either alone
    /// would not.
    #[test]
    fn a_run_ending_one_past_the_last_data_cluster_is_refused() {
        let last = DATA_CLUSTERS + FIRST_DATA_CLUSTER - 1;

        assert_eq!(
            refusal_of(&deleted_file(last, 513)),
            Ineligible::RunOutOfRange {
                last_cluster: last as u64 + 1,
                data_clusters: DATA_CLUSTERS,
            }
        );
    }

    /// A size near the 32-bit maximum rounds up past `u32::MAX` and the
    /// implied last cluster does not fit in 32 bits. Both are computed in
    /// 64-bit arithmetic, so this refuses rather than wrapping into a run
    /// that looks valid.
    #[test]
    fn a_size_that_overflows_32_bit_arithmetic_is_refused() {
        let reason = refusal_of(&deleted_file(u32::MAX - 1, u32::MAX));

        match reason {
            Ineligible::RunOutOfRange { last_cluster, .. } => assert!(
                last_cluster > u32::MAX as u64,
                "the implied last cluster should exceed u32, got {last_cluster}"
            ),
            other => panic!("expected RunOutOfRange, got {other:?}"),
        }
    }

    #[test]
    fn every_refusal_renders_without_panicking() {
        let reasons = [
            Ineligible::Directory,
            Ineligible::VolumeLabel,
            Ineligible::LongNameComponent,
            Ineligible::InvalidEntry { attr: 0x18 },
            Ineligible::EmptyFile,
            Ineligible::ReservedFirstCluster { cluster: 1 },
            Ineligible::RunOutOfRange {
                last_cluster: 127_008,
                data_clusters: DATA_CLUSTERS,
            },
        ];

        for reason in reasons {
            assert!(!reason.to_string().is_empty(), "{reason:?} rendered empty");
        }
    }

    /// Reads an assessment that must exist and must not fail.
    fn assessed(entry: &Entry, boot: &FatBootSector, image: &mut MemoryImage) -> Assessment {
        assess(entry, boot, extent(), image)
            .expect("no read in these fixtures runs past the end")
            .expect("the entry is a deleted file")
    }

    #[test]
    fn a_free_run_is_recoverable() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);

        match assessed(&deleted_file(4, 513), &boot, &mut image) {
            Assessment::Recoverable(found) => {
                assert_eq!(found.run().first_cluster, 4);
                assert_eq!(found.run().cluster_count, 2);
                assert_eq!(found.run().last_cluster(), 5);
            }
            other => panic!("expected Recoverable, got {other:?}"),
        }
    }

    /// `ADR-0026`. What `assess_claimed` decides for the entry at cluster 2,
    /// slot 0, whose free run is 4 to 5, given `claims`.
    fn assessed_with(claims: &Claims, image: &mut MemoryImage) -> Assessment {
        assess_claimed(
            &deleted_file(4, 513),
            Listing::Walked,
            &boot(),
            extent(),
            image,
            claims,
        )
        .expect("no read in these fixtures runs past the end")
        .expect("the entry is a deleted file")
    }

    fn claim(first: u32, last: u32, slot: usize) -> crate::fat_claims::Claim {
        crate::fat_claims::Claim {
            first,
            last,
            owner: Rival {
                place: Place::Cluster(2),
                slot,
            },
        }
    }

    /// A free run whose owner the claims do not hold was not collected, and
    /// is refused undecided, though the one claim they do hold shares its
    /// clusters and no stretch is covered twice: left out, it would pass.
    #[test]
    fn a_free_run_the_claims_left_out_is_refused_undecided() {
        let mut image = MemoryImage::new(IMAGE_BYTES);
        let claims = Claims::new(vec![claim(5, 6, 1)]);

        match assessed_with(&claims, &mut image) {
            Assessment::RunNotCollected { run } => assert_eq!(run.first_cluster, 4),
            other => panic!("expected RunNotCollected, got {other:?}"),
        }
    }

    /// The same run, collected: it shares cluster 5 and is refused for it.
    #[test]
    fn a_free_run_the_claims_hold_is_decided_by_them() {
        let mut image = MemoryImage::new(IMAGE_BYTES);
        let claims = Claims::new(vec![claim(4, 5, 0), claim(5, 6, 1)]);

        match assessed_with(&claims, &mut image) {
            Assessment::SharedRun {
                shared_cluster,
                rival,
                ..
            } => assert_eq!((shared_cluster, rival.slot), (5, 1)),
            other => panic!("expected SharedRun, got {other:?}"),
        }

        let alone = Claims::new(vec![claim(4, 5, 0)]);
        assert!(matches!(
            assessed_with(&alone, &mut image),
            Assessment::Recoverable(_)
        ));
    }

    /// Claims that track no owners decide nothing by claims: `assess_listed`
    /// is as it was. A run the FAT shows broken is refused for that whatever
    /// the claims hold.
    #[test]
    fn claims_without_owners_and_a_broken_run_are_unaffected() {
        let mut image = MemoryImage::new(IMAGE_BYTES);
        assert!(matches!(
            assessed_with(&Claims::default(), &mut image),
            Assessment::Recoverable(_)
        ));

        write_fat(&mut image, FAT0_BASE, 5, 0x0FFF_FFFF);
        let claims = Claims::new(vec![claim(5, 6, 1)]);
        assert!(matches!(
            assessed_with(&claims, &mut image),
            Assessment::RunBroken { .. }
        ));
    }

    #[test]
    fn an_allocated_cluster_inside_the_run_breaks_it() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);
        write_fat(&mut image, FAT0_BASE, 5, 0x0FFF_FFFF);

        match assessed(&deleted_file(4, 1025), &boot, &mut image) {
            Assessment::RunBroken {
                run,
                first_allocated,
            } => {
                assert_eq!(first_allocated, 5);
                assert_eq!(run.cluster_count, 3, "the run is still reported in full");
            }
            other => panic!("expected RunBroken, got {other:?}"),
        }
    }

    /// The starting cluster is refused like any other. It is also the case
    /// where the entry may be the remains of a move rather than a deletion.
    #[test]
    fn an_allocated_first_cluster_breaks_the_run() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);
        write_fat(&mut image, FAT0_BASE, 4, 0x0FFF_FFFF);

        match assessed(&deleted_file(4, 30), &boot, &mut image) {
            Assessment::RunBroken {
                first_allocated, ..
            } => assert_eq!(first_allocated, 4),
            other => panic!("expected RunBroken, got {other:?}"),
        }
    }

    #[test]
    fn the_earliest_allocated_cluster_is_the_one_reported() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);
        write_fat(&mut image, FAT0_BASE, 6, 0x0FFF_FFFF);
        write_fat(&mut image, FAT0_BASE, 5, 0x0FFF_FFFF);

        match assessed(&deleted_file(4, 2000), &boot, &mut image) {
            Assessment::RunBroken {
                first_allocated, ..
            } => assert_eq!(first_allocated, 5, "5 is reached before 6"),
            other => panic!("expected RunBroken, got {other:?}"),
        }
    }

    #[test]
    fn an_ineligible_entry_is_reported_as_ineligible() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);
        let entry = deleted(DeletedKind::ShortName {
            surviving_name: [b'X'; NAME_LEN - 1],
            directory: true,
            first_cluster: 5,
            fst_clus_hi: 0,
            file_size: 0,
            nt_res: 0,
        });

        assert_eq!(
            assessed(&entry, &boot, &mut image),
            Assessment::Ineligible(Ineligible::Directory)
        );
    }

    #[test]
    fn a_live_entry_is_not_assessed() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);
        let entry = Entry {
            place: Place::Cluster(2),
            slot: 0,
            kind: EntryKind::Terminator,
        };

        assert_eq!(
            assess(&entry, &boot, extent(), &mut image).expect("no read is attempted"),
            None
        );
    }

    /// ADR-0010 Appendix B7. Mirroring disabled and FAT 1 active: the answer
    /// must come from FAT 1, which says the cluster is in use, and not from
    /// FAT 0, which is stale and says it is free.
    #[test]
    fn the_active_fat_is_read_when_mirroring_is_disabled() {
        let boot = boot_flags(0x0081);
        assert_eq!(boot.active_fat(), Some(1), "fixture premise");

        let mut image = MemoryImage::new(IMAGE_BYTES);
        write_fat(&mut image, FAT1_BASE, 4, 0x0FFF_FFFF);

        match assessed(&deleted_file(4, 30), &boot, &mut image) {
            Assessment::RunBroken {
                first_allocated, ..
            } => assert_eq!(first_allocated, 4),
            other => panic!("FAT 1 is active and reports cluster 4 in use, got {other:?}"),
        }
    }

    /// The other half of the pair. With mirroring enabled FAT 0 is
    /// authoritative, and a value written only into FAT 1 must not be read.
    /// Either test alone would pass with the index chosen wrongly.
    #[test]
    fn fat_zero_is_read_when_mirroring_is_enabled() {
        let boot = boot();
        assert_eq!(boot.active_fat(), None, "fixture premise");

        let mut image = MemoryImage::new(IMAGE_BYTES);
        write_fat(&mut image, FAT1_BASE, 4, 0x0FFF_FFFF);

        match assessed(&deleted_file(4, 30), &boot, &mut image) {
            Assessment::Recoverable(_) => {}
            other => panic!("FAT 0 is authoritative and reports cluster 4 free, got {other:?}"),
        }
    }

    /// A fault in reading is an error. It is not an `Ineligible`, which is
    /// something the evidence says rather than something that went wrong.
    #[test]
    fn a_read_past_the_end_of_evidence_is_an_error_not_a_refusal() {
        let boot = boot();
        let mut image = MemoryImage::new(FAT0_BASE);

        let result = assess(&deleted_file(4, 30), &boot, extent(), &mut image);

        assert!(
            matches!(result, Err(RecoveryError::Directory(_))),
            "expected a read failure, got {result:?}"
        );
    }

    #[test]
    fn a_recovery_error_renders_and_carries_its_source() {
        let boot = boot();
        let mut image = MemoryImage::new(FAT0_BASE);
        let error = assess(&deleted_file(4, 30), &boot, extent(), &mut image)
            .expect_err("the read runs past the end");

        assert!(!error.to_string().is_empty());
        assert!(std::error::Error::source(&error).is_some());
    }

    /// Writes raw bytes at the start of a data cluster.
    fn write_cluster_bytes(image: &mut MemoryImage, cluster: u32, bytes: &[u8]) {
        image.write(
            CLUSTER2_BASE + (cluster as u64 - 2) * CLUSTER_BYTES as u64,
            bytes,
        );
    }

    /// The digest of exactly these bytes.
    ///
    /// Computed through `hash_reader` over an independently built slice, so
    /// what the assertion tests is which bytes `extract` hashed. That the
    /// digest is SHA-256 is established by `tests/nist_vectors.rs`.
    fn digest_of(bytes: &[u8]) -> Sha256Digest {
        let mut input = bytes;
        crate::hash::hash_reader(&mut input)
            .expect("hashing a slice cannot fail")
            .digest
    }

    /// An `UnallocatedRun` obtained the only way there is: by assessing an
    /// entry against a FAT that reports every cluster free.
    fn recoverable(entry: &Entry, boot: &FatBootSector, image: &mut MemoryImage) -> UnallocatedRun {
        match assessed(entry, boot, image) {
            Assessment::Recoverable(found) => found,
            other => panic!("expected Recoverable, got {other:?}"),
        }
    }

    #[test]
    fn a_file_shorter_than_a_cluster_hashes_only_its_own_bytes() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);
        let content = b"taphonomy no long name fixture";
        write_cluster_bytes(&mut image, 4, content);

        let found = recoverable(&deleted_file(4, content.len() as u32), &boot, &mut image);
        let extracted =
            extract(&found, &boot, extent(), &mut image, None).expect("the run is readable");

        assert_eq!(extracted.digest, digest_of(content));
        assert_eq!(extracted.bytes_hashed, content.len() as u64);
    }

    /// The bytes past the file's end are the previous occupant's. Reading
    /// the cluster whole is correct; hashing it whole is not.
    #[test]
    fn slack_is_read_and_not_hashed() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);

        let mut cluster = vec![0xAAu8; CLUSTER_BYTES];
        let content = b"thirty bytes of file content..";
        cluster[..content.len()].copy_from_slice(content);
        write_cluster_bytes(&mut image, 4, &cluster);

        let found = recoverable(&deleted_file(4, content.len() as u32), &boot, &mut image);
        let extracted =
            extract(&found, &boot, extent(), &mut image, None).expect("the run is readable");

        assert_eq!(extracted.digest, digest_of(content));
        assert_ne!(
            extracted.digest,
            digest_of(&cluster),
            "the whole cluster was hashed, so slack was included"
        );
        assert_eq!(
            extracted.slack_bytes,
            (CLUSTER_BYTES - content.len()) as u32
        );
    }

    #[test]
    fn a_run_of_several_clusters_is_assembled_in_order() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);

        let first = vec![b'A'; CLUSTER_BYTES];
        let second = vec![b'B'; CLUSTER_BYTES];
        let third = vec![b'C'; 100];
        write_cluster_bytes(&mut image, 4, &first);
        write_cluster_bytes(&mut image, 5, &second);
        write_cluster_bytes(&mut image, 6, &third);

        let size = CLUSTER_BYTES * 2 + third.len();
        let found = recoverable(&deleted_file(4, size as u32), &boot, &mut image);
        let extracted =
            extract(&found, &boot, extent(), &mut image, None).expect("the run is readable");

        let mut expected = Vec::new();
        expected.extend_from_slice(&first);
        expected.extend_from_slice(&second);
        expected.extend_from_slice(&third);

        assert_eq!(extracted.digest, digest_of(&expected));
        assert_eq!(extracted.bytes_hashed, size as u64);
        assert_eq!(extracted.slack_bytes, (CLUSTER_BYTES - third.len()) as u32);
    }

    /// Order is part of the content. A run read back to front would hash to
    /// something else, and this fails if the loop ever stops caring.
    #[test]
    fn the_order_of_the_clusters_changes_the_digest() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);

        let first = vec![b'A'; CLUSTER_BYTES];
        let second = vec![b'B'; CLUSTER_BYTES];
        write_cluster_bytes(&mut image, 4, &first);
        write_cluster_bytes(&mut image, 5, &second);

        let size = CLUSTER_BYTES * 2;
        let found = recoverable(&deleted_file(4, size as u32), &boot, &mut image);
        let extracted =
            extract(&found, &boot, extent(), &mut image, None).expect("the run is readable");

        let mut reversed = Vec::new();
        reversed.extend_from_slice(&second);
        reversed.extend_from_slice(&first);

        assert_ne!(extracted.digest, digest_of(&reversed));
    }

    /// A cluster never written reads as zero, which is what a freshly
    /// formatted volume holds. That is content, not an error.
    #[test]
    fn an_unwritten_cluster_hashes_as_zeroes() {
        let boot = boot();
        let mut image = MemoryImage::new(IMAGE_BYTES);

        let found = recoverable(&deleted_file(4, 100), &boot, &mut image);
        let extracted =
            extract(&found, &boot, extent(), &mut image, None).expect("the run is readable");

        assert_eq!(extracted.digest, digest_of(&[0u8; 100]));
    }

    #[test]
    fn a_read_past_the_end_of_evidence_fails_the_extraction() {
        let boot = boot();
        let mut full = MemoryImage::new(IMAGE_BYTES);
        let found = recoverable(&deleted_file(4, 30), &boot, &mut full);

        let mut truncated = MemoryImage::new(CLUSTER2_BASE);
        let result = extract(&found, &boot, extent(), &mut truncated, None);

        assert!(
            matches!(result, Err(RecoveryError::Evidence(_))),
            "expected an evidence read failure, got {result:?}"
        );
    }

    /// ADR-0015 Decision G. The evidence fails on the second cluster, after
    /// the first has been written, and no truncated file may remain.
    ///
    /// The control runs the same entry against the whole image, so a pass
    /// cannot come from a destination that was never written at all.
    #[test]
    fn a_read_failure_part_way_through_leaves_no_partial_file() {
        let boot = boot();
        let mut full = MemoryImage::new(IMAGE_BYTES);
        let size = (CLUSTER_BYTES * 2) as u32;
        let found = recoverable(&deleted_file(4, size), &boot, &mut full);

        let control = scratch("read-failure-control");
        let destination = Destination {
            directory: &control,
            partition: 1,
            place: Place::Cluster(2),
            slot: 1,
        };
        extract(&found, &boot, extent(), &mut full, Some(destination))
            .expect("the whole image is readable");
        assert!(
            destination.path(4).exists(),
            "control failed: nothing was written, so this test proves nothing"
        );

        // Cluster 4 ends exactly here, so it reads and cluster 5 does not.
        let mut truncated = MemoryImage::new(CLUSTER2_BASE + 3 * CLUSTER_BYTES as u64);
        let dir = scratch("read-failure");
        let destination = Destination {
            directory: &dir,
            partition: 1,
            place: Place::Cluster(2),
            slot: 1,
        };
        let result = extract(&found, &boot, extent(), &mut truncated, Some(destination));

        assert!(
            matches!(result, Err(RecoveryError::Evidence(_))),
            "expected an evidence read failure, got {result:?}"
        );
        assert!(
            !destination.path(4).exists(),
            "a partial file was left after the evidence failed"
        );
    }

    /// Both failures reach the operator: the message carries the evidence
    /// failure, the file left behind and why, and the source stays the
    /// evidence failure, which is what voided the digest.
    #[test]
    fn a_partial_file_left_is_reported_beside_the_evidence_failure() {
        let boot = boot();
        let mut full = MemoryImage::new(IMAGE_BYTES);
        let found = recoverable(&deleted_file(4, 30), &boot, &mut full);

        let mut truncated = MemoryImage::new(CLUSTER2_BASE);
        let cause = extract(&found, &boot, extent(), &mut truncated, None)
            .expect_err("the evidence ends before cluster 4");
        let cause_text = cause.to_string();

        let error = RecoveryError::PartialLeft {
            cause: Box::new(cause),
            path: PathBuf::from("/destination/p1-c2-s1-first-4.bin"),
            removal: "Permission denied".to_string(),
        };

        let text = error.to_string();
        assert!(text.starts_with(&cause_text), "{text}");
        assert!(text.contains("/destination/p1-c2-s1-first-4.bin"), "{text}");
        assert!(text.contains("Permission denied"), "{text}");

        let source = std::error::Error::source(&error).expect("a source");
        assert_eq!(source.to_string(), cause_text);
    }
}
