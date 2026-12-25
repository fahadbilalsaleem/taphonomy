//! Runs the analysis of an opened FAT12, FAT16, FAT32 or exFAT image and
//! reports it as events.
//!
//! `ADR-0018`. An interface hashes the evidence and opens it, then hands
//! this module the image's length and an [`Options`] the operator chose.
//! [`run`] walks the partition table, the filesystems it finds, and every
//! directory reachable from a root or by the orphan search, and streams what
//! it finds to a [`Sink`] as one [`Event`] per finding. It returns the run's
//! [`RunCounts`] when it ends.
//!
//! Every line an interface prints from this run is rendered from one
//! event's fields. No event carries text already formatted for display; a
//! sink decides how to say what an event reports, not what to say.
//!
//! Hashing stays outside this module. `ADR-0018` Decision D: the caller
//! passes the image's length, measured however it measured it, so a test
//! that needs no digest can skip the whole-image read entirely.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::path::Path;

use crate::Error;
use crate::evidence::EvidenceReader;
use crate::exfat_boot::{BootRegion, ExFatBootFailure, ExFatBootSector};
use crate::exfat_directory::{
    ClaimsAssessed, DeletedDirectoriesRead, DeletedSetOutcome, DirectorySummary, ExFatBitmapEntry,
    ExFatDirectoryError, ExFatFile, ExFatPosition, SetRefusal,
};
use crate::exfat_recovery::ExFatExtractionError;
use crate::fat_claims::{Claim, Claims, MAX_CLAIMS, Rival};
use crate::fat_directory::{
    DeletedDirectory, DeletedDirectoryRefusal, DeletedKind, Directory, DirectoryError, Entry,
    EntryKind, FirstByte, associate, begins_directory, enumerate_deleted_directory,
    enumerate_directory, enumerate_root, is_dot_entry, recovered_name,
};
use crate::fat_recovery::{
    Assessment, ClusterRun, Destination, Extraction, Ineligible, Listing, Output, RecoveryError,
    assess_claimed, extract, implied_run,
};
use crate::fat32::{FatBootError, FatBootSector, parse_boot_sector};
use crate::filesystem::{
    Filesystem, Identification, UnknownReason, VBR_SIZE, VolumeExtent, declared_type_matches,
    identify,
};
use crate::gpt::{self, ARRAY_BOUND, Entry as GptEntry, HeaderUsed, NotAnalysed as GptNotAnalysed};
use crate::hash::Sha256Digest;
use crate::ntfs_boot::{self, NtfsBootError, NtfsBootSector};
use crate::ntfs_list::{Item as NtfsItem, ListSummary};
use crate::ntfs_mft::{Mft, MftLimits, MftOpenError, MftSummary};
use crate::ntfs_recovery::{Decision, ExtractError as NtfsExtractError};
use crate::partition::{
    Anomaly, BootRecordSign, MbrPartition, ParseError, PartitionTable, SECTOR_SIZE, SectorZero,
    classify_sector_zero, parse_mbr,
};
use crate::validation::{Outcome, Validation, validate};

pub mod exfat;
mod ntfs;

use exfat::{ExFatNotRead, ExFatPhaseTwoStopped, ExFatReached};

/// What the operator asked for.
///
/// The analysis functions take this rather than a widening list of flags.
/// `ADR-0013` section 13.
#[derive(Clone, Copy)]
pub struct Options<'a> {
    /// Read and hash the content of a deleted file whose run is free.
    ///
    /// `ADR-0010` Decision B: opt-in, because the default invocation
    /// reports what the volume states without reading any content.
    pub recover: bool,

    /// Digest of the file the operator is looking for, where they gave one.
    ///
    /// `ADR-0013` Decision A: the tool never discovers a reference, and
    /// this is the only way one enters. Decision H: it is an argument
    /// error without `recover`, because comparing needs content read.
    pub reference: Option<Sha256Digest>,

    /// Directory each recovered artifact is written to.
    ///
    /// `ADR-0015` Decision A: opt-in, and an argument error without
    /// `recover`, on the same grounds as `reference`. Decision B, as
    /// Appendix A.3 corrects it: checked against the evidence before the
    /// evidence is opened, so a destination that is the evidence never
    /// reaches a write.
    pub output: Option<&'a Path>,
}

/// How a reported directory was reached.
///
/// `ADR-0018`. A directory event names its own origin, so a sink can render
/// the heading a listing used to carry as literal text without being handed
/// that text.
#[derive(Clone, Copy, Debug)]
pub enum Reached<'a> {
    /// The volume's root directory.
    Root,

    /// Named by a listing the walk reached, at `path` from the root.
    ///
    /// `deleted` is whether the entry naming it is itself deleted.
    Walked { path: &'a str, deleted: bool },

    /// Found by the orphan search at `cluster`, whose `..` entry names
    /// `parent`, where one could be recovered.
    Orphaned { cluster: u32, parent: Option<u32> },
}

/// Which part of a directory an entry was read from.
///
/// `ADR-0018` follow-up. An entry past the terminator is residue: the
/// volume's current listing does not claim it, and it is kept rather
/// than discarded under `ADR-0009` Decision B. An examiner reads the
/// two differently, so this is a finding carried on every content
/// event, not a rendering choice left to a sink to reconstruct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryPart {
    /// Before the terminator, in the directory's current listing.
    Entries,

    /// Past the terminator: content the terminator does not claim.
    Residue,
}

/// Why a named directory's contents were not read.
#[derive(Clone, Copy, Debug)]
pub enum NotReadReason<'a> {
    /// Deeper below the root than [`MAX_DEPTH`].
    TooDeep,

    /// `cluster` was already read as a directory.
    AlreadyRead { cluster: u32 },

    /// `ADR-0016` Decision C refused it.
    Refused(&'a DeletedDirectoryRefusal),

    /// Reading or enumerating it failed.
    Enumeration(&'a DirectoryError),
}

/// One finding of a run, as it happened.
///
/// `ADR-0018` Decision B. Every line a CLI prints from `inspect` down to
/// `report_output` today is renderable from exactly one event's fields.
/// Events borrow library types rather than copy them, so a sink that only
/// counts what it saw allocates nothing.
pub enum Event<'a> {
    /// Sector 0 could not be read; the partition table was never seen.
    TableUnread(&'a Error),

    /// The partition table was read and parsing refused it.
    TableRejected(&'a ParseError),

    /// The disk signature of a conventional MBR.
    DiskSignature(u32),

    /// One partition the parsed table lists, in table order.
    PartitionListed(&'a MbrPartition),

    /// Every partition the parsed table lists has been listed. An entry
    /// left out as an anomaly is not among them.
    PartitionsListed,

    /// A GPT was read: its disk GUID and which header was believed.
    /// Recorded in place of the disk signature. `ADR-0025`.
    GptTable {
        disk_guid: &'a [u8; 16],
        used: &'a HeaderUsed,
    },

    /// One partition the GPT lists and the analysis keeps, in index order.
    GptPartitionListed(&'a GptEntry),

    /// A protective MBR whose GPT was not read, and why. A gap.
    GptNotAnalysed(&'a GptNotAnalysed),

    /// Sector 0 is a volume boot record and no partition table, so the
    /// whole image is one volume, analysed as a partition is. Recorded in
    /// place of the disk signature and the partitions, and followed by the
    /// volume's analysis. `ADR-0024`.
    WholeImageVolume(&'a Identification),

    /// Sector 0 is neither a partition table nor a volume boot record.
    /// Nothing is analysed.
    SectorZeroNeither,

    /// Sector 0 is a volume boot record of `filesystem` that also lists
    /// `used_entries` used partition entries. Which it is cannot be told, so
    /// nothing is analysed.
    SectorZeroAmbiguous {
        filesystem: Filesystem,
        used_entries: usize,
    },

    /// Sector 0 is a table listing no partition but carries `sign` of a
    /// boot record that no filesystem identifies. Nothing is analysed
    /// (`ADR-0027`).
    SectorZeroNotDecided { sign: BootRecordSign },

    /// A whole-image volume's boot region could not be read: the
    /// whole-image counterpart of [`Event::PartitionUnread`].
    WholeImageUnread(&'a Error),

    /// Interpretable but unusual observations on the partition table.
    /// Never empty.
    Anomalies(&'a [Anomaly]),

    /// A partition's first sector could not be read.
    PartitionUnread { partition: u16, error: &'a Error },

    /// What a partition's volume boot record identified.
    ///
    /// `type_match` is [`declared_type_matches`] of the partition's declared
    /// type against the identified filesystem: `Some(true)` or
    /// `Some(false)` where one was identified, `None` where none was, or
    /// where the declared type carries no expectation to compare against.
    /// A GPT partition has no MBR type byte, so `declared_type` is `None`
    /// and no mismatch is reported for it (`ADR-0025` Decision F).
    PartitionIdentified {
        partition: u16,
        identification: &'a Identification,
        type_match: Option<bool>,
        declared_type: Option<u8>,
    },

    /// A partition whose first sector identified nothing, identified as
    /// exFAT from its backup boot region.
    ///
    /// Recorded in place of [`Event::PartitionIdentified`], and followed by
    /// the volume's analysis, or by why the region found is not analysed.
    /// `sector_zero` is why the volume's first sector identified nothing.
    ExFatIdentifiedFromBackup {
        partition: u16,
        sector_zero: &'a UnknownReason,
    },

    /// A FAT12, FAT16 or FAT32 volume's boot sector was refused.
    BootSectorRejected(&'a FatBootError),

    /// A FAT12, FAT16 or FAT32 volume's validated boot sector.
    BootSector(&'a FatBootSector),

    /// An NTFS volume's boot sector was refused (`ADR-0032`).
    NtfsBootRejected(&'a NtfsBootError),

    /// An NTFS volume's validated boot sector.
    NtfsBootSector(&'a NtfsBootSector),

    /// An NTFS volume's `$MFT` was read and checked (`ADR-0033`).
    NtfsMft(&'a MftSummary),

    /// One line of an NTFS volume's listing (`ADR-0034`, `ADR-0035`).
    NtfsEntry(&'a NtfsItem<'a>),

    /// An NTFS volume's listing ended.
    NtfsListed(&'a ListSummary),

    /// What was decided for one deleted stream, after its record's lines
    /// (`ADR-0037`).
    NtfsContent(&'a Decision),

    /// A recovered stream was read, and written where that was asked.
    NtfsExtracted {
        extraction: &'a Extraction,
        validation: Validation,
        readback_matches: Option<bool>,
    },

    /// A recovered stream could not be extracted.
    NtfsNotExtracted(&'a NtfsExtractError),

    /// Records of an NTFS volume some claim of which may not have been read,
    /// so a rival may be unseen. Recorded only where above zero.
    NtfsClaimsUnread(u64),

    /// An NTFS volume's `$MFT` was refused: the structure is damaged or not
    /// followed, which is not the same finding as an unsupported volume.
    NtfsMftRefused(&'a MftOpenError),

    /// A volume's root directory could not be enumerated.
    RootDirectoryUnread(&'a DirectoryError),

    /// A directory that was read, however it was reached.
    Directory {
        reached: Reached<'a>,
        directory: &'a Directory,
    },

    /// A named directory whose contents were not read.
    DirectoryNotRead {
        reached: Reached<'a>,
        reason: NotReadReason<'a>,
    },

    /// A directory's first cluster held no terminator, so its listing may
    /// continue where the evidence does not say.
    ListingMayContinue(u32),

    /// An evidence error stopped the orphan search at `cluster`; the
    /// clusters after it were never visited.
    OrphanSearchStopped {
        cluster: u32,
        error: &'a DirectoryError,
    },

    /// A directory an orphaned listing named was never found by the search.
    OrphanedListingUnread {
        holder: u32,
        name: &'a str,
        first_cluster: u32,
    },

    /// A deleted entry's assessment failed.
    ///
    /// `listing` and `part` are always present: which listing the entry
    /// was offered under, and which part of the directory it came from.
    /// Neither is a rendering choice; `ADR-0018` follow-up.
    NotAssessed {
        listing: Listing,
        part: DirectoryPart,
        entry: &'a Entry,
        error: &'a RecoveryError,
    },

    /// A deleted entry whose fields locate no content.
    Ineligible {
        listing: Listing,
        part: DirectoryPart,
        entry: &'a Entry,
        reason: Ineligible,
    },

    /// A deleted entry whose implied run holds an allocated cluster.
    RunBroken {
        listing: Listing,
        part: DirectoryPart,
        entry: &'a Entry,
        run: ClusterRun,
        first_allocated: u32,
    },

    /// A deleted entry whose implied run is free and shares a cluster with
    /// another deleted entry's run. `ADR-0026`. Recorded in the place
    /// [`Event::Recoverable`] takes for a run no other shares; nothing
    /// follows it, because the run is not read.
    SharedRun {
        listing: Listing,
        part: DirectoryPart,
        entry: &'a Entry,
        run: ClusterRun,
        /// The lowest cluster of the run that another run also holds.
        shared_cluster: u32,
        /// The entry holding it; of several, the lowest by `(place, slot)`.
        rival: Rival,
    },

    /// A deleted entry whose implied run is free and which was not decided:
    /// the volume held more claims than `fat_claims::MAX_CLAIMS`, so whether
    /// another run shares a cluster with it is not known. `ADR-0026`. It is
    /// refused and counted as a coverage gap; nothing follows it.
    ClaimsBoundReached {
        listing: Listing,
        part: DirectoryPart,
        entry: &'a Entry,
        run: ClusterRun,
    },

    /// A deleted entry whose implied run is free and which the first walk of
    /// its volume did not collect, so whether another run shares a cluster
    /// with it is not known. `ADR-0026`. The two walks disagreed; the bound
    /// was not reached. Refused and counted as a coverage gap, as
    /// [`Event::ClaimsBoundReached`] is; nothing follows it.
    RunNotCollected {
        listing: Listing,
        part: DirectoryPart,
        entry: &'a Entry,
        run: ClusterRun,
    },

    /// A deleted entry whose implied run is free.
    Recoverable {
        listing: Listing,
        part: DirectoryPart,
        entry: &'a Entry,
        run: ClusterRun,
    },

    /// A free run that was read, and what became of it.
    ///
    /// `readback_matches` is `Some` exactly where `extraction.output` is
    /// [`Output::Written`], and then states whether the bytes read back
    /// from the destination equal `extraction.digest`. `None` for every
    /// other outcome, including no destination at all. `listing` and
    /// `part` are as on [`Event::Recoverable`], the event this always
    /// follows.
    Extracted {
        listing: Listing,
        part: DirectoryPart,
        entry: &'a Entry,
        extraction: &'a Extraction,
        validation: Validation,
        readback_matches: Option<bool>,
    },

    /// A free run whose extraction failed. `listing` and `part` are as on
    /// [`Event::Recoverable`], the event this always follows.
    NotExtracted {
        listing: Listing,
        part: DirectoryPart,
        entry: &'a Entry,
        error: &'a RecoveryError,
    },

    /// An exFAT volume's validated boot region, and which region it came
    /// from. `ADR-0019` section 3.
    ExFatBootRegion(&'a ExFatBootSector),

    /// An exFAT volume's boot regions were refused, or a valid backup was
    /// found at more than one sector size.
    ExFatBootRejected(&'a ExFatBootFailure),

    /// A valid exFAT boot region declaring two FATs: TexFAT, which is
    /// identified and not analysed. The region it was read from.
    ExFatTexFat(BootRegion),

    /// An exFAT volume's root directory could not be read, wholly or in part.
    ExFatRootDirectoryUnread(&'a ExFatDirectoryError),

    /// An exFAT directory is about to be read. Its entries follow, one event
    /// each, then [`Event::ExFatDirectoryEnd`] or
    /// [`Event::ExFatRootDirectoryUnread`] or [`Event::ExFatDirectoryNotRead`].
    ExFatDirectoryStart { reached: ExFatReached<'a> },

    /// A live file or directory in an exFAT directory. The name is UTF-16
    /// code units as stored.
    ExFatEntry {
        position: ExFatPosition,
        file: &'a ExFatFile,
    },

    /// An exFAT volume's label, as UTF-16 code units.
    ExFatVolumeLabel {
        position: ExFatPosition,
        label: &'a [u16],
    },

    /// An exFAT volume's allocation bitmap entry. Its contents are not read.
    ExFatBitmap {
        position: ExFatPosition,
        bitmap: &'a ExFatBitmapEntry,
    },

    /// An exFAT entry or entry set that was not used, and why. Counted as a
    /// gap.
    ExFatSetRefused {
        position: ExFatPosition,
        refusal: &'a SetRefusal,
    },

    /// An exFAT directory was read to its end.
    ExFatDirectoryEnd {
        reached: ExFatReached<'a>,
        summary: &'a DirectorySummary,
    },

    /// A named exFAT directory whose contents were not read, wholly or in
    /// part. Anything printed since its [`Event::ExFatDirectoryStart`] was
    /// read before the failure.
    ExFatDirectoryNotRead {
        reached: ExFatReached<'a>,
        reason: ExFatNotRead<'a>,
    },

    /// The volume held more directory clusters than the cap allows reading.
    /// `directories_unread` directories were counted and not read.
    ExFatDirectoryCapReached { cap: u32, directories_unread: usize },

    /// More exFAT directories were named than the queue may hold. The
    /// `directories_unread` that would have exceeded `bound` were counted as
    /// not read and never queued.
    ExFatQueueBoundReached {
        bound: usize,
        directories_unread: usize,
    },

    /// An exFAT volume's deleted directories, read for the sets inside
    /// them, counted. ADR-0022 Decision K and Appendix D, ADR-0029. Once
    /// per volume where phase 2 read them.
    ExFatDeletedDirectoriesRead(&'a DeletedDirectoriesRead),

    /// The claims followed on an exFAT volume for condition 2, and what the
    /// bounds left unseen. ADR-0022 section 5. Once per volume where phase 2
    /// followed them.
    ExFatClaimsAssessed(&'a ClaimsAssessed),

    /// One recorded deleted exFAT set, decided. ADR-0022 section 6 and
    /// Appendix E. Its name is in the outcome, except where it was unusable
    /// on re-read; content is not read.
    ExFatDeletedSetDecided {
        position: ExFatPosition,
        outcome: &'a DeletedSetOutcome,
    },

    /// A recovered exFAT set that was read, and what became of it. It
    /// always follows the set's [`Event::ExFatDeletedSetDecided`].
    /// `readback_matches` is as on [`Event::Extracted`]. The level is
    /// `Confidence::of_metadata_extent`'s (`ADR-0022` Decision A).
    ExFatExtracted {
        position: ExFatPosition,
        file: &'a ExFatFile,
        extraction: &'a Extraction,
        validation: Validation,
        readback_matches: Option<bool>,
    },

    /// A recovered exFAT set whose extraction failed. Counted as not
    /// extracted; phase 2 goes on to the next set.
    ExFatNotExtracted {
        position: ExFatPosition,
        file: &'a ExFatFile,
        error: &'a ExFatExtractionError,
    },

    /// Phase 2 did not run on an exFAT volume, or stopped part way, and
    /// left `sets` deleted sets not assessed, for `reason`. S6-1 to S6-3.
    /// Recorded only where `sets` is above zero.
    ExFatDeletedSetsNotAssessed {
        reason: ExFatPhaseTwoStopped<'a>,
        sets: usize,
    },
}

/// Receives the events of one run, in the order they happened.
///
/// `ADR-0018` Decision B. The library reports; a sink decides how, or
/// whether, to render what it is given. The CLI's sink prints. A sink that
/// only counts, or that collects events into a tree, is a few lines.
pub trait Sink {
    /// Records one event.
    fn record(&mut self, event: Event<'_>);

    /// Whether this sink can no longer record events.
    ///
    /// `ADR-0018` Decision F. Once it returns `true` the run extracts no
    /// further file and leaves each of its loops at the next pass; events it
    /// still delivers are the sink's to drop. A sink that never stops need
    /// not implement it.
    fn stopped(&self) -> bool {
        false
    }
}

/// Deepest level below the root at which a directory is read.
///
/// `ADR-0016` Decision E. Termination is guaranteed by reading no cluster
/// twice; this bounds output, which a chain of nested directories each
/// reported under its full path would otherwise grow quadratically. The
/// Sleuth Kit's directory walk uses the same number. A DCF card nests two.
pub const MAX_DEPTH: usize = 128;

/// The MBR partition type NTFS and exFAT both use. `ADR-0019` section 3: the
/// only declared type for which a partition nothing identified is tried as
/// exFAT.
const EXFAT_OR_NTFS_TYPE: u8 = 0x07;

/// A directory named by an entry and not yet read.
struct Pending {
    /// First cluster, from the entry that names it.
    first_cluster: u32,

    /// Path of recovered names from the root, for the report only.
    path: String,

    /// Levels below the root.
    depth: usize,

    /// Whether the entry naming it is deleted.
    deleted: bool,
}

/// What one run covered, produced, and left unanalysed.
///
/// One value accumulates for the whole run, because `ADR-0003` section 4.7
/// requires a statement about a session rather than about a volume. Its
/// fields are private: nothing outside this module can change a count, only
/// read one back through the methods below. `ADR-0018` Decision C.
///
/// Only independently observed facts are stored. Everything that follows
/// from them, including the caveats `main.rs` used to carry as three
/// booleans, is derived below. `ADR-0014` Appendix B.8.
#[derive(Default, Debug)]
pub struct RunCounts {
    /// Volumes whose root directory was enumerated.
    volumes_analysed: usize,

    /// Sector 0 could not be read, so no table was seen at all.
    table_unread: usize,

    /// The partition table was read and refused.
    table_rejected: usize,

    /// Sector 0 was neither a partition table nor a volume boot record, or
    /// was both. A gap: nothing was analysed (`ADR-0024` Decision D).
    sector_zero_not_analysed: usize,

    /// A partition entry rejected as malformed, zero length or beyond the
    /// image, and not analysed. The table's other entries were.
    partitions_anomalous: usize,

    /// A GPT disk with no valid GPT, or with 4096-byte logical blocks, which
    /// this tool does not analyse (`ADR-0025`).
    gpt: usize,

    /// A partition whose first sector could not be read.
    partition_unread: usize,

    /// A partition holding no filesystem this tool could identify.
    unidentified: usize,

    /// A partition whose filesystem was identified and is none of FAT12,
    /// FAT16, FAT32, exFAT and NTFS, or is TexFAT, which is exFAT with two
    /// FATs.
    unsupported: usize,

    /// A FAT12, FAT16, FAT32, exFAT or NTFS volume whose boot sector or boot
    /// regions were refused.
    boot_rejected: usize,

    /// An NTFS volume whose boot sector was valid and whose `$MFT` was
    /// refused (`ADR-0033`). Counted instead of `unsupported`: a damaged
    /// structure and a format not analysed are different findings.
    ntfs_mft_refused: usize,

    /// An NTFS record refused, not read or past a bound, one with an
    /// `$ATTRIBUTE_LIST` of which something may be missing, and an unusable
    /// record 5 (`ADR-0034`, `ADR-0042`).
    ntfs_records_not_listed: usize,

    /// An NTFS volume listed: a record used again leaves no trace of the
    /// file it held (`ADR-0037` Decision F).
    ntfs_reused_records: usize,

    /// A deleted NTFS stream not judged.
    ntfs_not_assessed: usize,

    /// A deleted NTFS stream judged and refused.
    ntfs_refused: usize,

    /// A deleted NTFS stream that passed, its content not read.
    ntfs_passed: usize,

    /// A deleted NTFS stream that passed and was to be extracted.
    ntfs_recoverable: usize,

    /// An NTFS extraction that failed.
    ntfs_not_extracted: usize,

    /// An NTFS artifact read and not handed to the operator.
    ntfs_not_delivered: usize,

    /// An NTFS extraction whose digest equalled the operator's reference.
    ntfs_matched: usize,

    /// A FAT12, FAT16, FAT32 or exFAT volume whose root directory could not
    /// be enumerated.
    root_unread: usize,

    /// A directory that was named and whose contents were not read.
    ///
    /// `ADR-0016` narrows it to a deleted directory whose first cluster did
    /// not identify itself, a live chain that could not be walked, and a
    /// directory beyond the depth bound or already read.
    directories_unread: usize,

    /// A deleted directory whose first cluster was read and holds no
    /// terminator, so its listing may continue where the evidence does not
    /// say. `ADR-0016` Decision D.
    listings_may_continue: usize,

    /// A volume whose orphan search an evidence error stopped, so the
    /// clusters after it were never visited. `ADR-0017` Decision D.
    orphan_search_stopped: usize,

    /// A deleted entry whose run was free and was refused undecided,
    /// because its volume held more claims than the bound or the first walk
    /// did not collect it. `ADR-0026`. Also counted in `refused`; it is a gap
    /// because the run was not examined.
    not_decided: usize,

    /// A deleted entry whose assessment failed.
    not_assessed: usize,

    /// A deleted entry whose run was free and whose extraction failed.
    not_extracted: usize,

    /// An artifact that was read and could not be handed to the operator.
    ///
    /// `ADR-0015` Decision G and section 9: the digest stands, because the
    /// destination has no say in what the evidence holds, but the operator
    /// asked for a file and has none. A written file that could not be read
    /// back is not counted here, because the file is there.
    not_delivered: usize,

    /// A deleted entry whose implied run was free in the FAT.
    free_runs: usize,

    /// A deleted entry whose run holds a cluster still in use.
    refused: usize,

    /// An extraction whose digest equalled the operator's reference.
    matched: usize,

    /// A deleted entry stating a size of zero.
    empty: usize,

    /// A deleted entry naming cluster 0 or 1.
    reserved_cluster: usize,

    /// A deleted entry whose run would pass the last data cluster.
    run_out_of_range: usize,

    /// A deleted FAT12 or FAT16 entry whose `DIR_FstClusHI` is not zero
    /// (`ADR-0028` Decision G). Refused and not a gap: the entry was
    /// examined, as an empty file or a reserved first cluster is.
    high_word_not_zero: usize,

    /// An exFAT entry or entry set that was not used: its checksum was
    /// wrong, it was malformed, or it was not recognised. `ADR-0019`
    /// Decision C.
    exfat_sets_refused: usize,

    /// An exFAT directory with entries of a type other than zero after its
    /// end marker, which the specification says it does not have. One per
    /// directory. The entries are counted and not interpreted.
    exfat_end_marker_residue: usize,

    /// A deleted exFAT set not assessed, a gap (ADR-0022 section 11 and
    /// Appendix E): unusable on re-read, left by phase 2's work bound, left
    /// by a claims bound, not recorded past the walk's bound, or on a volume
    /// where phase 2 did not run or stopped (S6-1 to S6-3).
    exfat_not_assessed: usize,

    /// A deleted exFAT set the walk found not usable: it claims nothing, so
    /// what it held is unseen. A gap (ADR-0022 Decision B, S6-4).
    exfat_sets_unusable: usize,

    /// An exFAT claimant whose claim a bound left unseen, or a set inside a
    /// deleted directory that was not usable or not recorded. A gap
    /// (ADR-0022 Decision D). A deleted set among them is also counted in
    /// `exfat_not_assessed`: the two measure different things, a set not
    /// decided and a claim not seen, as S6-4 decided for its case.
    exfat_claimants_not_followed: usize,

    /// An exFAT claimant whose chain stopped before DataLength's count on a
    /// link that is neither a next cluster nor the end mark, judged as
    /// claiming the whole heap (ADR-0031). Not a gap: what it
    /// claims is accounted for, and it can refuse a set but never hide a
    /// claim.
    exfat_claims_cut_short: usize,

    /// An exFAT deleted directory not read, or read only in part, so the
    /// claims it holds are unseen. A gap (ADR-0022 Decision K, Appendix D).
    exfat_deleted_directories_unread: usize,

    /// A deleted exFAT set refused under condition 4, Decision F's second
    /// shape included. A finding (ADR-0022 section 11).
    exfat_refused_condition_4: usize,

    /// A deleted exFAT set refused under condition 1. A finding.
    exfat_refused_condition_1: usize,

    /// A deleted exFAT set refused under condition 2. A finding.
    exfat_refused_condition_2: usize,

    /// A deleted exFAT set refused under condition 3, Decision F's first
    /// shape included. A finding.
    exfat_refused_condition_3: usize,

    /// A deleted exFAT set with no cluster and no data. A finding (ADR-0022
    /// section 6).
    exfat_no_data: usize,

    /// A deleted exFAT directory's own set: a finding, never decided under a
    /// condition (S6-5).
    exfat_deleted_directories: usize,

    /// A deleted exFAT set that passed conditions 4, 1 and 2, its content
    /// not read because `--recover` was not given (ADR-0022 Decision G).
    exfat_passed: usize,

    /// A deleted exFAT set that passed all four conditions with its content
    /// read (ADR-0022 Decision G). Each is extracted, or counted in
    /// `exfat_not_extracted`.
    exfat_recoverable: usize,

    /// A recoverable exFAT set whose extraction failed. A gap (ADR-0022
    /// sections 10 and 11).
    exfat_not_extracted: usize,

    /// An exFAT artifact read and not handed to the operator: the file
    /// existed, could not be created, or failed. A gap, as FAT32's is
    /// (`ADR-0015` Decision G, ADR-0022 section 11).
    exfat_not_delivered: usize,

    /// An exFAT extraction whose digest equalled the operator's reference.
    exfat_matched: usize,
}

impl RunCounts {
    /// Volumes whose root directory was enumerated.
    pub const fn volumes_analysed(&self) -> usize {
        self.volumes_analysed
    }

    /// Sector 0 could not be read, so no table was seen at all.
    pub const fn table_unread(&self) -> usize {
        self.table_unread
    }

    /// The partition table was read and refused.
    pub const fn table_rejected(&self) -> usize {
        self.table_rejected
    }

    /// Sector 0 was neither a partition table nor a volume boot record, or
    /// was both.
    pub const fn sector_zero_not_analysed(&self) -> usize {
        self.sector_zero_not_analysed
    }

    /// A partition entry rejected as malformed, zero length or beyond the
    /// image, and not analysed. The table's other entries were.
    pub const fn partitions_anomalous(&self) -> usize {
        self.partitions_anomalous
    }

    /// A GPT disk with no valid GPT, or with 4096-byte logical blocks, which
    /// this tool does not analyse.
    pub const fn gpt(&self) -> usize {
        self.gpt
    }

    /// A partition whose first sector could not be read.
    pub const fn partition_unread(&self) -> usize {
        self.partition_unread
    }

    /// A partition holding no filesystem this tool could identify.
    pub const fn unidentified(&self) -> usize {
        self.unidentified
    }

    /// A partition whose filesystem was identified and is not analysed: TexFAT,
    /// which is exFAT with two FATs.
    pub const fn unsupported(&self) -> usize {
        self.unsupported
    }

    /// A FAT, exFAT or NTFS volume whose boot sector or boot regions were
    /// refused.
    pub const fn boot_rejected(&self) -> usize {
        self.boot_rejected
    }

    /// An NTFS volume whose `$MFT` was refused.
    pub const fn ntfs_mft_refused(&self) -> usize {
        self.ntfs_mft_refused
    }

    /// NTFS records left out of a listing, wholly or in part.
    pub const fn ntfs_records_not_listed(&self) -> usize {
        self.ntfs_records_not_listed
    }

    /// NTFS volumes listed, each with files a reused record no longer shows.
    pub const fn ntfs_reused_records(&self) -> usize {
        self.ntfs_reused_records
    }

    /// Deleted NTFS streams not judged.
    pub const fn ntfs_not_assessed(&self) -> usize {
        self.ntfs_not_assessed
    }

    /// Deleted NTFS streams refused.
    pub const fn ntfs_refused(&self) -> usize {
        self.ntfs_refused
    }

    /// Deleted NTFS streams that passed, their content not read.
    pub const fn ntfs_passed(&self) -> usize {
        self.ntfs_passed
    }

    /// NTFS extractions that failed.
    pub const fn ntfs_not_extracted(&self) -> usize {
        self.ntfs_not_extracted
    }

    /// NTFS artifacts read and not handed to the operator.
    pub const fn ntfs_not_delivered(&self) -> usize {
        self.ntfs_not_delivered
    }

    /// NTFS extractions whose digest equalled the operator's reference.
    pub const fn ntfs_matched(&self) -> usize {
        self.ntfs_matched
    }

    /// NTFS artifacts produced, each `UNVERIFIED` (`ADR-0037` Decision G).
    pub const fn ntfs_artifacts(&self) -> usize {
        self.ntfs_recoverable
            .saturating_sub(self.ntfs_not_extracted)
    }

    /// NTFS extractions compared against a reference that did not equal it.
    pub const fn ntfs_differed(&self, options: Options<'_>) -> usize {
        if options.reference.is_some() {
            self.ntfs_artifacts().saturating_sub(self.ntfs_matched)
        } else {
            0
        }
    }

    /// A FAT32 or exFAT volume whose root directory could not be enumerated.
    pub const fn root_unread(&self) -> usize {
        self.root_unread
    }

    /// A directory that was named and whose contents were not read.
    pub const fn directories_unread(&self) -> usize {
        self.directories_unread
    }

    /// A deleted directory read with no terminator in its first cluster.
    pub const fn listings_may_continue(&self) -> usize {
        self.listings_may_continue
    }

    /// A volume whose orphan search an evidence error stopped.
    pub const fn orphan_search_stopped(&self) -> usize {
        self.orphan_search_stopped
    }

    /// A deleted entry whose free run was refused undecided, because its
    /// volume held more claims than the bound. `ADR-0026`.
    pub const fn not_decided(&self) -> usize {
        self.not_decided
    }

    /// A deleted entry whose assessment failed.
    pub const fn not_assessed(&self) -> usize {
        self.not_assessed
    }

    /// A deleted entry whose run was free and whose extraction failed.
    pub const fn not_extracted(&self) -> usize {
        self.not_extracted
    }

    /// An artifact that was read and could not be handed to the operator.
    pub const fn not_delivered(&self) -> usize {
        self.not_delivered
    }

    /// A deleted entry whose run holds a cluster still in use.
    pub const fn refused(&self) -> usize {
        self.refused
    }

    /// An extraction whose digest equalled the operator's reference.
    pub const fn matched(&self) -> usize {
        self.matched
    }

    /// A deleted entry stating a size of zero.
    pub const fn empty(&self) -> usize {
        self.empty
    }

    /// A deleted entry naming cluster 0 or 1.
    pub const fn reserved_cluster(&self) -> usize {
        self.reserved_cluster
    }

    /// A deleted entry whose run would pass the last data cluster.
    pub const fn run_out_of_range(&self) -> usize {
        self.run_out_of_range
    }

    /// A deleted FAT12 or FAT16 entry refused for a non-zero
    /// `DIR_FstClusHI`.
    pub const fn high_word_not_zero(&self) -> usize {
        self.high_word_not_zero
    }

    /// A deleted entry whose implied run was free in the FAT.
    pub const fn free_runs(&self) -> usize {
        self.free_runs
    }

    /// An exFAT entry or entry set that was not used.
    pub const fn exfat_sets_refused(&self) -> usize {
        self.exfat_sets_refused
    }

    /// An exFAT directory holding entries after its end marker.
    pub const fn exfat_end_marker_residue(&self) -> usize {
        self.exfat_end_marker_residue
    }

    /// A deleted exFAT set not assessed. ADR-0022 section 11, Appendix E.
    pub const fn exfat_not_assessed(&self) -> usize {
        self.exfat_not_assessed
    }

    /// A deleted exFAT set the walk found not usable. ADR-0022 Decision B.
    pub const fn exfat_sets_unusable(&self) -> usize {
        self.exfat_sets_unusable
    }

    /// An exFAT claim not seen. ADR-0022 Decision D.
    pub const fn exfat_claimants_not_followed(&self) -> usize {
        self.exfat_claimants_not_followed
    }

    /// An exFAT claim cut short, judged as the whole heap. ADR-0031.
    pub const fn exfat_claims_cut_short(&self) -> usize {
        self.exfat_claims_cut_short
    }

    /// An exFAT deleted directory not read whole. ADR-0022 Decision K.
    pub const fn exfat_deleted_directories_unread(&self) -> usize {
        self.exfat_deleted_directories_unread
    }

    /// A deleted exFAT set refused under condition 4. ADR-0022 section 6.
    pub const fn exfat_refused_condition_4(&self) -> usize {
        self.exfat_refused_condition_4
    }

    /// A deleted exFAT set refused under condition 1. ADR-0022 section 6.
    pub const fn exfat_refused_condition_1(&self) -> usize {
        self.exfat_refused_condition_1
    }

    /// A deleted exFAT set refused under condition 2. ADR-0022 section 6.
    pub const fn exfat_refused_condition_2(&self) -> usize {
        self.exfat_refused_condition_2
    }

    /// A deleted exFAT set refused under condition 3. ADR-0022 section 6.
    pub const fn exfat_refused_condition_3(&self) -> usize {
        self.exfat_refused_condition_3
    }

    /// Deleted exFAT sets refused under any of the four conditions.
    pub const fn exfat_refused(&self) -> usize {
        self.exfat_refused_condition_4
            + self.exfat_refused_condition_1
            + self.exfat_refused_condition_2
            + self.exfat_refused_condition_3
    }

    /// A deleted exFAT set with no cluster and no data. ADR-0022 section 6.
    pub const fn exfat_no_data(&self) -> usize {
        self.exfat_no_data
    }

    /// A deleted exFAT directory's own set. S6-5.
    pub const fn exfat_deleted_directories(&self) -> usize {
        self.exfat_deleted_directories
    }

    /// A deleted exFAT set that passed conditions 4, 1 and 2, its content
    /// not read. ADR-0022 Decision G.
    pub const fn exfat_passed(&self) -> usize {
        self.exfat_passed
    }

    /// A deleted exFAT set that passed all four conditions. ADR-0022
    /// Decision G.
    pub const fn exfat_recoverable(&self) -> usize {
        self.exfat_recoverable
    }

    /// A recoverable exFAT set whose extraction failed. ADR-0022 section 10.
    pub const fn exfat_not_extracted(&self) -> usize {
        self.exfat_not_extracted
    }

    /// An exFAT artifact read and not handed to the operator.
    pub const fn exfat_not_delivered(&self) -> usize {
        self.exfat_not_delivered
    }

    /// An exFAT extraction whose digest equalled the operator's reference.
    pub const fn exfat_matched(&self) -> usize {
        self.exfat_matched
    }

    /// exFAT artifacts produced, each `UNVERIFIED` (ADR-0022 Decision A).
    ///
    /// Every recoverable set is extracted or counted as not extracted, as
    /// [`Self::artifacts`] reasons for FAT32. A set is recoverable only when
    /// content was read, which only `--recover` does.
    pub const fn exfat_artifacts(&self) -> usize {
        self.exfat_recoverable
            .saturating_sub(self.exfat_not_extracted)
    }

    /// exFAT extractions compared against a reference that did not equal
    /// it.
    pub const fn exfat_differed(&self, options: Options<'_>) -> usize {
        if options.reference.is_some() {
            self.exfat_artifacts().saturating_sub(self.exfat_matched)
        } else {
            0
        }
    }

    /// Everything the run did not analyse, counted once per occurrence.
    ///
    /// The eleven kinds `ADR-0014` Appendix B.4 enumerates, the twelfth
    /// `ADR-0015` section 9 adds, the thirteenth `ADR-0016` Decision D adds,
    /// the fourteenth `ADR-0017` Decision D adds, a partition entry dropped
    /// as malformed (`ADR-0014` Appendix D), the exFAT kinds `ADR-0014`
    /// Appendix E adds, less the deleted sets not examined, which `ADR-0022`
    /// section 11 replaces with the four kinds its examination leaves
    /// (deleted sets not assessed and not usable, claimants not followed,
    /// deleted directories not read: Decision K; a set inside a deleted
    /// directory is a deleted set, ADR-0029), and exFAT's own artifacts not
    /// extracted and not delivered (`ADR-0022` sections 10 and 11). Not
    /// every kind is reached by a fixture,
    /// and Appendices B.4 and E record which of theirs are; several are
    /// reached only by unit tests, which is why the derivation below is unit
    /// tested rather than measured alone.
    const fn gaps(&self) -> usize {
        self.table_unread
            + self.table_rejected
            + self.sector_zero_not_analysed
            + self.partitions_anomalous
            + self.gpt
            + self.partition_unread
            + self.unidentified
            + self.unsupported
            + self.boot_rejected
            + self.ntfs_mft_refused
            + self.ntfs_records_not_listed
            + self.ntfs_reused_records
            + self.ntfs_not_assessed
            + self.ntfs_not_extracted
            + self.ntfs_not_delivered
            + self.root_unread
            + self.not_decided
            + self.not_assessed
            + self.not_extracted
            + self.not_delivered
            + self.directories_unread
            + self.listings_may_continue
            + self.orphan_search_stopped
            + self.exfat_sets_refused
            + self.exfat_end_marker_residue
            + self.exfat_not_assessed
            + self.exfat_sets_unusable
            + self.exfat_claimants_not_followed
            + self.exfat_deleted_directories_unread
            + self.exfat_not_extracted
            + self.exfat_not_delivered
    }

    /// How much of the evidence the run covered.
    ///
    /// `ADR-0014` Appendix B.5. A run that analysed nothing is kept apart
    /// from one that analysed part of the evidence, because `SAFETY.md`
    /// section 12 forbids a failure being converted silently into a partial
    /// success. An image declaring no partition reaches `Complete` with no
    /// volume analysed, which is the control Appendix A.6 names.
    pub const fn coverage(&self) -> Coverage {
        if self.gaps() == 0 {
            Coverage::Complete
        } else if self.volumes_analysed == 0 {
            Coverage::NothingAnalysed
        } else {
            Coverage::Incomplete
        }
    }

    /// Artifacts produced, which only `--recover` can produce.
    ///
    /// Every free run is either extracted or counted as not extracted, so
    /// this follows from the two and is not tracked beside them. Saturating
    /// because a count that disagrees with that invariant must not panic in
    /// the middle of reporting evidence.
    pub const fn artifacts(&self, options: Options<'_>) -> usize {
        if options.recover {
            self.free_runs.saturating_sub(self.not_extracted)
        } else {
            0
        }
    }

    /// Free runs left unread because the operator did not ask to read them.
    pub const fn not_read(&self, options: Options<'_>) -> usize {
        if options.recover {
            return 0;
        }

        self.free_runs
    }

    /// Extractions compared against a reference that did not equal it.
    pub const fn differed(&self, options: Options<'_>) -> usize {
        if options.reference.is_some() {
            self.artifacts(options).saturating_sub(self.matched)
        } else {
            0
        }
    }
}

/// How much of the evidence a run analysed.
///
/// Three values rather than two: `ADR-0014` Appendix B.5 and B.6. The word
/// names what it measures, because a run can cover everything and still
/// recover content that is not the file's, which EXP-0004 measured.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Coverage {
    /// Nothing went unanalysed.
    Complete,

    /// Part of the evidence was analysed and part was not.
    Incomplete,

    /// Nothing past the evidence digest was analysed.
    ///
    /// Named for what it says rather than `None`, which would shadow
    /// `Option::None` wherever this is matched.
    NothingAnalysed,
}

impl fmt::Display for Coverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Complete => f.write_str("complete"),
            Self::Incomplete => f.write_str("incomplete"),
            Self::NothingAnalysed => f.write_str("none"),
        }
    }
}

/// Runs the analysis of an opened image and reports it to `sink`.
///
/// `length` is the image's size in bytes, as the caller measured it.
/// `ADR-0018` Decision D: hashing stays outside this function, so a test
/// that needs no digest can pass the file's reported size and skip the
/// whole-image read.
pub fn run<R: EvidenceReader>(
    evidence: &mut R,
    length: u64,
    options: Options<'_>,
    sink: &mut dyn Sink,
) -> RunCounts {
    let mut counts = RunCounts::default();
    let mut sector = [0u8; SECTOR_SIZE];

    match evidence.read_exact_at(0, &mut sector) {
        Ok(()) => {
            let image_sectors = length / SECTOR_SIZE as u64;

            // `ADR-0024` Decision A: sector 0 is classified before it is
            // parsed as a table, because a volume with no table leaves the
            // table area zero or holding boot code.
            match classify_sector_zero(&sector) {
                SectorZero::Table => {}
                SectorZero::VolumeBootRecord(_) => {
                    report_whole_image(
                        evidence,
                        &sector,
                        image_sectors,
                        options,
                        &mut counts,
                        sink,
                    );
                    return counts;
                }
                SectorZero::Neither => {
                    sink.record(Event::SectorZeroNeither);
                    counts.sector_zero_not_analysed += 1;
                    return counts;
                }
                SectorZero::Ambiguous {
                    filesystem,
                    used_entries,
                } => {
                    sink.record(Event::SectorZeroAmbiguous {
                        filesystem,
                        used_entries,
                    });
                    counts.sector_zero_not_analysed += 1;
                    return counts;
                }
                SectorZero::NotDecided { sign } => {
                    sink.record(Event::SectorZeroNotDecided { sign });
                    counts.sector_zero_not_analysed += 1;
                    return counts;
                }
            }

            match parse_mbr(&sector, image_sectors) {
                Ok(outcome) => {
                    let mut anomalies = outcome.anomalies.clone();
                    match &outcome.table {
                        PartitionTable::Mbr {
                            disk_signature,
                            partitions,
                        } => {
                            sink.record(Event::DiskSignature(*disk_signature));
                            for p in partitions {
                                if sink.stopped() {
                                    break;
                                }
                                sink.record(Event::PartitionListed(p));
                            }
                            sink.record(Event::PartitionsListed);

                            for p in partitions {
                                if sink.stopped() {
                                    break;
                                }
                                let extent = VolumeExtent {
                                    start_lba: u64::from(p.start_lba),
                                    sector_count: u64::from(p.sector_count),
                                };
                                report_partition(
                                    evidence,
                                    u16::from(p.index),
                                    extent,
                                    Some(p.partition_type),
                                    p.partition_type == EXFAT_OR_NTFS_TYPE,
                                    image_sectors,
                                    options,
                                    &mut counts,
                                    sink,
                                );
                            }

                            // `ADR-0025` Decision B: a GPT left behind a
                            // legacy MBR is not honoured, and is said so; a
                            // sector 1 that cannot be read is said too.
                            anomalies.extend(gpt::stale_header_finding(evidence, image_sectors));
                        }
                        PartitionTable::GptProtective => {
                            report_gpt(
                                evidence,
                                image_sectors,
                                &mut anomalies,
                                options,
                                &mut counts,
                                sink,
                            );
                        }
                    }

                    // A dropped entry is an anomaly of the table and a gap
                    // in the run: a partition was declared and not analysed.
                    counts.partitions_anomalous += anomalies
                        .iter()
                        .filter(|a| a.leaves_partition_out())
                        .count();

                    if !anomalies.is_empty() {
                        sink.record(Event::Anomalies(&anomalies));
                    }
                }
                Err(e) => {
                    sink.record(Event::TableRejected(&e));
                    counts.table_rejected += 1;
                }
            }
        }
        Err(e) => {
            sink.record(Event::TableUnread(&e));
            counts.table_unread += 1;
        }
    }

    counts
}

/// Reports the filesystem found in one partition.
///
/// A read or identification failure for one partition is reported and does
/// not stop the others: hashing already succeeded and that result stands on
/// its own. Each is counted, so that the coverage line states what the run
/// did not analyse.
///
/// A partition of an MBR and one of a GPT go through here alike (`ADR-0025`
/// Decision F): `declared_type` is the MBR type byte, `None` for a GPT entry,
/// and `exfat_backup_search` says the table declares a type an exFAT volume
/// may have (0x07 in an MBR, Microsoft basic data in a GPT).
#[allow(clippy::too_many_arguments)]
fn report_partition<R: EvidenceReader>(
    evidence: &mut R,
    number: u16,
    extent: VolumeExtent,
    declared_type: Option<u8>,
    exfat_backup_search: bool,
    image_sectors: u64,
    options: Options<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    let mut vbr = [0u8; VBR_SIZE];
    // Saturated, not wrapped: a saturated offset is never a valid read.
    let start_byte = extent.start_byte().unwrap_or(u64::MAX);
    if let Err(e) = evidence.read_exact_at(start_byte, &mut vbr) {
        sink.record(Event::PartitionUnread {
            partition: number,
            error: &e,
        });
        counts.partition_unread += 1;
        return;
    }

    let id = identify(&vbr);

    // `ADR-0019` section 3. An exFAT volume keeps a second copy of its boot
    // region, so a damaged first sector can hide one. Only a partition the
    // table declares as a type exFAT uses, which NTFS also uses, is tried,
    // and a real NTFS volume never gets here because its first sector
    // identifies it. It is tried before the partition's heading is recorded,
    // because what it finds decides what the heading says.
    if let Identification::Unknown { reason } = &id
        && exfat_backup_search
        && exfat::report_unidentified_0x07(evidence, number, reason, extent, options, counts, sink)
    {
        return;
    }

    let type_match = declared_type.and_then(|declared| {
        id.filesystem()
            .and_then(|filesystem| declared_type_matches(declared, filesystem))
    });
    sink.record(Event::PartitionIdentified {
        partition: number,
        identification: &id,
        type_match,
        declared_type,
    });

    let site = Site {
        extent,
        number,
        partition: Some(number),
        image_sectors,
    };
    report_volume(evidence, &vbr, &id, site, options, counts, sink);
}

/// Reads the GPT a protective MBR announces, reports it, and analyses each
/// partition it keeps as an MBR partition is. `ADR-0025`.
fn report_gpt<R: EvidenceReader>(
    evidence: &mut R,
    image_sectors: u64,
    anomalies: &mut Vec<Anomaly>,
    options: Options<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    match gpt::read(evidence, image_sectors, ARRAY_BOUND) {
        Err(not_analysed) => {
            sink.record(Event::GptNotAnalysed(&not_analysed));
            counts.gpt += 1;
        }
        Ok(table) => {
            sink.record(Event::GptTable {
                disk_guid: &table.disk_guid,
                used: &table.used,
            });
            for entry in &table.entries {
                if sink.stopped() {
                    break;
                }
                sink.record(Event::GptPartitionListed(entry));
            }
            sink.record(Event::PartitionsListed);

            for entry in &table.entries {
                if sink.stopped() {
                    break;
                }
                report_partition(
                    evidence,
                    entry.number,
                    VolumeExtent {
                        start_lba: entry.start_lba,
                        sector_count: entry.sector_count(),
                    },
                    None,
                    entry.is_basic_data(),
                    image_sectors,
                    options,
                    counts,
                    sink,
                );
            }
            anomalies.extend(table.anomalies);
        }
    }
}

/// Where a volume lies and what names its artifacts.
#[derive(Clone, Copy)]
struct Site {
    extent: VolumeExtent,

    /// The partition's number (an MBR entry's position, 1 to 4, or a GPT
    /// entry's index plus one), or 0 for a whole-image volume.
    /// `ADR-0024` Decision C.
    number: u16,

    /// The partition's number, or `None` for a whole-image volume, which has
    /// none: a failure to read it is [`Event::WholeImageUnread`], not a
    /// partition event.
    partition: Option<u16>,

    /// The whole image's size in sectors, whatever the extent claims: it
    /// bounds what recovery may write.
    image_sectors: u64,
}

/// The extent of a volume that is the whole image.
fn whole_image_extent(image_sectors: u64) -> VolumeExtent {
    VolumeExtent {
        start_lba: 0,
        sector_count: image_sectors,
    }
}

/// Reports a volume whose sector 0 was classified as a volume boot record
/// and not a partition table, over the whole image. `ADR-0024` Decision B.
fn report_whole_image<R: EvidenceReader>(
    evidence: &mut R,
    sector: &[u8; VBR_SIZE],
    image_sectors: u64,
    options: Options<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    let id = identify(sector);
    sink.record(Event::WholeImageVolume(&id));
    let site = Site {
        extent: whole_image_extent(image_sectors),
        number: 0,
        partition: None,
        image_sectors,
    };
    report_volume(evidence, sector, &id, site, options, counts, sink);
}

/// Reports what a volume's boot record identified, for a partition and for
/// a whole-image volume alike.
fn report_volume<R: EvidenceReader>(
    evidence: &mut R,
    vbr: &[u8; VBR_SIZE],
    id: &Identification,
    site: Site,
    options: Options<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    let extent = site.extent;

    // Two different gaps, separated because `CLAUDE.md` section 14 requires
    // an unsupported format and unreadable metadata to be told apart: a
    // volume whose filesystem was identified and not analysed is not the
    // same finding as one nothing could identify.
    match id.filesystem() {
        Some(Filesystem::Fat12 | Filesystem::Fat16 | Filesystem::Fat32) => {}
        Some(Filesystem::ExFat) => {
            exfat::report_identified(evidence, site, options, counts, sink);
            return;
        }
        Some(Filesystem::Ntfs) => {
            match ntfs_boot::parse_boot_sector(vbr, extent) {
                Ok(boot) => {
                    sink.record(Event::NtfsBootSector(&boot));
                    match Mft::open(evidence, &boot, extent, MftLimits::default()) {
                        Ok(mft) => {
                            sink.record(Event::NtfsMft(&mft.summary()));
                            counts.volumes_analysed += 1;
                            ntfs::report_listing(
                                evidence, &mft, &boot, &site, options, counts, sink,
                            );
                        }
                        // The evidence failing says nothing about the volume.
                        Err(MftOpenError::Unreadable(error)) => {
                            match site.partition {
                                Some(partition) => sink.record(Event::PartitionUnread {
                                    partition,
                                    error: &error,
                                }),
                                None => sink.record(Event::WholeImageUnread(&error)),
                            }
                            counts.partition_unread += 1;
                        }
                        Err(refused) => {
                            sink.record(Event::NtfsMftRefused(&refused));
                            counts.ntfs_mft_refused += 1;
                        }
                    }
                }
                Err(e) => {
                    sink.record(Event::NtfsBootRejected(&e));
                    counts.boot_rejected += 1;
                }
            }
            return;
        }
        None => {
            counts.unidentified += 1;
            return;
        }
    }

    match parse_boot_sector(vbr, extent) {
        Ok(boot) => {
            sink.record(Event::BootSector(&boot));
            report_root_directory(evidence, &boot, extent, site.number, options, counts, sink);
        }
        Err(e) => {
            sink.record(Event::BootSectorRejected(&e));
            counts.boot_rejected += 1;
        }
    }
}

/// Reports the root directory of a FAT12, FAT16 or FAT32 volume.
///
/// An enumeration failure is reported and does not stop the other
/// partitions, for the same reason a read failure does not: hashing already
/// succeeded and that result stands on its own. It is counted, and where no
/// volume was analysed it leaves the run's coverage `none`.
///
/// `ADR-0026` Decision E. The volume is walked twice, the same way. The
/// first walk collects the run every entry implies and reports nothing: its
/// events go to a sink that drops them, its counts to a throwaway, and no
/// file is read or written. The second reports as it always did, with every
/// claim known, so only the lines of the entries a shared run refuses, and
/// the counts, differ.
fn report_root_directory<R: EvidenceReader>(
    evidence: &mut R,
    boot: &FatBootSector,
    extent: VolumeExtent,
    partition: u16,
    options: Options<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    report_root_directory_within(
        evidence, boot, extent, partition, options, MAX_CLAIMS, counts, sink,
    );
}

/// [`report_root_directory`], collecting at most `max_claims` claims.
///
/// `ADR-0026`. A volume with more claims than that has none of them kept and
/// no free run decided by the shared-run rule: each is refused and counted
/// as a gap, because recovering without the check would be unsafe and
/// refusing is not. The bound is a parameter so that a test can make it
/// small; the run passes [`MAX_CLAIMS`].
#[allow(clippy::too_many_arguments)]
fn report_root_directory_within<R: EvidenceReader>(
    evidence: &mut R,
    boot: &FatBootSector,
    extent: VolumeExtent,
    partition: u16,
    options: Options<'_>,
    max_claims: usize,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    let mut collected = Collected {
        claims: Vec::new(),
        max_claims,
        overflowed: false,
    };
    walk_volume(
        evidence,
        boot,
        extent,
        partition,
        options,
        &mut Pass::Collect(&mut collected),
        &mut RunCounts::default(),
        &mut Silent(&*sink),
    );
    let claims = if collected.overflowed {
        Claims::bound_reached()
    } else {
        Claims::new(collected.claims)
    };

    walk_volume(
        evidence,
        boot,
        extent,
        partition,
        options,
        &mut Pass::Report(&claims),
        counts,
        sink,
    );
}

/// One of the two walks of a volume.
enum Pass<'a> {
    /// Collect the run of every entry that would be assessed, in the order
    /// the walk meets them. Nothing is assessed, read or reported.
    Collect(&'a mut Collected),

    /// Assess and report each entry, a run that shares a cluster with a
    /// collected one being refused.
    Report(&'a Claims),
}

/// What the first walk has collected, and the bound it collects up to.
struct Collected {
    claims: Vec<Claim>,
    max_claims: usize,
    /// Set when a claim came that would have been the `max_claims + 1`th.
    /// The claims are then incomplete and are not used.
    overflowed: bool,
}

/// A sink for the first walk: it drops every event and stops where the real
/// sink stops, so that the walk ends where the second will.
struct Silent<'a>(&'a dyn Sink);

impl Sink for Silent<'_> {
    fn record(&mut self, _event: Event<'_>) {}

    fn stopped(&self) -> bool {
        self.0.stopped()
    }
}

/// Collects the claims of `entries`, as [`report_recovery`] would assess
/// them, up to the bound `fat_claims` states: past it nothing more is
/// collected and `overflowed` is set.
fn collect_claims(
    entries: &[Entry],
    listing: Listing,
    boot: &FatBootSector,
    sink: &dyn Sink,
    collected: &mut Collected,
) {
    for entry in entries {
        if sink.stopped() || collected.overflowed {
            break;
        }
        if let Some(run) = implied_run(entry, listing, boot) {
            if collected.claims.len() >= collected.max_claims {
                collected.overflowed = true;
                // The claims are not used, so they are not kept either.
                collected.claims = Vec::new();
                break;
            }
            collected.claims.push(Claim {
                first: run.first_cluster,
                last: run.last_cluster(),
                owner: Rival {
                    place: entry.place,
                    slot: entry.slot,
                },
            });
        }
    }
}

/// Walks a volume once, as `pass` says.
#[allow(clippy::too_many_arguments)]
fn walk_volume<R: EvidenceReader>(
    evidence: &mut R,
    boot: &FatBootSector,
    extent: VolumeExtent,
    partition: u16,
    options: Options<'_>,
    pass: &mut Pass<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    let root = match enumerate_root(evidence, boot, extent) {
        Ok(root) => root,
        Err(e) => {
            sink.record(Event::RootDirectoryUnread(&e));
            counts.root_unread += 1;
            return;
        }
    };

    counts.volumes_analysed += 1;

    // `ADR-0016` Decision E. Every cluster read as a directory, for the
    // whole volume, so no directory is read twice and the walk terminates.
    let mut seen: HashSet<u32> = root.clusters.iter().copied().collect();
    let mut pending: VecDeque<Pending> = VecDeque::new();

    // `ADR-0017` Decision A. Every first cluster the walk was given, read or
    // declined, so the search never reverses one of its refusals.
    let mut named: HashSet<u32> = HashSet::new();

    sink.record(Event::Directory {
        reached: Reached::Root,
        directory: &root,
    });
    queue_subdirectories(&root, "", 0, &mut pending);
    report_recovery(
        evidence,
        boot,
        extent,
        partition,
        &root.entries,
        Listing::Walked,
        DirectoryPart::Entries,
        options,
        pass,
        counts,
        sink,
    );
    report_recovery(
        evidence,
        boot,
        extent,
        partition,
        &root.residue,
        Listing::Walked,
        DirectoryPart::Residue,
        options,
        pass,
        counts,
        sink,
    );

    while let Some(next) = pending.pop_front() {
        if sink.stopped() {
            break;
        }
        named.insert(next.first_cluster);
        report_subdirectory(
            evidence,
            boot,
            extent,
            partition,
            next,
            &mut seen,
            &mut pending,
            options,
            pass,
            counts,
            sink,
        );
    }

    search_orphaned_directories(
        evidence, boot, extent, partition, &mut seen, &named, options, pass, counts, sink,
    );
}

/// Searches every data cluster the walk did not name for a directory, and
/// reads and reports each one found.
///
/// `ADR-0017` Decisions A, B and D. A cluster is read only if it begins with
/// `.` naming itself and `..`, and then only under `ADR-0016` Decision C, so
/// a cluster the FAT marks in use is passed over. Each directory found is
/// reported on its own and never followed: every directory the search can
/// find carries its own signature, so the search visits it whatever names
/// it. A directory an orphaned listing names and the run never read is a
/// gap, checked once the search has visited every cluster.
#[allow(clippy::too_many_arguments)]
fn search_orphaned_directories<R: EvidenceReader>(
    evidence: &mut R,
    boot: &FatBootSector,
    extent: VolumeExtent,
    partition: u16,
    seen: &mut HashSet<u32>,
    named: &HashSet<u32>,
    options: Options<'_>,
    pass: &mut Pass<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    // Directories the orphaned listings name: the cluster of the listing
    // that holds the entry, the name, and the first cluster it gives.
    let mut listed: Vec<(u32, String, u32)> = Vec::new();

    for cluster in boot.geometry.data_clusters() {
        if sink.stopped() {
            break;
        }
        if seen.contains(&cluster) || named.contains(&cluster) {
            continue;
        }

        let read = match begins_directory(evidence, boot, extent, cluster) {
            Ok(false) => continue,
            Ok(true) => enumerate_deleted_directory(evidence, boot, extent, cluster),
            Err(e) => Err(e),
        };

        let (directory, may_continue) = match read {
            Ok(DeletedDirectory::Read {
                listing,
                may_continue,
            }) => (listing, may_continue),
            // Decision C refused what the first test passed: in use, most
            // likely. It is not a directory the run was given, so not a gap.
            Ok(DeletedDirectory::Refused(_)) => continue,
            Err(e) => {
                // `ADR-0017` Decision D. The clusters after this one were
                // never visited, so nothing about them can be stated.
                sink.record(Event::OrphanSearchStopped { cluster, error: &e });
                counts.orphan_search_stopped += 1;
                return;
            }
        };

        seen.insert(cluster);

        let parent = match directory.entries.get(1).map(|e| &e.kind) {
            Some(EntryKind::ShortName { first_cluster, .. }) => Some(*first_cluster),
            _ => None,
        };

        sink.record(Event::Directory {
            reached: Reached::Orphaned { cluster, parent },
            directory: &directory,
        });

        if may_continue {
            sink.record(Event::ListingMayContinue(cluster));
            counts.listings_may_continue += 1;
        }

        for slots in [&directory.entries, &directory.residue] {
            for (index, entry) in slots.iter().enumerate() {
                if is_dot_entry(&entry.kind) {
                    continue;
                }
                let (first_cluster, name) = match &entry.kind {
                    EntryKind::ShortName {
                        name,
                        directory: true,
                        first_cluster,
                        ..
                    } => (*first_cluster, name.clone()),
                    EntryKind::Deleted {
                        was:
                            DeletedKind::ShortName {
                                surviving_name,
                                directory: true,
                                first_cluster,
                                ..
                            },
                    } => (
                        *first_cluster,
                        deleted_segment(slots, index, surviving_name),
                    ),
                    _ => continue,
                };
                let name = name.unwrap_or_else(|| format!("c{first_cluster}"));
                listed.push((cluster, name, first_cluster));
            }
        }

        report_recovery(
            evidence,
            boot,
            extent,
            partition,
            &directory.entries,
            Listing::Orphaned,
            DirectoryPart::Entries,
            options,
            pass,
            counts,
            sink,
        );
        report_recovery(
            evidence,
            boot,
            extent,
            partition,
            &directory.residue,
            Listing::Orphaned,
            DirectoryPart::Residue,
            options,
            pass,
            counts,
            sink,
        );
    }

    for (holder, name, first_cluster) in listed {
        if !seen.contains(&first_cluster) {
            sink.record(Event::OrphanedListingUnread {
                holder,
                name: &name,
                first_cluster,
            });
            counts.directories_unread += 1;
        }
    }
}

/// Queues every directory a listing names, except `.` and `..`.
///
/// `ADR-0016` Decision B: the dot entries are listed and never followed.
/// Entries past the terminator are followed as well, because a deleted
/// directory named there is read under the same checks as one named before
/// it, and `ADR-0014` Appendix B.2 counted both.
fn queue_subdirectories(
    directory: &Directory,
    parent: &str,
    depth: usize,
    pending: &mut VecDeque<Pending>,
) {
    for slots in [&directory.entries, &directory.residue] {
        for (index, entry) in slots.iter().enumerate() {
            if is_dot_entry(&entry.kind) {
                continue;
            }

            let (first_cluster, segment, deleted) = match &entry.kind {
                EntryKind::ShortName {
                    name,
                    directory: true,
                    first_cluster,
                    ..
                } => (*first_cluster, name.clone(), false),
                EntryKind::Deleted {
                    was:
                        DeletedKind::ShortName {
                            surviving_name,
                            directory: true,
                            first_cluster,
                            ..
                        },
                } => (
                    *first_cluster,
                    deleted_segment(slots, index, surviving_name),
                    true,
                ),
                _ => continue,
            };

            // `ADR-0016` Decision G. A name that cannot be rendered is not
            // guessed at; the directory is named by its first cluster instead.
            let segment = segment.unwrap_or_else(|| format!("c{first_cluster}"));

            pending.push_back(Pending {
                first_cluster,
                path: format!("{parent}/{segment}"),
                depth: depth + 1,
                deleted,
            });
        }
    }
}

/// The path segment a deleted directory's short entry names.
///
/// Its destroyed first byte is recovered as the listing recovers it, from
/// the long-name components before it, so a heading and the entry it came
/// from name the directory the same way; EXP-0008 found them disagreeing.
/// Where nothing recovers the byte it is shown as `?`, as before.
fn deleted_segment(slots: &[Entry], index: usize, surviving: &[u8; 10]) -> Option<String> {
    let first = match associate(slots, index) {
        Some(FirstByte::Recovered(byte)) => byte,
        _ => b'?',
    };
    recovered_name(first, surviving)
}

/// Reads one directory below the root, reports it, and queues what it names.
///
/// `ADR-0016` Decisions A, C, D and E. A directory that is not read is a
/// coverage gap with its reason reported, and one that was read but may
/// continue is a gap of its own kind.
#[allow(clippy::too_many_arguments)]
fn report_subdirectory<R: EvidenceReader>(
    evidence: &mut R,
    boot: &FatBootSector,
    extent: VolumeExtent,
    partition: u16,
    next: Pending,
    seen: &mut HashSet<u32>,
    pending: &mut VecDeque<Pending>,
    options: Options<'_>,
    pass: &mut Pass<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    let reached = Reached::Walked {
        path: &next.path,
        deleted: next.deleted,
    };

    if next.depth > MAX_DEPTH {
        sink.record(Event::DirectoryNotRead {
            reached,
            reason: NotReadReason::TooDeep,
        });
        counts.directories_unread += 1;
        return;
    }
    if seen.contains(&next.first_cluster) {
        sink.record(Event::DirectoryNotRead {
            reached,
            reason: NotReadReason::AlreadyRead {
                cluster: next.first_cluster,
            },
        });
        counts.directories_unread += 1;
        return;
    }

    let (directory, may_continue) = if next.deleted {
        match enumerate_deleted_directory(evidence, boot, extent, next.first_cluster) {
            Ok(DeletedDirectory::Read {
                listing,
                may_continue,
            }) => (listing, may_continue),
            Ok(DeletedDirectory::Refused(reason)) => {
                sink.record(Event::DirectoryNotRead {
                    reached,
                    reason: NotReadReason::Refused(&reason),
                });
                counts.directories_unread += 1;
                return;
            }
            Err(e) => {
                sink.record(Event::DirectoryNotRead {
                    reached,
                    reason: NotReadReason::Enumeration(&e),
                });
                counts.directories_unread += 1;
                return;
            }
        }
    } else {
        match enumerate_directory(evidence, boot, extent, next.first_cluster) {
            Ok(listing) => (listing, false),
            Err(e) => {
                sink.record(Event::DirectoryNotRead {
                    reached,
                    reason: NotReadReason::Enumeration(&e),
                });
                counts.directories_unread += 1;
                return;
            }
        }
    };

    // A live chain that runs into a cluster another directory already
    // occupies is cross-linked, and its listing would repeat that one.
    if let Some(shared) = directory.clusters.iter().find(|c| seen.contains(*c)) {
        sink.record(Event::DirectoryNotRead {
            reached,
            reason: NotReadReason::AlreadyRead { cluster: *shared },
        });
        counts.directories_unread += 1;
        return;
    }
    seen.extend(directory.clusters.iter().copied());

    sink.record(Event::Directory {
        reached,
        directory: &directory,
    });

    if may_continue {
        // `ADR-0016` Decision D. The first cluster holds no terminator, and
        // no later cluster can be located, so nothing else is read.
        sink.record(Event::ListingMayContinue(next.first_cluster));
        counts.listings_may_continue += 1;
    }

    queue_subdirectories(&directory, &next.path, next.depth, pending);
    report_recovery(
        evidence,
        boot,
        extent,
        partition,
        &directory.entries,
        Listing::Walked,
        DirectoryPart::Entries,
        options,
        pass,
        counts,
        sink,
    );
    report_recovery(
        evidence,
        boot,
        extent,
        partition,
        &directory.residue,
        Listing::Walked,
        DirectoryPart::Residue,
        options,
        pass,
        counts,
        sink,
    );
}

/// What became of an extraction's file: whether it was handed to the
/// operator, and where it was written, whether what was read back equals
/// the digest. Shared by FAT32's and exFAT's extractions.
///
/// `ADR-0015` Decision G and section 9: the digest stands even where the
/// destination has no say in what the evidence holds. A file that existed,
/// could not be created, or failed was not delivered; one written and not
/// read back was, and no comparison is possible. Without a destination
/// nothing was asked for, so nothing failed to arrive.
pub(crate) fn delivery(extraction: &Extraction) -> (bool, Option<bool>) {
    match &extraction.output {
        None | Some(Output::Unverified { .. }) => (true, None),
        Some(Output::Written { readback, .. }) => (true, Some(*readback == extraction.digest)),
        Some(Output::Exists { .. } | Output::NotCreated { .. } | Output::Failed { .. }) => {
            (false, None)
        }
    }
}

/// Records an entry whose fields locate no content, and counts it where it
/// describes a file that yielded nothing. Shared by FAT32's assessment and
/// by FAT12 and FAT16's listing, so the two report the same entry alike.
fn record_ineligible(
    listing: Listing,
    part: DirectoryPart,
    entry: &Entry,
    reason: Ineligible,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    sink.record(Event::Ineligible {
        listing,
        part,
        entry,
        reason,
    });

    match reason {
        // Entries that describe a file which yielded nothing.
        Ineligible::EmptyFile => counts.empty += 1,
        Ineligible::ReservedFirstCluster { .. } => counts.reserved_cluster += 1,
        Ineligible::RunOutOfRange { .. } => counts.run_out_of_range += 1,
        Ineligible::HighWordNotZero { .. } => counts.high_word_not_zero += 1,
        // A deleted directory is read as a directory, and any gap it leaves
        // is counted where it is read, so that one entry is never two
        // findings. `ADR-0016` Decisions C and D. The rest describe no file:
        // a long-name component, a volume label and an entry with
        // impossible attributes locate no content, so counting them as files
        // that went unrecovered would answer `ADR-0013` Appendix C.4's
        // question wrongly.
        Ineligible::Directory
        | Ineligible::VolumeLabel
        | Ineligible::LongNameComponent
        | Ineligible::InvalidEntry { .. } => {}
    }
}

/// Reports what the volume says about each deleted entry's content.
///
/// `ADR-0010` Decision B. Without `--recover` this reads the FAT and reports
/// the run each deleted entry implies; with it, the runs that pass are read
/// and hashed. The first is what the volume states, the second is derived
/// from an assumption the evidence cannot confirm.
///
/// An assessment failure is reported and does not stop the others, for the
/// same reason a read failure does not: what already succeeded stands.
#[allow(clippy::too_many_arguments)]
fn report_recovery<R: EvidenceReader>(
    evidence: &mut R,
    boot: &FatBootSector,
    extent: VolumeExtent,
    partition: u16,
    entries: &[Entry],
    listing: Listing,
    part: DirectoryPart,
    options: Options<'_>,
    pass: &mut Pass<'_>,
    counts: &mut RunCounts,
    sink: &mut dyn Sink,
) {
    // `ADR-0028` stage 3. A FAT12 or FAT16 volume's deleted entries are
    // assessed here as a FAT32 volume's are: the first walk collects their
    // claims (a root-region entry is an owner like any other, `Place::Root`),
    // and the second assesses each run against the FAT at the volume's width.
    //
    // `ADR-0026` Decision E. The first walk only collects.
    let claims = match pass {
        Pass::Collect(collected) => {
            collect_claims(entries, listing, boot, &*sink, collected);
            return;
        }
        Pass::Report(claims) => *claims,
    };

    // `ADR-0017` Decision C. An orphaned listing's files are not deleted;
    // `listing` says so. `part` says whether `entries` is the directory's
    // current listing or its residue past the terminator. Both are
    // findings carried on every event; whether and when to head them is
    // a rendering choice left entirely to the sink.
    for entry in entries {
        if sink.stopped() {
            break;
        }
        let assessment = match assess_claimed(entry, listing, boot, extent, evidence, claims) {
            Ok(None) => continue,
            Ok(Some(assessment)) => assessment,
            Err(e) => {
                sink.record(Event::NotAssessed {
                    listing,
                    part,
                    entry,
                    error: &e,
                });
                counts.not_assessed += 1;
                continue;
            }
        };

        match assessment {
            Assessment::Ineligible(reason) => {
                record_ineligible(listing, part, entry, reason, counts, sink);
            }
            Assessment::RunBroken {
                run,
                first_allocated,
            } => {
                sink.record(Event::RunBroken {
                    listing,
                    part,
                    entry,
                    run,
                    first_allocated,
                });
                counts.refused += 1;
            }
            // `ADR-0026` Decision D: counted with the other refusals, and
            // the entry was examined, so coverage does not change.
            Assessment::SharedRun {
                run,
                shared_cluster,
                rival,
            } => {
                sink.record(Event::SharedRun {
                    listing,
                    part,
                    entry,
                    run,
                    shared_cluster,
                    rival,
                });
                counts.refused += 1;
            }
            // `ADR-0026`. Refused, and a gap besides: the run was not
            // examined, so the summary may not call the coverage complete.
            Assessment::ClaimsBoundReached { run } => {
                sink.record(Event::ClaimsBoundReached {
                    listing,
                    part,
                    entry,
                    run,
                });
                counts.refused += 1;
                counts.not_decided += 1;
            }
            // `ADR-0026`. Counted as the bound's refusal is: refused and a
            // gap, because the two walks disagreed about this entry.
            Assessment::RunNotCollected { run } => {
                sink.record(Event::RunNotCollected {
                    listing,
                    part,
                    entry,
                    run,
                });
                counts.refused += 1;
                counts.not_decided += 1;
            }
            Assessment::Recoverable(found) => {
                counts.free_runs += 1;
                sink.record(Event::Recoverable {
                    listing,
                    part,
                    entry,
                    run: *found.run(),
                });

                // `ADR-0018` Decision F: a stopped sink gets no further file,
                // and this is the check that stops one the event above made.
                if options.recover && !sink.stopped() {
                    // `ADR-0015` Decision D. The partition, the entry's
                    // location and the first cluster are facts the run
                    // established; no byte of evidence reaches the path.
                    let destination = options.output.map(|directory| Destination {
                        directory,
                        partition,
                        place: entry.place,
                        slot: entry.slot,
                    });

                    match extract(&found, boot, extent, evidence, destination) {
                        Ok(extracted) => {
                            let (delivered, readback_matches) = delivery(&extracted);
                            if !delivered {
                                counts.not_delivered += 1;
                            }

                            let validation = validate(
                                extracted.digest,
                                extracted.bytes_hashed,
                                options.reference,
                            );
                            if validation.outcome == Outcome::Match {
                                counts.matched += 1;
                            }

                            sink.record(Event::Extracted {
                                listing,
                                part,
                                entry,
                                extraction: &extracted,
                                validation,
                                readback_matches,
                            });
                        }
                        Err(e) => {
                            sink.record(Event::NotExtracted {
                                listing,
                                part,
                                entry,
                                error: &e,
                            });
                            counts.not_extracted += 1;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::tests::MemoryImage;
    use crate::fat_directory::Place;

    /// A reference digest, for the invocations that supply one. Its value
    /// never reaches a comparison here: these tests exercise the counts,
    /// and `validation` owns what a comparison decides.
    fn reference() -> Sha256Digest {
        Sha256Digest::from_hex("0000000000000000000000000000000000000000000000000000000000000000")
            .expect("64 hexadecimal characters")
    }

    fn recovering(reference: Option<Sha256Digest>) -> Options<'static> {
        Options {
            recover: true,
            reference,
            output: None,
        }
    }

    fn reporting() -> Options<'static> {
        Options {
            recover: false,
            reference: None,
            output: None,
        }
    }

    /// EXP-0008. On `dfr-11-fat.dd` a deleted directory's entry read `name
    /// SAGITT~1 recovered` while its heading read `/?AGITT~1`. The heading now
    /// recovers the first byte as the entry does, from the long-name
    /// component before it, whose checksum here is the one that image holds.
    #[test]
    fn a_deleted_directory_is_named_as_its_entry_recovers_it() {
        let named = Directory {
            entries: vec![
                Entry {
                    place: Place::Cluster(2),
                    slot: 3,
                    kind: EntryKind::Deleted {
                        was: DeletedKind::LongName { checksum: 0x35 },
                    },
                },
                Entry {
                    place: Place::Cluster(2),
                    slot: 4,
                    kind: EntryKind::Deleted {
                        was: DeletedKind::ShortName {
                            surviving_name: *b"AGITT~1   ",
                            directory: true,
                            first_cluster: 5,
                            fst_clus_hi: 0,
                            file_size: 0,
                            nt_res: 0,
                        },
                    },
                },
            ],
            residue: Vec::new(),
            clusters: vec![2],
            region: None,
            observations: Vec::new(),
        };
        let mut pending = VecDeque::new();
        queue_subdirectories(&named, "", 0, &mut pending);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].path, "/SAGITT~1");
        assert!(pending[0].deleted);

        // With no long-name component before it, nothing recovers the byte.
        let bare = Directory {
            entries: named.entries[1..].to_vec(),
            ..named.clone()
        };
        let mut pending = VecDeque::new();
        queue_subdirectories(&bare, "", 0, &mut pending);
        assert_eq!(pending[0].path, "/?AGITT~1");
    }

    #[test]
    fn an_image_declaring_no_partition_is_covered_completely() {
        // `mbr-empty.img`: nothing was analysed because the table declares
        // nothing to analyse, which `ADR-0014` Appendix A.6 names as the
        // control a coverage statement must not report as a gap.
        let counts = RunCounts::default();

        assert_eq!(counts.coverage(), Coverage::Complete);
    }

    #[test]
    fn a_volume_analysed_with_nothing_missed_is_covered_completely() {
        let counts = RunCounts {
            volumes_analysed: 1,
            ..RunCounts::default()
        };

        assert_eq!(counts.coverage(), Coverage::Complete);
    }

    #[test]
    fn a_rejected_partition_table_leaves_nothing_analysed() {
        // `bad-signature.img`. Appendix A.8's rule reported this as a
        // success, because it counted uncovered partitions and this run
        // parsed none.
        let counts = RunCounts {
            table_rejected: 1,
            ..RunCounts::default()
        };

        assert_eq!(counts.coverage(), Coverage::NothingAnalysed);
    }

    #[test]
    fn a_sector_zero_not_analysed_leaves_nothing_analysed() {
        let counts = RunCounts {
            sector_zero_not_analysed: 1,
            ..RunCounts::default()
        };

        assert_eq!(counts.coverage(), Coverage::NothingAnalysed);
    }

    #[test]
    fn a_whole_image_past_two_tebibytes_is_given_the_extent_of_all_of_it() {
        let past = u64::from(u32::MAX) + 1;

        assert_eq!(whole_image_extent(past).sector_count, past);
        assert_eq!(whole_image_extent(past).start_lba, 0);
        assert_eq!(whole_image_extent(131_072).sector_count, 131_072);
    }

    #[test]
    fn a_directory_not_read_leaves_a_volume_incompletely_covered() {
        // A deleted directory whose first cluster failed `ADR-0016`
        // Decision C's checks. No fixture holds one.
        let counts = RunCounts {
            volumes_analysed: 1,
            directories_unread: 1,
            ..RunCounts::default()
        };

        assert_eq!(counts.coverage(), Coverage::Incomplete);
    }

    #[test]
    fn a_volume_lost_beside_one_analysed_is_incomplete() {
        // No fixture holds two volumes of which one is analysed and one is
        // not, which `ADR-0014` Appendix B.5 records. This is that case.
        let counts = RunCounts {
            volumes_analysed: 1,
            boot_rejected: 1,
            ..RunCounts::default()
        };

        assert_eq!(counts.coverage(), Coverage::Incomplete);
    }

    #[test]
    fn every_kind_of_gap_is_counted_as_one() {
        // The eleven kinds of Appendix B.4, the twelfth `ADR-0015` section 9
        // adds, the thirteenth `ADR-0016` Decision D adds, the fourteenth
        // `ADR-0017` Decision D adds, and a partition entry dropped as
        // malformed. Five are unreachable from any fixture, so this is the
        // only place they are exercised.
        let kinds: [fn(&mut RunCounts); 21] = [
            |counts| counts.table_unread += 1,
            |counts| counts.table_rejected += 1,
            |counts| counts.partitions_anomalous += 1,
            |counts| counts.gpt += 1,
            |counts| counts.partition_unread += 1,
            |counts| counts.unidentified += 1,
            |counts| counts.unsupported += 1,
            |counts| counts.boot_rejected += 1,
            |counts| counts.ntfs_mft_refused += 1,
            |counts| counts.ntfs_records_not_listed += 1,
            |counts| counts.ntfs_reused_records += 1,
            |counts| counts.ntfs_not_assessed += 1,
            |counts| counts.ntfs_not_extracted += 1,
            |counts| counts.ntfs_not_delivered += 1,
            |counts| counts.root_unread += 1,
            |counts| counts.not_assessed += 1,
            |counts| counts.not_extracted += 1,
            |counts| counts.not_delivered += 1,
            |counts| counts.directories_unread += 1,
            |counts| counts.listings_may_continue += 1,
            |counts| counts.orphan_search_stopped += 1,
        ];

        for set in kinds {
            let mut counts = RunCounts::default();
            set(&mut counts);

            assert_eq!(counts.gaps(), 1);
            assert_eq!(counts.coverage(), Coverage::NothingAnalysed);

            counts.volumes_analysed = 1;

            assert_eq!(counts.coverage(), Coverage::Incomplete);
        }
    }

    #[test]
    fn an_artifact_is_a_free_run_that_was_read() {
        let counts = RunCounts {
            free_runs: 3,
            not_extracted: 1,
            ..RunCounts::default()
        };

        assert_eq!(counts.artifacts(recovering(None)), 2);
        assert_eq!(counts.not_read(recovering(None)), 0);
    }

    #[test]
    fn without_recover_every_free_run_is_unread_and_no_artifact_exists() {
        // The default invocation. `ADR-0010` Decision B: the run reports
        // what the volume states and reads no content.
        let counts = RunCounts {
            free_runs: 3,
            ..RunCounts::default()
        };

        assert_eq!(counts.artifacts(reporting()), 0);
        assert_eq!(counts.not_read(reporting()), 3);
    }

    #[test]
    fn a_difference_is_an_artifact_the_reference_did_not_equal() {
        let counts = RunCounts {
            free_runs: 3,
            matched: 1,
            ..RunCounts::default()
        };

        assert_eq!(counts.differed(recovering(Some(reference()))), 2);
    }

    #[test]
    fn nothing_differs_where_no_reference_was_supplied() {
        // `validate` returns `NotAttempted` for every extraction of such a
        // run, so no artifact is a difference rather than every one.
        let counts = RunCounts {
            free_runs: 3,
            ..RunCounts::default()
        };

        assert_eq!(counts.differed(recovering(None)), 0);
    }

    // `ADR-0026`. The walk's two passes, on a volume built by hand: a data
    // cluster is claimed by whatever entry says so, and the FAT shows every
    // such cluster free. The offsets are written out, as `fat_directory`'s
    // tests write them, from the geometry of `crate::fat::tests::fat32_sector`.

    const START_LBA: u64 = 2048;
    const TOTAL_SECTORS: u64 = 129_024;
    const FAT0_BASE: u64 = 1_064_960;
    const CLUSTER2_BASE: u64 = 2_081_792;
    const CLUSTER_BYTES: u64 = 512;
    const IMAGE_BYTES: u64 = 67_108_864;

    fn extent() -> VolumeExtent {
        VolumeExtent {
            start_lba: START_LBA,
            sector_count: TOTAL_SECTORS,
        }
    }

    fn boot() -> FatBootSector {
        use crate::fat32::{
            OFF_BACKUP_BOOT_SECTOR, OFF_FS_INFO_SECTOR, OFF_ROOT_CLUSTER, parse_boot_sector,
        };

        let mut s = crate::fat::tests::fat32_sector();
        s[OFF_ROOT_CLUSTER..OFF_ROOT_CLUSTER + 4].copy_from_slice(&2u32.to_le_bytes());
        s[OFF_FS_INFO_SECTOR..OFF_FS_INFO_SECTOR + 2].copy_from_slice(&1u16.to_le_bytes());
        s[OFF_BACKUP_BOOT_SECTOR..OFF_BACKUP_BOOT_SECTOR + 2].copy_from_slice(&6u16.to_le_bytes());

        parse_boot_sector(&s, extent()).expect("the synthetic boot sector is valid FAT32")
    }

    /// A short directory entry, 32 bytes: `name`, attribute, first cluster
    /// and size at the offsets the specification gives.
    fn slot(name: &[u8; 11], attr: u8, first_cluster: u32, size: u32) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[..11].copy_from_slice(name);
        e[0x0B] = attr;
        e[0x14..0x16].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
        e[0x1A..0x1C].copy_from_slice(&(first_cluster as u16).to_le_bytes());
        e[0x1C..0x20].copy_from_slice(&size.to_le_bytes());
        e
    }

    const ARCHIVE: u8 = 0x20;
    const DIRECTORY: u8 = 0x10;

    /// A deleted file's entry: its first name byte is `0xE5`.
    fn deleted(first_cluster: u32) -> [u8; 32] {
        slot(b"\xE5ONE    TXT", ARCHIVE, first_cluster, 512)
    }

    /// Writes `entries` into directory cluster `cluster`, at the slots given.
    fn write_directory(image: &mut MemoryImage, cluster: u32, entries: &[(usize, [u8; 32])]) {
        let mut bytes = vec![0u8; CLUSTER_BYTES as usize];
        for (index, entry) in entries {
            bytes[index * 32..(index + 1) * 32].copy_from_slice(entry);
        }
        image.write(CLUSTER2_BASE + (cluster as u64 - 2) * CLUSTER_BYTES, &bytes);
    }

    /// A volume whose root directory is cluster 2 and holds `root`.
    fn volume(root: &[(usize, [u8; 32])]) -> MemoryImage {
        let mut image = MemoryImage::new(IMAGE_BYTES);
        write_directory(&mut image, 2, root);
        image.write(FAT0_BASE + 2 * 4, &0x0FFF_FFF8u32.to_le_bytes());
        image
    }

    /// The cluster of a FAT32 entry's place; a FAT32 volume has no root
    /// region, so a `Root` here is a test going wrong.
    fn cluster_of(place: Place) -> u32 {
        match place {
            Place::Cluster(cluster) => cluster,
            Place::Root => panic!("a FAT32 entry cannot be in the root region"),
        }
    }

    /// What the second pass decided, by `(cluster, slot)` of the entry.
    #[derive(Default)]
    struct Decided {
        /// Each refused entry and the rival it names.
        shared: Vec<((u32, usize), (u32, usize))>,
        recoverable: Vec<(u32, usize)>,
        /// Each entry refused undecided, the claims bound being reached.
        undecided: Vec<(u32, usize)>,
    }

    impl Sink for Decided {
        fn record(&mut self, event: Event<'_>) {
            match event {
                Event::ClaimsBoundReached { entry, .. } => {
                    self.undecided.push((cluster_of(entry.place), entry.slot))
                }
                Event::SharedRun { entry, rival, .. } => self.shared.push((
                    (cluster_of(entry.place), entry.slot),
                    (cluster_of(rival.place), rival.slot),
                )),
                Event::Recoverable { entry, .. } => {
                    self.recoverable.push((cluster_of(entry.place), entry.slot))
                }
                _ => {}
            }
        }
    }

    fn walk(image: &mut MemoryImage) -> (RunCounts, Decided) {
        let mut counts = RunCounts::default();
        let mut decided = Decided::default();
        report_root_directory(
            image,
            &boot(),
            extent(),
            1,
            reporting(),
            &mut counts,
            &mut decided,
        );
        (counts, decided)
    }

    /// What a FAT12 or FAT16 volume's listing said about each deleted entry.
    #[derive(Default)]
    struct Listed {
        /// `(place, slot, reason)` of every entry that locates no content.
        ineligible: Vec<(Place, usize, Ineligible)>,
        /// `(place, slot)` of every entry whose run was free and unshared.
        recoverable: Vec<(Place, usize)>,
        /// `(place, slot, rival place, rival slot)` of every shared run.
        shared: Vec<(Place, usize, Place, usize)>,
    }

    impl Sink for Listed {
        fn record(&mut self, event: Event<'_>) {
            match event {
                Event::Ineligible { entry, reason, .. } => {
                    self.ineligible.push((entry.place, entry.slot, reason))
                }
                Event::Recoverable { entry, .. } => {
                    self.recoverable.push((entry.place, entry.slot))
                }
                Event::SharedRun { entry, rival, .. } => {
                    self.shared
                        .push((entry.place, entry.slot, rival.place, rival.slot))
                }
                _ => {}
            }
        }
    }

    /// A FAT12 or FAT16 boot sector and root region for the tests below: the
    /// geometry of `fat1216_sector`, at LBA 0. Returns the boot sector, its
    /// extent and the byte offset of the root region and of cluster 2.
    fn fat1216_volume(fat16: bool) -> (FatBootSector, VolumeExtent, u64, u64) {
        use crate::fat::tests::fat1216_sector;
        use crate::fat32::parse_boot_sector;

        // Reserved sectors, two FATs and 32 sectors of root, worked out by
        // hand: FAT16 has 1 + 2 * 40 = 81 and FAT12 has 4 + 2 * 12 = 28 before
        // the root, which holds 512 entries in 32 sectors.
        let (total, root_sector) = if fat16 {
            (40_000u32, 81u64)
        } else {
            (14_336, 28)
        };
        let extent = VolumeExtent {
            start_lba: 0,
            sector_count: u64::from(total),
        };
        let boot = parse_boot_sector(&fat1216_sector(fat16), extent)
            .expect("the synthetic boot sector is valid");
        (boot, extent, root_sector * 512, (root_sector + 32) * 512)
    }

    /// `ADR-0028` stage 3. A FAT12 or FAT16 volume's deleted entries are
    /// assessed as FAT32's are: an entry whose fields locate no content gets
    /// its `no content` event and count, one that implies a free run is
    /// recoverable. Built here as the FAT32 tests above build theirs: a root
    /// region of four deleted entries and a FAT of zeros.
    #[test]
    fn a_fat1216_deleted_file_is_assessed_as_a_fat32_one_is() {
        for fat16 in [true, false] {
            let (boot, extent, root_at, _) = fat1216_volume(fat16);
            let mut image = MemoryImage::new(IMAGE_BYTES);
            let root = [
                // A deleted file of size zero.
                slot(b"\xE5ERO    TXT", ARCHIVE, 3, 0),
                // A deleted file whose first cluster is reserved.
                slot(b"\xE5ESV    TXT", ARCHIVE, 1, 512),
                // A deleted file that implies a free run.
                deleted(5),
                // A deleted file whose run leaves the volume.
                slot(b"\xE5UTR    TXT", ARCHIVE, 0xF000, 512),
            ];
            for (i, e) in root.iter().enumerate() {
                image.write(root_at + (i * 32) as u64, e);
            }
            let mut counts = RunCounts::default();
            let mut listed = Listed::default();

            report_root_directory(
                &mut image,
                &boot,
                extent,
                1,
                reporting(),
                &mut counts,
                &mut listed,
            );

            let reasons: Vec<(Place, usize)> =
                listed.ineligible.iter().map(|(p, s, _)| (*p, *s)).collect();
            assert_eq!(
                reasons,
                [(Place::Root, 0), (Place::Root, 1), (Place::Root, 3)],
                "fat16: {fat16}"
            );
            assert!(matches!(listed.ineligible[0].2, Ineligible::EmptyFile));
            assert!(matches!(
                listed.ineligible[1].2,
                Ineligible::ReservedFirstCluster { cluster: 1 }
            ));
            assert!(matches!(
                listed.ineligible[2].2,
                Ineligible::RunOutOfRange { .. }
            ));
            assert_eq!(counts.empty(), 1, "fat16: {fat16}");
            assert_eq!(counts.reserved_cluster(), 1, "fat16: {fat16}");
            assert_eq!(counts.run_out_of_range(), 1, "fat16: {fat16}");

            // The entry that implies a free run is recoverable, and counted;
            // nothing is a gap.
            assert_eq!(listed.recoverable, [(Place::Root, 2)], "fat16: {fat16}");
            assert_eq!(counts.free_runs(), 1, "fat16: {fat16}");
            assert_eq!(counts.gaps(), 0, "fat16: {fat16}");
            assert_eq!(counts.coverage(), Coverage::Complete, "fat16: {fat16}");
        }
    }

    /// `ADR-0028` Decision G. A deleted FAT12 or FAT16 entry whose
    /// `DIR_FstClusHI` is not zero is refused, naming the field, and is not a
    /// gap; it collects no claim, so the entry beside it whose low word names
    /// the same cluster is not shared with it. A live file of an orphaned
    /// listing with a high word is refused alike.
    #[test]
    fn a_fat1216_deleted_entry_with_a_high_word_is_refused_and_claims_nothing() {
        for fat16 in [true, false] {
            let (boot, extent, root_at, data_at) = fat1216_volume(fat16);
            let mut image = MemoryImage::new(IMAGE_BYTES);
            let root = [
                // First cluster 5 in the low word, 1 in the high word.
                slot(b"\xE5IGH    TXT", ARCHIVE, 0x0001_0005, 512),
                // The same low word, a zero high word: a plain deleted file.
                deleted(5),
            ];
            for (i, e) in root.iter().enumerate() {
                image.write(root_at + (i * 32) as u64, e);
            }
            // A directory nothing names, at cluster 20, holding a live file
            // with a high word: lost as a deleted one is.
            let dir_at = data_at + 18 * 4 * 512;
            for (i, e) in [
                slot(b".          ", DIRECTORY, 20, 0),
                slot(b"..         ", DIRECTORY, 0, 0),
                slot(b"LIVE    TXT", ARCHIVE, 0x0002_0009, 512),
            ]
            .iter()
            .enumerate()
            {
                image.write(dir_at + (i * 32) as u64, e);
            }
            let mut counts = RunCounts::default();
            let mut listed = Listed::default();

            report_root_directory(
                &mut image,
                &boot,
                extent,
                1,
                reporting(),
                &mut counts,
                &mut listed,
            );

            let high: Vec<(Place, usize, u16)> = listed
                .ineligible
                .iter()
                .filter_map(|(p, s, r)| match r {
                    Ineligible::HighWordNotZero { high } => Some((*p, *s, *high)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                high,
                [(Place::Root, 0, 1), (Place::Cluster(20), 2, 2)],
                "fat16: {fat16}"
            );
            assert_eq!(counts.high_word_not_zero(), 2, "fat16: {fat16}");
            assert!(
                listed.shared.is_empty(),
                "fat16: {fat16}: {:?}",
                listed.shared
            );
            assert_eq!(listed.recoverable, [(Place::Root, 1)], "fat16: {fat16}");
            assert_eq!(counts.gaps(), 0, "not a gap, fat16: {fat16}");
        }
    }

    /// `ADR-0028` Decision H. A root-region entry is an owner of a claim like
    /// any other: two deleted root entries naming one cluster are both
    /// refused, each naming the other as `Place::Root`.
    #[test]
    fn two_fat1216_root_entries_that_share_a_cluster_are_both_refused() {
        for fat16 in [true, false] {
            let (boot, extent, root_at, _) = fat1216_volume(fat16);
            let mut image = MemoryImage::new(IMAGE_BYTES);
            image.write(root_at, &deleted(10));
            image.write(root_at + 5 * 32, &deleted(10));
            let mut counts = RunCounts::default();
            let mut listed = Listed::default();

            report_root_directory(
                &mut image,
                &boot,
                extent,
                1,
                reporting(),
                &mut counts,
                &mut listed,
            );

            assert_eq!(
                listed.shared,
                [
                    (Place::Root, 0, Place::Root, 5),
                    (Place::Root, 5, Place::Root, 0)
                ],
                "fat16: {fat16}"
            );
            assert!(listed.recoverable.is_empty(), "fat16: {fat16}");
            assert_eq!(counts.refused(), 2, "fat16: {fat16}");
        }
    }

    /// Decision A: an entry past the terminator is a claim like any other.
    #[test]
    fn an_entry_in_the_residue_claims_its_run() {
        let mut image = volume(&[(0, deleted(10)), (5, deleted(10))]);

        let (counts, decided) = walk(&mut image);

        assert_eq!(decided.shared, [((2, 0), (2, 5)), ((2, 5), (2, 0))]);
        assert!(decided.recoverable.is_empty());
        assert_eq!(counts.refused(), 2);
        assert_eq!(counts.free_runs(), 0);
    }

    /// Decision A: a file of a listing nothing names is a claim, though it is
    /// live there, and the deleted entry it shares a cluster with is refused
    /// beside it.
    #[test]
    fn a_file_of_an_orphaned_listing_claims_its_run() {
        let mut image = volume(&[(0, deleted(10))]);
        write_directory(
            &mut image,
            20,
            &[
                (0, slot(b".          ", DIRECTORY, 20, 0)),
                (1, slot(b"..         ", DIRECTORY, 0, 0)),
                (2, slot(b"LIVE    TXT", ARCHIVE, 10, 512)),
            ],
        );

        let (counts, decided) = walk(&mut image);

        assert_eq!(decided.shared, [((2, 0), (20, 2)), ((20, 2), (2, 0))]);
        assert!(decided.recoverable.is_empty());
        assert_eq!(counts.refused(), 2);
    }

    /// Decision A: a live file of a walked listing is not a claim. The FAT
    /// already marks its clusters, and here (where it is built free) the
    /// deleted entry beside it is not refused for sharing them.
    #[test]
    fn a_live_file_of_a_walked_listing_is_not_a_claim() {
        let mut image = volume(&[
            (0, slot(b"LIVE    TXT", ARCHIVE, 10, 512)),
            (1, deleted(10)),
        ]);

        let (counts, decided) = walk(&mut image);

        assert!(decided.shared.is_empty());
        assert_eq!(decided.recoverable, [(2, 1)]);
        assert_eq!(counts.refused(), 0);
    }

    /// An evidence double that counts the reads made of it.
    struct Counting {
        image: MemoryImage,
        reads: usize,
    }

    impl EvidenceReader for Counting {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
            self.reads += 1;
            self.image.read_exact_at(offset, buf)
        }
    }

    /// A sink that has stopped before the volume is reached.
    struct Stopped;

    impl Sink for Stopped {
        fn record(&mut self, _event: Event<'_>) {}

        fn stopped(&self) -> bool {
            true
        }
    }

    /// Decision E: the first walk ends where the second does. Searching every
    /// data cluster of the volume for orphaned directories reads once per
    /// cluster, and a stopped sink must spare both passes that.
    #[test]
    fn a_stopped_sink_ends_both_walks_at_once() {
        let mut evidence = Counting {
            image: volume(&[(0, deleted(10))]),
            reads: 0,
        };

        report_root_directory(
            &mut evidence,
            &boot(),
            extent(),
            1,
            reporting(),
            &mut RunCounts::default(),
            &mut Stopped,
        );

        assert!(
            evidence.reads < 10,
            "{} reads: a walk went on after the sink stopped",
            evidence.reads
        );
    }

    /// Decision E: a run nothing else shares is decided as it always was,
    /// and the first walk leaves no trace in the counts.
    #[test]
    fn runs_that_share_nothing_are_decided_as_before() {
        let mut image = volume(&[(0, deleted(10)), (1, deleted(11))]);

        let (counts, decided) = walk(&mut image);

        assert!(decided.shared.is_empty());
        assert_eq!(decided.recoverable, [(2, 0), (2, 1)]);
        assert_eq!(counts.free_runs(), 2);
        assert_eq!(counts.refused(), 0);
        assert_eq!(counts.volumes_analysed(), 1);
    }

    /// The FAT32 volume of a generated fixture, found from its MBR: the
    /// first partition entry's start LBA (offset 454) and length (458).
    fn fixture_volume(name: &str) -> (crate::EvidenceFile, FatBootSector, VolumeExtent) {
        let mut evidence = crate::EvidenceFile::open(format!("fixtures/partition/{name}"))
            .expect("opening the fixture; run ./scripts/generate-fixtures.sh first");
        let mut mbr = [0u8; 512];
        evidence
            .read_exact_at(0, &mut mbr)
            .expect("reading the MBR");
        let extent = VolumeExtent {
            start_lba: u64::from(u32::from_le_bytes(
                mbr[454..458].try_into().expect("four bytes"),
            )),
            sector_count: u64::from(u32::from_le_bytes(
                mbr[458..462].try_into().expect("four bytes"),
            )),
        };
        let mut vbr = [0u8; VBR_SIZE];
        evidence
            .read_exact_at(extent.start_lba * 512, &mut vbr)
            .expect("reading the boot sector");
        let boot = parse_boot_sector(&vbr, extent).expect("the fixture's boot sector is valid");
        (evidence, boot, extent)
    }

    fn walk_fixture(name: &str, max_claims: usize) -> (RunCounts, Decided) {
        let (mut evidence, boot, extent) = fixture_volume(name);
        let mut counts = RunCounts::default();
        let mut decided = Decided::default();
        report_root_directory_within(
            &mut evidence,
            &boot,
            extent,
            1,
            reporting(),
            max_claims,
            &mut counts,
            &mut decided,
        );
        (counts, decided)
    }

    /// `ADR-0026`. With the bound at one, `fat32-fragmented-deleted.img`'s
    /// five free runs (slots 2 to 6) are all refused undecided, each counted
    /// as a refusal and as a gap, and coverage is incomplete.
    #[test]
    fn a_volume_past_the_claims_bound_has_every_free_run_refused_undecided() {
        let (counts, decided) = walk_fixture("fat32-fragmented-deleted.img", 1);

        assert_eq!(decided.undecided, [(2, 2), (2, 3), (2, 4), (2, 5), (2, 6)]);
        assert!(decided.shared.is_empty());
        assert!(decided.recoverable.is_empty());
        assert_eq!(counts.refused(), 5);
        assert_eq!(counts.not_decided(), 5);
        assert_eq!(counts.free_runs(), 0);
        assert_eq!(counts.coverage(), Coverage::Incomplete);
    }

    /// The bound is the number of claims held: five claims fit in five, and
    /// the volume is decided as always; one fewer and it is not.
    #[test]
    fn the_bound_is_the_number_of_claims_held() {
        let (counts, decided) = walk_fixture("fat32-fragmented-deleted.img", 5);
        assert!(decided.undecided.is_empty());
        assert_eq!(decided.shared.len(), 3);
        assert_eq!(counts.coverage(), Coverage::Complete);

        let (counts, decided) = walk_fixture("fat32-fragmented-deleted.img", 4);
        assert_eq!(decided.undecided.len(), 5);
        assert_eq!(counts.coverage(), Coverage::Incomplete);
    }

    /// At the bound a run uses (`MAX_CLAIMS`) nothing changes on this
    /// fixture: three refused for sharing, two free, no gap.
    #[test]
    fn at_the_default_bound_nothing_is_undecided() {
        let (mut evidence, boot, extent) = fixture_volume("fat32-fragmented-deleted.img");
        let mut counts = RunCounts::default();
        let mut decided = Decided::default();
        report_root_directory(
            &mut evidence,
            &boot,
            extent,
            1,
            reporting(),
            &mut counts,
            &mut decided,
        );

        assert!(decided.undecided.is_empty());
        assert_eq!(decided.shared.len(), 3);
        assert_eq!(decided.recoverable, [(2, 5), (2, 6)]);
        assert_eq!(counts.refused(), 3);
        assert_eq!(counts.not_decided(), 0);
        assert_eq!(counts.coverage(), Coverage::Complete);
    }

    /// Only a run the FAT shows free is refused undecided: one it shows
    /// broken is refused for that, as it always was.
    #[test]
    fn a_broken_run_is_still_refused_for_the_fat_past_the_bound() {
        let (counts, decided) = walk_fixture("fat32-fragmented-live-gap.img", 1);

        // c2 s2 reaches cluster 5, which a live file holds; s4 and s6 read free.
        assert_eq!(decided.undecided, [(2, 4), (2, 6)]);
        assert_eq!(counts.refused(), 3);
        assert_eq!(counts.not_decided(), 2);
    }

    #[test]
    fn a_free_run_not_decided_is_a_gap() {
        let counts = RunCounts {
            volumes_analysed: 1,
            not_decided: 1,
            ..RunCounts::default()
        };

        assert_eq!(counts.coverage(), Coverage::Incomplete);
    }

    /// What `run` said about a disk, as lines: only the partition table's
    /// events and the anomalies, so a test reads as a transcript.
    struct Heard(Vec<String>);

    impl Sink for Heard {
        fn record(&mut self, event: Event<'_>) {
            match event {
                Event::GptPartitionListed(e) => {
                    self.0
                        .push(format!("listed {} {}", e.start_lba, e.sector_count()))
                }
                Event::PartitionIdentified { partition, .. } => {
                    self.0.push(format!("identified {partition}"))
                }
                Event::ExFatBootRegion(boot) => {
                    self.0.push("exfat boot region".to_string());
                    for o in &boot.observations {
                        // The only observation there is.
                        let crate::exfat_boot::ExFatObservation::VolumeShorterThanPartition {
                            partition_bytes,
                            ..
                        } = o;
                        self.0.push(format!("extent bytes {partition_bytes}"));
                    }
                }
                Event::NtfsBootSector(_) => self.0.push("ntfs boot sector".to_string()),
                Event::NtfsBootRejected(e) => self.0.push(format!("ntfs rejected: {e}")),
                Event::NtfsMft(_) => self.0.push("ntfs mft".to_string()),
                Event::NtfsMftRefused(e) => self.0.push(format!("ntfs mft refused: {e}")),
                Event::NtfsEntry(_) => self.0.push("ntfs entry".to_string()),
                Event::NtfsListed(_) => self.0.push("ntfs listed".to_string()),
                Event::Anomalies(anomalies) => self
                    .0
                    .extend(anomalies.iter().map(|a| format!("anomaly {a}"))),
                _ => {}
            }
        }
    }

    const PAST_TWO_TEBIBYTES: u64 = 10_737_418_240; // 2.5 TiB in sectors

    /// A GPT disk of 2.5 TiB that holds only what a test writes: a protective
    /// MBR, both headers with one basic-data entry at `start`, `count`
    /// sectors long, and `volume` at its first sector. No file that size.
    fn gpt_disk_past_two_tebibytes(start: u64, count: u64, volume: &[u8]) -> MemoryImage {
        use crate::gpt::{BASIC_DATA, crc32};

        let sectors = PAST_TWO_TEBIBYTES;
        let mut image = MemoryImage::new(sectors * 512);
        let mut mbr = [0u8; 512];
        mbr[446 + 4] = 0xEE;
        mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        mbr[446 + 12..446 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        mbr[510..].copy_from_slice(&[0x55, 0xAA]);
        image.write(0, &mbr);

        let mut array = vec![0u8; 128 * 128];
        array[..16].copy_from_slice(&BASIC_DATA);
        array[16] = 0x11;
        array[32..40].copy_from_slice(&start.to_le_bytes());
        array[40..48].copy_from_slice(&(start + count - 1).to_le_bytes());
        for (lba, alternate, array_lba) in [(1, sectors - 1, 2), (sectors - 1, 1, sectors - 33)] {
            let mut header = [0u8; 512];
            header[..8].copy_from_slice(b"EFI PART");
            header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            header[12..16].copy_from_slice(&92u32.to_le_bytes());
            header[24..32].copy_from_slice(&lba.to_le_bytes());
            header[32..40].copy_from_slice(&alternate.to_le_bytes());
            header[40..48].copy_from_slice(&34u64.to_le_bytes());
            header[48..56].copy_from_slice(&(sectors - 34).to_le_bytes());
            header[56..72].copy_from_slice(&[0x5A; 16]);
            header[72..80].copy_from_slice(&array_lba.to_le_bytes());
            header[80..84].copy_from_slice(&128u32.to_le_bytes());
            header[84..88].copy_from_slice(&128u32.to_le_bytes());
            header[88..92].copy_from_slice(&crc32(&array).to_le_bytes());
            let crc = crc32(&header[..92]);
            header[16..20].copy_from_slice(&crc.to_le_bytes());
            image.write(lba * 512, &header);
            image.write(array_lba * 512, &array);
        }
        image.write(start * 512, volume);
        image
    }

    /// A GPT partition that starts and ends past 2 TiB is listed and its
    /// volume is analysed; the analysis once left it out and reported it.
    #[test]
    fn a_gpt_partition_past_two_tebibytes_is_analysed() {
        let start = (1u64 << 32) + 8192;
        let mut image =
            gpt_disk_past_two_tebibytes(start, 30_592, &crate::exfat_boot::tests::valid());
        let mut heard = Heard(Vec::new());

        let counts = run(
            &mut image,
            PAST_TWO_TEBIBYTES * 512,
            reporting(),
            &mut heard,
        );

        assert!(
            heard.0.contains(&format!("listed {start} 30592")),
            "{:?}",
            heard.0
        );
        assert!(
            heard.0.contains(&"identified 1".to_string()),
            "{:?}",
            heard.0
        );
        // Its boot region was read where the table says it is.
        assert!(
            heard.0.contains(&"exfat boot region".to_string()),
            "{:?}",
            heard.0
        );
        assert!(
            !heard
                .0
                .iter()
                .any(|l| l.contains("beyond what the analysis counts")),
            "{:?}",
            heard.0
        );
        assert_eq!(counts.partitions_anomalous(), 0);
        assert_eq!(counts.partition_unread(), 0);
    }

    /// The same partition, 2 TiB in length: it starts low and ends past 2 TiB.
    #[test]
    fn a_gpt_partition_longer_than_two_tebibytes_is_analysed() {
        let count = (1u64 << 32) + 30_592;
        let mut image =
            gpt_disk_past_two_tebibytes(2048, count, &crate::exfat_boot::tests::valid());
        let mut heard = Heard(Vec::new());

        let counts = run(
            &mut image,
            PAST_TWO_TEBIBYTES * 512,
            reporting(),
            &mut heard,
        );

        assert!(
            heard.0.contains(&format!("listed 2048 {count}")),
            "{:?}",
            heard.0
        );
        // The volume is compared with the whole extent, not a truncation of it.
        assert!(
            heard.0.contains(&format!("extent bytes {}", count * 512)),
            "{:?}",
            heard.0
        );
        assert!(
            heard.0.contains(&"identified 1".to_string()),
            "{:?}",
            heard.0
        );
        assert_eq!(counts.partitions_anomalous(), 0);
    }

    /// A volume at sector 0 of an image past 2 TiB is given the whole image
    /// as its extent, and its own length past 2 TiB is no longer refused.
    #[test]
    fn a_bare_volume_in_an_image_past_two_tebibytes_has_the_whole_image_as_its_extent() {
        assert_eq!(
            whole_image_extent(PAST_TWO_TEBIBYTES),
            VolumeExtent {
                start_lba: 0,
                sector_count: PAST_TWO_TEBIBYTES
            }
        );
    }

    /// An NTFS volume's boot sector and `$MFT` are read and the volume stays
    /// a gap: the run is never complete, and no volume is counted as
    /// analysed.
    #[test]
    fn an_ntfs_volume_is_reported_and_stays_a_gap() {
        let mut image = crate::ntfs_mft::tests::volume(4);
        image.write(61 * 512, &crate::ntfs_boot::tests::sector());
        let mut counts = RunCounts::default();
        let mut heard = Heard(Vec::new());

        report_partition(
            &mut image,
            1,
            VolumeExtent {
                start_lba: 61,
                sector_count: 586_881,
            },
            Some(0x07),
            false,
            586_942,
            reporting(),
            &mut counts,
            &mut heard,
        );

        // The one line is record 5, which this `$MFT` does not hold.
        assert_eq!(
            heard.0,
            [
                "identified 1",
                "ntfs boot sector",
                "ntfs mft",
                "ntfs entry",
                "ntfs listed"
            ]
        );
        assert_eq!(counts.unsupported(), 0);
        assert_eq!(counts.boot_rejected(), 0);
        assert_eq!(counts.ntfs_mft_refused(), 0);
        assert_eq!(counts.volumes_analysed(), 1);
        assert_eq!(counts.ntfs_records_not_listed(), 1);
        assert_eq!(counts.ntfs_reused_records(), 1);
        assert_eq!(counts.ntfs_not_assessed(), 0);
        assert_eq!(counts.coverage(), Coverage::Incomplete);
    }

    /// An NTFS volume whose records are all in use may still have lost files:
    /// their records were used again.
    #[test]
    fn a_volume_with_no_record_out_of_use_is_still_incomplete() {
        use crate::ntfs_record::tests::record;
        use crate::ntfs_record::{FLAG_DIRECTORY, FLAG_IN_USE};

        let mut mft = crate::ntfs_mft::tests::mft_record(crate::ntfs_mft::tests::data(2, 8));
        for number in 1..8 {
            let directory = if number == 5 { FLAG_DIRECTORY } else { 0 };
            mft.extend(record(1024, FLAG_IN_USE | directory, &[]));
        }
        let mut image = crate::ntfs_mft::tests::image(&[(4, &mft)]);
        image.write(61 * 512, &crate::ntfs_boot::tests::sector());

        let (counts, _) = ntfs_partition(&mut image);

        assert_eq!(counts.ntfs_records_not_listed(), 0);
        assert_eq!(counts.gaps(), 1);
        assert_eq!(counts.coverage(), Coverage::Incomplete);
    }

    fn ntfs_partition(image: &mut MemoryImage) -> (RunCounts, Heard) {
        let mut counts = RunCounts::default();
        let mut heard = Heard(Vec::new());
        report_partition(
            image,
            1,
            VolumeExtent {
                start_lba: 61,
                sector_count: 586_881,
            },
            Some(0x07),
            false,
            586_942,
            reporting(),
            &mut counts,
            &mut heard,
        );
        (counts, heard)
    }

    /// A valid boot sector over an `$MFT` that is refused is a damaged
    /// structure: counted as such, instead of as unsupported.
    #[test]
    fn an_ntfs_volume_whose_mft_is_refused_is_counted_as_refused_not_unsupported() {
        let mut image = MemoryImage::new((61 + 586_881) * 512);
        image.write(61 * 512, &crate::ntfs_boot::tests::sector());
        let (counts, heard) = ntfs_partition(&mut image);

        assert_eq!(heard.0.len(), 3, "{:?}", heard.0);
        assert!(heard.0[2].starts_with("ntfs mft refused: $MFT record 0"));
        assert_eq!(counts.ntfs_mft_refused(), 1);
        assert_eq!(counts.unsupported(), 0);
        assert_eq!(counts.boot_rejected(), 0);
        assert_eq!(counts.partition_unread(), 0);
        assert_eq!(counts.coverage(), Coverage::NothingAnalysed);
    }

    /// An `$MFT` the evidence cannot supply is the evidence failing, not a
    /// finding about the volume.
    #[test]
    fn an_ntfs_volume_whose_mft_cannot_be_read_is_a_partition_unread() {
        // The image ends after the boot sector.
        let mut image = MemoryImage::new((61 + 1) * 512);
        image.write(61 * 512, &crate::ntfs_boot::tests::sector());
        let (counts, heard) = ntfs_partition(&mut image);

        assert_eq!(heard.0, ["identified 1", "ntfs boot sector"]);
        assert_eq!(counts.partition_unread(), 1);
        assert_eq!(counts.ntfs_mft_refused(), 0);
        assert_eq!(counts.unsupported(), 0);
    }

    /// A refused NTFS boot sector is counted as rejected, not as unsupported.
    #[test]
    fn an_ntfs_volume_whose_boot_sector_is_refused_is_counted_as_rejected() {
        let mut image = MemoryImage::new((61 + 586_881) * 512);
        image.write(61 * 512, &crate::ntfs_boot::tests::sector());
        let mut counts = RunCounts::default();
        let mut heard = Heard(Vec::new());

        report_partition(
            &mut image,
            1,
            VolumeExtent {
                start_lba: 61,
                sector_count: 1000,
            },
            None,
            false,
            586_942,
            reporting(),
            &mut counts,
            &mut heard,
        );

        assert_eq!(heard.0.len(), 2, "{:?}", heard.0);
        assert!(heard.0[1].starts_with("ntfs rejected: volume declares"));
        assert_eq!(counts.boot_rejected(), 1);
        assert_eq!(counts.unsupported(), 0);
        assert_eq!(counts.coverage(), Coverage::NothingAnalysed);
    }

    /// A volume with no partition table reaches the same arm through the
    /// whole-image path.
    #[test]
    fn an_ntfs_volume_with_no_partition_table_is_reported() {
        let sector = crate::ntfs_boot::tests::sector();
        let mut image = MemoryImage::new(586_881 * 512);
        let mft = crate::ntfs_mft::tests::mft_record(crate::ntfs_mft::tests::data(1, 4));
        image.write(4 * 4096, &mft);
        let mut counts = RunCounts::default();
        let mut heard = Heard(Vec::new());

        report_whole_image(
            &mut image,
            &sector,
            586_881,
            reporting(),
            &mut counts,
            &mut heard,
        );

        assert_eq!(
            heard.0,
            ["ntfs boot sector", "ntfs mft", "ntfs entry", "ntfs listed"]
        );
        assert_eq!(counts.unsupported(), 0);
        assert_eq!(counts.volumes_analysed(), 1);
    }

    /// The extent's fields are public: a start no offset can name makes the
    /// first read fail, and the partition is reported unread, never read
    /// from a wrapped offset.
    #[test]
    fn an_extent_no_offset_can_name_is_a_partition_unread() {
        let mut image = MemoryImage::new(1 << 20);
        let mut counts = RunCounts::default();
        let mut heard = Heard(Vec::new());
        let extent = VolumeExtent {
            // 2^55 sectors of 512 bytes wrap to 0 bytes; one more to sector 1.
            start_lba: (1 << 55) + 1,
            sector_count: 1,
        };

        report_partition(
            &mut image,
            1,
            extent,
            None,
            false,
            586_942,
            reporting(),
            &mut counts,
            &mut heard,
        );

        assert_eq!(counts.partition_unread(), 1);
        assert_eq!(counts.volumes_analysed(), 0);
    }
}
