//! FAT12, FAT16 and FAT32 boot sector parsing and validation against the
//! volume's extent.
//!
//! The module keeps the name it had when it parsed FAT32 alone
//! (`ADR-0028`, stage 2). It now parses the boot sector of all three types
//! into [`FatBootSector`].
//!
//! # What this adds over identification
//!
//! [`crate::filesystem::identify`] receives one sector. It can establish that
//! a BIOS parameter block is internally consistent, but it cannot establish
//! that the volume fits the space it occupies, because it does not know where
//! that space begins or how large it is.
//!
//! This module receives the extent as well. A volume declaring 200,000
//! sectors inside a 129,024-sector partition is contradictory in a way a
//! single sector cannot reveal.
//!
//! # Fields that differ by type
//!
//! `fat.rs` reads the fields common to FAT12, FAT16 and FAT32, because those
//! are what variant determination needs. The fields read here that exist
//! only on FAT32 (`BPB_ExtFlags`, `BPB_FSInfo`, `BPB_BkBootSec`, the root
//! cluster) are meaningless on the other two, which instead have a fixed root
//! region and a boot signature, serial number and label at other offsets.
//! The FAT32-only fields are held in [`Fat32Only`], present for a FAT32
//! volume and absent otherwise, so no value is invented for a field a
//! volume does not have.

use std::fmt;

use crate::fat::{FIRST_DATA_CLUSTER, FatGeometry, OFF_FAT_SIZE_16};
use crate::fat_directory::FatWidth;
use crate::filesystem::{
    Filesystem, Identification, VBR_SIZE, VolumeExtent, identify, le_u16, le_u32, printable_ascii,
};

pub(crate) const OFF_HIDDEN_SECTORS: usize = 0x1C;
/// FAT12 and FAT16 `BS_BootSig`, `BS_VolID` and `BS_VolLab`. The specification
/// puts them at 0x26, 0x27 and 0x2B; the offsets were confirmed on the
/// fixtures `fat12-deleted.img` and `fat16-deleted.img`, whose boot sectors
/// `mkfs.vfat` wrote.
pub(crate) const OFF_BOOT_SIGNATURE_16: usize = 0x26;
pub(crate) const OFF_VOLUME_ID_16: usize = 0x27;
pub(crate) const OFF_VOLUME_LABEL_16: usize = 0x2B;
pub(crate) const OFF_EXT_FLAGS: usize = 0x28;
pub(crate) const OFF_FS_VERSION: usize = 0x2A;
pub(crate) const OFF_ROOT_CLUSTER: usize = 0x2C;
pub(crate) const OFF_FS_INFO_SECTOR: usize = 0x30;
pub(crate) const OFF_BACKUP_BOOT_SECTOR: usize = 0x32;
pub(crate) const OFF_BOOT_SIGNATURE: usize = 0x42;
pub(crate) const OFF_VOLUME_ID: usize = 0x43;
pub(crate) const OFF_VOLUME_LABEL: usize = 0x47;

/// Value of `BS_BootSig` indicating the volume ID and label fields are
/// present. Any other value means those fields carry no meaning.
const BOOT_SIGNATURE_PRESENT: u8 = 0x29;

/// `BPB_FSInfo` and `BPB_BkBootSec` value meaning "not present".
const NO_SECTOR: u16 = 0xFFFF;

/// Bit 7 of `BPB_ExtFlags`. Set means one FAT is active and the others are
/// not maintained. Clear means all FATs are mirrored.
const EXT_FLAGS_MIRRORING_DISABLED: u16 = 0x0080;

/// Bits 0-3 of `BPB_ExtFlags`, the zero-based index of the active FAT.
const EXT_FLAGS_ACTIVE_FAT: u16 = 0x000F;

/// A reason a volume boot record is not a usable FAT boot sector.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FatBootError {
    /// The sector does not describe a FAT12, FAT16 or FAT32 volume.
    NotFat { identified: Option<Filesystem> },
    /// Sector size is valid per the specification but not supported here.
    ///
    /// Partition offsets are computed in 512-byte sectors. Mixing those with
    /// intra-volume offsets in another unit would produce offsets that are
    /// wrong without being detectably wrong.
    UnsupportedSectorSize { bytes: u16 },
    /// A field the specification requires to hold a particular value does
    /// not hold it. `filesystem` is the volume's own type, so the report
    /// says which kind of boot sector was refused.
    InvalidField {
        filesystem: Filesystem,
        field: &'static str,
        value: u64,
    },
    /// The volume declares more sectors than its extent contains.
    VolumeExceedsExtent {
        declared_sectors: u32,
        extent_sectors: u64,
    },
    /// The root directory cluster is outside the data region.
    InvalidRootCluster { cluster: u32, cluster_count: u32 },
    /// The file allocation table is too small to hold an entry for every
    /// cluster the volume declares.
    FatTooSmall { fat_bytes: u64, required_bytes: u64 },
}

impl fmt::Display for FatBootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FatBootError::NotFat {
                identified: Some(fs),
            } => write!(f, "volume is {fs}, not FAT"),
            FatBootError::NotFat { identified: None } => {
                f.write_str("volume could not be identified as any filesystem")
            }
            FatBootError::UnsupportedSectorSize { bytes } => {
                write!(f, "sector size {bytes} is not supported, only 512 bytes is")
            }
            // `{filesystem}` prints FAT32 for a FAT32 volume, so the text a
            // FAT32 refusal had before FAT12 and FAT16 were read is as it was.
            FatBootError::InvalidField {
                filesystem,
                field,
                value,
            } => {
                write!(f, "invalid {filesystem} field {field}: {value}")
            }
            FatBootError::VolumeExceedsExtent {
                declared_sectors,
                extent_sectors,
            } => write!(
                f,
                "volume declares {declared_sectors} sectors but its extent holds {extent_sectors}"
            ),
            FatBootError::InvalidRootCluster {
                cluster,
                cluster_count,
            } => write!(
                f,
                "root directory cluster {cluster} is outside the {cluster_count} data clusters"
            ),
            FatBootError::FatTooSmall {
                fat_bytes,
                required_bytes,
            } => write!(
                f,
                "file allocation table is {fat_bytes} bytes, {required_bytes} required"
            ),
        }
    }
}

/// Something worth reporting that does not prevent the boot sector being
/// used.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FatObservation {
    /// `BPB_HiddSec` disagrees with where the volume actually begins.
    ///
    /// The volume records its own starting sector. Disagreement is evidence
    /// the image was carved, the partition table was rebuilt, or the volume
    /// was copied from a different layout. A declared zero is exempt: it
    /// means the field was never recorded, which is what mkfs.vfat writes
    /// for a volume formatted at an offset.
    HiddenSectorsDisagree { declared: u32, actual: u64 },
    /// The volume occupies less than its extent provides.
    ///
    /// Normal after a partition is enlarged or a smaller volume is written
    /// into an existing partition. The trailing sectors are outside the
    /// filesystem.
    VolumeSmallerThanExtent {
        declared_sectors: u32,
        extent_sectors: u64,
    },
    /// Only one FAT is maintained; the others are stale.
    ///
    /// Any later read of allocation data must use the active FAT. Reading
    /// FAT 0 by default would return unmaintained data. FAT32 only: FAT12
    /// and FAT16 have no such field (`ADR-0028` Decision D).
    FatMirroringDisabled { active_fat: u8 },
}

impl fmt::Display for FatObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FatObservation::HiddenSectorsDisagree { declared, actual } => write!(
                f,
                "volume records its start as sector {declared}, but it begins at {actual}"
            ),
            FatObservation::VolumeSmallerThanExtent {
                declared_sectors,
                extent_sectors,
            } => write!(
                f,
                "volume occupies {declared_sectors} of the {extent_sectors} sectors available"
            ),
            FatObservation::FatMirroringDisabled { active_fat } => write!(
                f,
                "FAT mirroring is disabled, only FAT {active_fat} is maintained"
            ),
        }
    }
}

/// Where a volume's root directory is.
///
/// FAT32 stores it as an ordinary cluster chain. FAT12 and FAT16 keep it in
/// a fixed region after the last FAT, with no chain (`ADR-0028` Decision E).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RootLocation {
    /// FAT32: the first cluster of the root directory's chain.
    Chain { cluster: u32 },
    /// FAT12 and FAT16: `sectors` sectors starting at `first_sector`,
    /// relative to the volume, holding `entries` 32-byte entries. The last
    /// sector may hold more room than `entries` uses; the bytes past
    /// `entries` are not entries.
    Region {
        first_sector: u32,
        sectors: u32,
        entries: u16,
    },
}

/// The boot sector fields only a FAT32 volume has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fat32Only {
    /// Raw `BPB_ExtFlags`. Interpreted by [`FatBootSector::active_fat`].
    pub ext_flags: u16,
    /// Sector of the FSInfo structure, relative to the volume start.
    ///
    /// Located and bounds-checked. Its contents are not read: the free
    /// cluster count it caches is advisory and frequently stale. The raw
    /// field: `0xFFFF` means the volume declares no FSInfo structure.
    pub fs_info_sector: u16,
    /// Sector of the backup boot record, relative to the volume start.
    ///
    /// Located and bounds-checked. Not read, and not compared against this
    /// sector. Preferring a backup over a damaged primary is a recovery
    /// decision, not a parsing one. The raw field: `0` and `0xFFFF` both mean
    /// the volume declares no backup, and `mkfs.fat` writes `0` when the
    /// reserved area is small.
    pub backup_boot_sector: u16,
}

/// A validated FAT12, FAT16 or FAT32 boot sector.
///
/// Every field is as declared in the volume, and has been checked against
/// the specification and against the volume's extent. Reaching this type
/// does not establish that the data the fields point at is intact.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FatBootSector {
    /// Geometry shared with the other FAT variants.
    pub geometry: FatGeometry,
    /// Sectors preceding the volume, as the volume records them.
    pub hidden_sectors: u32,
    /// The width of this volume's FAT entries, decided by its cluster count
    /// (`ADR-0028` Decision A).
    pub width: FatWidth,
    /// Where the root directory is.
    pub root: RootLocation,
    /// The fields a FAT32 volume alone has; `None` for FAT12 and FAT16.
    pub fat32: Option<Fat32Only>,
    /// Volume serial number, if `BS_BootSig` marks it present.
    pub volume_id: Option<u32>,
    /// Volume label, if present and printable.
    pub volume_label: Option<String>,
    /// Findings that did not prevent parsing.
    pub observations: Vec<FatObservation>,
}

impl FatBootSector {
    /// The first cluster of a FAT32 volume's root directory chain; `None`
    /// where the root is a fixed region.
    pub const fn root_cluster(&self) -> Option<u32> {
        match self.root {
            RootLocation::Chain { cluster } => Some(cluster),
            RootLocation::Region { .. } => None,
        }
    }

    /// Whether every FAT is kept in step with the others. FAT12 and FAT16
    /// have no field that says otherwise, so every FAT is meant to be a copy
    /// (`ADR-0028` Decision D).
    pub const fn mirroring_enabled(&self) -> bool {
        match self.fat32 {
            Some(f) => f.ext_flags & EXT_FLAGS_MIRRORING_DISABLED == 0,
            None => true,
        }
    }

    /// The FAT that carries current allocation data.
    ///
    /// `None` when mirroring is enabled, because then every FAT is current
    /// and the active-FAT bits carry no meaning.
    pub const fn active_fat(&self) -> Option<u8> {
        match self.fat32 {
            Some(f) if !self.mirroring_enabled() => {
                Some((f.ext_flags & EXT_FLAGS_ACTIVE_FAT) as u8)
            }
            _ => None,
        }
    }

    /// First sector of the data region, relative to the evidence rather than
    /// to the volume.
    pub const fn first_data_sector_absolute(&self, extent: VolumeExtent) -> u64 {
        extent
            .start_lba
            .saturating_add(self.geometry.first_data_sector() as u64)
    }
}

/// Parses and validates a FAT12, FAT16 or FAT32 boot sector against the
/// extent it occupies.
///
/// Performs no I/O. `sector` is the first sector of the volume; `extent` is
/// where that volume sits in the evidence.
///
/// Identification is delegated to [`crate::filesystem::identify`] so that
/// there is never a second parser reading these bytes to a different
/// conclusion. The type is the one it decides, by cluster count alone
/// (`ADR-0028` Decision A).
pub fn parse_boot_sector(
    sector: &[u8],
    extent: VolumeExtent,
) -> Result<FatBootSector, FatBootError> {
    let id = identify(sector);

    let Identification::Identified {
        filesystem: filesystem @ (Filesystem::Fat12 | Filesystem::Fat16 | Filesystem::Fat32),
        geometry: Some(geometry),
        ..
    } = id
    else {
        return Err(FatBootError::NotFat {
            identified: id.filesystem(),
        });
    };

    let width = match filesystem {
        Filesystem::Fat12 => FatWidth::Twelve,
        Filesystem::Fat16 => FatWidth::Sixteen,
        _ => FatWidth::ThirtyTwo,
    };
    let is_fat32 = width == FatWidth::ThirtyTwo;
    let invalid = |field: &'static str, value: u64| FatBootError::InvalidField {
        filesystem,
        field,
        value,
    };

    // identify accepts every sector size the specification permits. Beyond
    // this point offsets are computed, and partition offsets are already
    // fixed at 512 bytes. Refuse rather than mix units.
    if geometry.bytes_per_sector != 512 {
        return Err(FatBootError::UnsupportedSectorSize {
            bytes: geometry.bytes_per_sector,
        });
    }

    let fat_size_16 = le_u16(sector, OFF_FAT_SIZE_16);
    if is_fat32 {
        // A FAT32 volume has no fixed-size root directory and no 16-bit FAT
        // size. Both fields must be zero. identify tolerates them because it
        // serves all three variants.
        if geometry.root_entry_count != 0 {
            return Err(invalid(
                "root_entry_count",
                geometry.root_entry_count as u64,
            ));
        }
        if fat_size_16 != 0 {
            return Err(invalid("fat_size_16", fat_size_16 as u64));
        }
    } else {
        // `ADR-0028` Decision B. A FAT12 or FAT16 volume has a fixed root
        // region and a 16-bit FAT size. Linux and dosfstools refuse a
        // volume without them. `identify` tolerates both being zero: a FAT12
        // volume with no root entries is identified as FAT16, because the
        // count of clusters then takes the missing root region as data.
        if geometry.root_entry_count == 0 {
            return Err(invalid("root_entry_count", 0));
        }
        if fat_size_16 == 0 {
            return Err(invalid("fat_size_16", 0));
        }
    }

    if is_fat32 {
        let fs_version = le_u16(sector, OFF_FS_VERSION);
        if fs_version != 0 {
            return Err(invalid("fs_version", fs_version as u64));
        }
    }

    // BPB_Reserved at 0x34, twelve bytes, is not checked. The
    // specification asks formatters to zero it but places no requirement
    // on readers, so a non-zero value describes a volume that is still
    // entirely readable. Refusing it would fail closed on recoverable
    // evidence, and reporting it would be an observation with no action
    // attached to it.

    // Both structures live in the reserved region, before the first FAT.
    // A sector number outside it points at data the volume is using for
    // something else, except where the field says the structure is absent.
    // mkfs.fat 4.2 writes BPB_BkBootSec = 0 with `-R 2` and with `-b 0`
    // (measured), and 0xFFFF is the documented "none" for both fields.
    // Refusing a volume for omitting an optional structure would fail closed
    // on readable evidence. FSInfo's 0 stays refused: no formatter was
    // observed writing it, and it is not a documented "none".
    let reserved_sectors = geometry.reserved_sectors;

    // The two sector fields exist on FAT32 only; for FAT12 and FAT16 the
    // zeros here are not kept (`fat32` below is `None`).
    let (fs_info_sector, backup_boot_sector) = if is_fat32 {
        let fs_info_sector = le_u16(sector, OFF_FS_INFO_SECTOR);
        if fs_info_sector != NO_SECTOR
            && (fs_info_sector == 0 || fs_info_sector >= reserved_sectors)
        {
            return Err(invalid("fs_info_sector", fs_info_sector as u64));
        }

        let backup_boot_sector = le_u16(sector, OFF_BACKUP_BOOT_SECTOR);
        if backup_boot_sector != 0
            && backup_boot_sector != NO_SECTOR
            && backup_boot_sector >= reserved_sectors
        {
            return Err(invalid("backup_boot_sector", backup_boot_sector as u64));
        }
        (fs_info_sector, backup_boot_sector)
    } else {
        (0, 0)
    };

    // The check identify structurally cannot make.
    if u64::from(geometry.total_sectors) > extent.sector_count {
        return Err(FatBootError::VolumeExceedsExtent {
            declared_sectors: geometry.total_sectors,
            extent_sectors: extent.sector_count,
        });
    }

    // FAT32's root directory is a chain from a cluster; FAT12 and FAT16
    // keep it in the region after the last FAT (`ADR-0028` Decision E),
    // whose size `identify` has already rounded up to whole sectors and
    // checked against the volume's total.
    let root = if is_fat32 {
        let root_cluster = le_u32(sector, OFF_ROOT_CLUSTER);
        let last_cluster = geometry.cluster_count as u64 + FIRST_DATA_CLUSTER as u64;
        if (root_cluster as u64) < FIRST_DATA_CLUSTER as u64 || root_cluster as u64 >= last_cluster
        {
            return Err(FatBootError::InvalidRootCluster {
                cluster: root_cluster,
                cluster_count: geometry.cluster_count,
            });
        }
        RootLocation::Chain {
            cluster: root_cluster,
        }
    } else {
        RootLocation::Region {
            first_sector: geometry.reserved_sectors as u32
                + geometry.fat_count as u32 * geometry.fat_size,
            sectors: geometry.root_dir_sectors,
            entries: geometry.root_entry_count,
        }
    };

    // Every cluster needs an entry, and entries 0 and 1 are reserved. A FAT
    // too small to hold them cannot describe the volume it belongs to.
    let fat_bytes = geometry.fat_size as u64 * geometry.bytes_per_sector as u64;
    let required_bytes = width.fat_bytes(geometry.cluster_count as u64 + FIRST_DATA_CLUSTER as u64);
    if fat_bytes < required_bytes {
        return Err(FatBootError::FatTooSmall {
            fat_bytes,
            required_bytes,
        });
    }

    let mut observations = Vec::new();

    if u64::from(geometry.total_sectors) < extent.sector_count {
        observations.push(FatObservation::VolumeSmallerThanExtent {
            declared_sectors: geometry.total_sectors,
            extent_sectors: extent.sector_count,
        });
    }

    // A declared zero means the formatting tool did not record the field.
    // mkfs.vfat writes zero for any volume it formats at an offset, so
    // treating that as disagreement would fire on conformant evidence and
    // teach the reader to ignore the category. A non-zero value that does
    // not match is a genuine finding: the volume records a start it does
    // not have.
    let hidden_sectors = le_u32(sector, OFF_HIDDEN_SECTORS);
    if hidden_sectors != 0 && u64::from(hidden_sectors) != extent.start_lba {
        observations.push(FatObservation::HiddenSectorsDisagree {
            declared: hidden_sectors,
            actual: extent.start_lba,
        });
    }

    // `BPB_ExtFlags` exists on FAT32 only. FAT12 and FAT16 have no field
    // that selects a FAT, so none is disabled (`ADR-0028` Decision D).
    let ext_flags = if is_fat32 {
        le_u16(sector, OFF_EXT_FLAGS)
    } else {
        0
    };
    if ext_flags & EXT_FLAGS_MIRRORING_DISABLED != 0 {
        // Bits 0-3 index the active FAT. An index at or beyond the
        // declared FAT count names a table that does not exist, and any
        // offset computed from it would land in the data region and be
        // read as allocation entries.
        let active = (ext_flags & EXT_FLAGS_ACTIVE_FAT) as u8;
        if active >= geometry.fat_count {
            return Err(invalid("active_fat", active as u64));
        }
        observations.push(FatObservation::FatMirroringDisabled { active_fat: active });
    }

    // The label fields carry meaning only when the boot signature says so.
    // Their offsets differ: FAT32's boot sector has 28 more bytes of
    // fields before them.
    let (signature_at, id_at, label_at) = if is_fat32 {
        (OFF_BOOT_SIGNATURE, OFF_VOLUME_ID, OFF_VOLUME_LABEL)
    } else {
        (OFF_BOOT_SIGNATURE_16, OFF_VOLUME_ID_16, OFF_VOLUME_LABEL_16)
    };
    let (volume_id, volume_label) = if sector[signature_at] == BOOT_SIGNATURE_PRESENT {
        (
            Some(le_u32(sector, id_at)),
            printable_ascii(&sector[label_at..label_at + 11]),
        )
    } else {
        (None, None)
    };

    debug_assert!(sector.len() >= VBR_SIZE, "identify guarantees this");

    Ok(FatBootSector {
        geometry,
        hidden_sectors,
        width,
        root,
        fat32: is_fat32.then_some(Fat32Only {
            ext_flags,
            fs_info_sector,
            backup_boot_sector,
        }),
        volume_id,
        volume_label,
        observations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fat::tests::fat32_sector;
    use crate::fat::{OFF_FAT_SIZE_32, OFF_ROOT_ENTRY_COUNT, OFF_TOTAL_SECTORS_32};

    /// The extent of the fixture volume: one partition at LBA 2048 spanning
    /// 129,024 sectors, matching `mbr-single-fat32.img`.
    const FIXTURE_EXTENT: VolumeExtent = VolumeExtent {
        start_lba: 2048,
        sector_count: 129_024,
    };

    /// A FAT32 boot sector with the FAT32-only fields populated.
    ///
    /// `fat::tests::fat32_sector` sets only the fields identification needs.
    fn fat32_boot_sector() -> Vec<u8> {
        let mut s = fat32_sector();
        s[OFF_HIDDEN_SECTORS..OFF_HIDDEN_SECTORS + 4].copy_from_slice(&2048u32.to_le_bytes());
        s[OFF_EXT_FLAGS..OFF_EXT_FLAGS + 2].copy_from_slice(&0u16.to_le_bytes());
        s[OFF_FS_VERSION..OFF_FS_VERSION + 2].copy_from_slice(&0u16.to_le_bytes());
        s[OFF_ROOT_CLUSTER..OFF_ROOT_CLUSTER + 4].copy_from_slice(&2u32.to_le_bytes());
        s[OFF_FS_INFO_SECTOR..OFF_FS_INFO_SECTOR + 2].copy_from_slice(&1u16.to_le_bytes());
        s[OFF_BACKUP_BOOT_SECTOR..OFF_BACKUP_BOOT_SECTOR + 2].copy_from_slice(&6u16.to_le_bytes());
        s[OFF_BOOT_SIGNATURE] = BOOT_SIGNATURE_PRESENT;
        s[OFF_VOLUME_ID..OFF_VOLUME_ID + 4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        s[OFF_VOLUME_LABEL..OFF_VOLUME_LABEL + 11].copy_from_slice(b"TAPHFIX    ");
        s
    }

    #[test]
    fn valid_boot_sector_parses() {
        let boot = parse_boot_sector(&fat32_boot_sector(), FIXTURE_EXTENT)
            .expect("the fixture sector is valid FAT32");

        assert_eq!(boot.root_cluster(), Some(2));
        assert_eq!(boot.width, FatWidth::ThirtyTwo);
        assert_eq!(boot.hidden_sectors, 2048);
        let only = boot
            .fat32
            .expect("a FAT32 volume has the FAT32-only fields");
        assert_eq!(only.fs_info_sector, 1);
        assert_eq!(only.backup_boot_sector, 6);
        assert_eq!(boot.volume_id, Some(0x1234_5678));
        assert_eq!(boot.volume_label.as_deref(), Some("TAPHFIX"));
        assert!(boot.mirroring_enabled());
        assert_eq!(boot.active_fat(), None);
        assert!(
            boot.observations.is_empty(),
            "a volume matching its extent has nothing to report, got {:?}",
            boot.observations
        );
    }

    /// A FAT32 sector shrunk into the FAT16 cluster range is a FAT16 volume
    /// whose FAT32 fields are in the places a FAT16 volume keeps other
    /// things: no root entry count and no 16-bit FAT size. `ADR-0028`
    /// Decision B refuses it for the first, naming the volume's own type.
    /// (Until stage 2 it was refused as "not FAT32".)
    #[test]
    fn a_fat32_sector_shrunk_to_fat16_is_refused_as_a_malformed_fat16() {
        let mut s = fat32_boot_sector();
        s[OFF_TOTAL_SECTORS_32..OFF_TOTAL_SECTORS_32 + 4].copy_from_slice(&30_000u32.to_le_bytes());

        assert_eq!(
            parse_boot_sector(&s, FIXTURE_EXTENT),
            Err(FatBootError::InvalidField {
                filesystem: Filesystem::Fat16,
                field: "root_entry_count",
                value: 0,
            })
        );
    }

    #[test]
    fn a_non_fat_volume_is_refused() {
        // identify recognises NTFS by its OEM name.
        let mut s = fat32_boot_sector();
        s[crate::filesystem::OFF_OEM..crate::filesystem::OFF_OEM + 8].copy_from_slice(b"NTFS    ");

        assert!(matches!(
            parse_boot_sector(&s, FIXTURE_EXTENT),
            Err(FatBootError::NotFat {
                identified: Some(Filesystem::Ntfs)
            })
        ));
    }

    #[test]
    fn unidentifiable_sector_is_refused() {
        assert_eq!(
            parse_boot_sector(&[0u8; 100], FIXTURE_EXTENT),
            Err(FatBootError::NotFat { identified: None })
        );
    }

    /// The check identification structurally cannot make.
    #[test]
    fn volume_larger_than_its_extent_is_refused() {
        let s = fat32_boot_sector();
        let cramped = VolumeExtent {
            start_lba: 2048,
            sector_count: 1000,
        };

        assert_eq!(
            parse_boot_sector(&s, cramped),
            Err(FatBootError::VolumeExceedsExtent {
                declared_sectors: 129_024,
                extent_sectors: 1000,
            })
        );
    }

    #[test]
    fn volume_smaller_than_its_extent_is_observed_not_refused() {
        let s = fat32_boot_sector();
        let roomy = VolumeExtent {
            start_lba: 2048,
            sector_count: 200_000,
        };

        let boot = parse_boot_sector(&s, roomy).expect("a short volume is valid");
        assert!(
            boot.observations
                .contains(&FatObservation::VolumeSmallerThanExtent {
                    declared_sectors: 129_024,
                    extent_sectors: 200_000,
                })
        );
    }

    /// Invisible to identification, which does not know where the volume
    /// begins.
    #[test]
    fn hidden_sector_disagreement_is_observed() {
        let mut s = fat32_boot_sector();
        s[OFF_HIDDEN_SECTORS..OFF_HIDDEN_SECTORS + 4].copy_from_slice(&9999u32.to_le_bytes());

        let boot = parse_boot_sector(&s, FIXTURE_EXTENT).expect("still a usable boot sector");
        assert!(
            boot.observations
                .contains(&FatObservation::HiddenSectorsDisagree {
                    declared: 9999,
                    actual: 2048,
                })
        );
    }

    /// A volume past 2 TiB cannot record its start in the 32-bit field, so a
    /// non-zero value there disagrees with it, and an extent longer than
    /// 2^32 sectors is observed as such, with its whole length.
    #[test]
    fn a_volume_past_two_tebibytes_is_observed_against_its_whole_extent() {
        let mut s = fat32_boot_sector();
        s[OFF_HIDDEN_SECTORS..OFF_HIDDEN_SECTORS + 4].copy_from_slice(&2048u32.to_le_bytes());
        let extent = VolumeExtent {
            start_lba: (1 << 32) + 2048,
            sector_count: (1 << 32) + 129_024,
        };

        // An extent of 2^32 + 100 sectors holds the 129,024 the volume
        // declares, though its low 32 bits do not.
        let holds = VolumeExtent {
            start_lba: 2048,
            sector_count: (1 << 32) + 100,
        };
        parse_boot_sector(&s, holds).expect("the extent holds the volume");

        let boot = parse_boot_sector(&s, extent).expect("a short volume is valid");
        assert!(
            boot.observations
                .contains(&FatObservation::HiddenSectorsDisagree {
                    declared: 2048,
                    actual: (1 << 32) + 2048,
                })
        );
        assert!(
            boot.observations
                .contains(&FatObservation::VolumeSmallerThanExtent {
                    declared_sectors: 129_024,
                    extent_sectors: (1 << 32) + 129_024,
                })
        );
        assert_eq!(
            boot.first_data_sector_absolute(extent),
            (1 << 32) + 2048 + u64::from(boot.geometry.first_data_sector())
        );
    }

    /// Zero means the field was never recorded. Reporting it as
    /// disagreement would fire on every volume mkfs.vfat produces.
    #[test]
    fn unrecorded_hidden_sectors_are_not_observed() {
        let mut s = fat32_boot_sector();
        s[OFF_HIDDEN_SECTORS..OFF_HIDDEN_SECTORS + 4].copy_from_slice(&0u32.to_le_bytes());

        let boot = parse_boot_sector(&s, FIXTURE_EXTENT).expect("valid");
        assert!(
            boot.observations.is_empty(),
            "a zero hidden-sector count is not a disagreement, got {:?}",
            boot.observations
        );
    }

    #[test]
    fn root_cluster_below_first_data_cluster_is_refused() {
        let mut s = fat32_boot_sector();
        s[OFF_ROOT_CLUSTER..OFF_ROOT_CLUSTER + 4].copy_from_slice(&1u32.to_le_bytes());

        assert!(matches!(
            parse_boot_sector(&s, FIXTURE_EXTENT),
            Err(FatBootError::InvalidRootCluster { cluster: 1, .. })
        ));
    }

    #[test]
    fn root_cluster_beyond_data_region_is_refused() {
        let mut s = fat32_boot_sector();
        s[OFF_ROOT_CLUSTER..OFF_ROOT_CLUSTER + 4].copy_from_slice(&u32::MAX.to_le_bytes());

        assert!(matches!(
            parse_boot_sector(&s, FIXTURE_EXTENT),
            Err(FatBootError::InvalidRootCluster { .. })
        ));
    }

    #[test]
    fn fat_too_small_for_its_clusters_is_refused() {
        let mut s = fat32_boot_sector();
        s[OFF_FAT_SIZE_32..OFF_FAT_SIZE_32 + 4].copy_from_slice(&4u32.to_le_bytes());

        assert!(matches!(
            parse_boot_sector(&s, FIXTURE_EXTENT),
            Err(FatBootError::FatTooSmall { .. })
        ));
    }

    #[test]
    fn nonzero_root_entry_count_is_refused() {
        let mut s = fat32_boot_sector();
        s[OFF_ROOT_ENTRY_COUNT..OFF_ROOT_ENTRY_COUNT + 2].copy_from_slice(&512u16.to_le_bytes());

        assert!(matches!(
            parse_boot_sector(&s, FIXTURE_EXTENT),
            Err(FatBootError::InvalidField {
                field: "root_entry_count",
                ..
            })
        ));
    }

    fn with_fs_info(sector: u16) -> Result<FatBootSector, FatBootError> {
        let mut s = fat32_boot_sector();
        s[OFF_FS_INFO_SECTOR..OFF_FS_INFO_SECTOR + 2].copy_from_slice(&sector.to_le_bytes());
        parse_boot_sector(&s, FIXTURE_EXTENT)
    }

    fn with_backup(sector: u16) -> Result<FatBootSector, FatBootError> {
        let mut s = fat32_boot_sector();
        s[OFF_BACKUP_BOOT_SECTOR..OFF_BACKUP_BOOT_SECTOR + 2]
            .copy_from_slice(&sector.to_le_bytes());
        parse_boot_sector(&s, FIXTURE_EXTENT)
    }

    #[test]
    fn fs_info_outside_reserved_region_is_refused() {
        // The fixture reserves 32 sectors, so 32 is the first sector outside.
        for value in [32, 100] {
            assert!(
                matches!(
                    with_fs_info(value),
                    Err(FatBootError::InvalidField {
                        field: "fs_info_sector",
                        ..
                    })
                ),
                "fs_info_sector {value}"
            );
        }
    }

    #[test]
    fn fs_info_zero_is_still_refused() {
        assert!(matches!(
            with_fs_info(0),
            Err(FatBootError::InvalidField {
                filesystem: Filesystem::Fat32,
                field: "fs_info_sector",
                value: 0
            })
        ));
    }

    #[test]
    fn fs_info_ffff_means_no_fs_info() {
        let boot = with_fs_info(0xFFFF).expect("0xFFFF declares no FSInfo");
        assert_eq!(boot.fat32.expect("FAT32").fs_info_sector, 0xFFFF);
    }

    #[test]
    fn backup_boot_sector_outside_reserved_region_is_refused() {
        for value in [32, 100] {
            assert!(
                matches!(
                    with_backup(value),
                    Err(FatBootError::InvalidField {
                        field: "backup_boot_sector",
                        ..
                    })
                ),
                "backup_boot_sector {value}"
            );
        }
    }

    #[test]
    fn backup_boot_sector_zero_and_ffff_mean_no_backup() {
        for value in [0, 0xFFFF] {
            let boot = with_backup(value).expect("declares no backup");
            assert_eq!(boot.fat32.expect("FAT32").backup_boot_sector, value);
        }
    }

    #[test]
    fn disabled_mirroring_reports_the_active_fat() {
        let mut s = fat32_boot_sector();
        // Bit 7 set, active FAT 1.
        s[OFF_EXT_FLAGS..OFF_EXT_FLAGS + 2].copy_from_slice(&0x0081u16.to_le_bytes());

        let boot = parse_boot_sector(&s, FIXTURE_EXTENT).expect("valid, and worth reporting");
        assert!(!boot.mirroring_enabled());
        assert_eq!(boot.active_fat(), Some(1));
        assert!(
            boot.observations
                .contains(&FatObservation::FatMirroringDisabled { active_fat: 1 })
        );
    }

    /// Bits 0-3 name a FAT that must exist. The fixture declares two.
    #[test]
    fn active_fat_beyond_the_fat_count_is_refused() {
        let mut s = fat32_boot_sector();
        // Mirroring disabled, FAT 2 active, but only FATs 0 and 1 exist.
        s[OFF_EXT_FLAGS..OFF_EXT_FLAGS + 2].copy_from_slice(&0x0082u16.to_le_bytes());

        assert!(matches!(
            parse_boot_sector(&s, FIXTURE_EXTENT),
            Err(FatBootError::InvalidField {
                field: "active_fat",
                ..
            })
        ));
    }

    #[test]
    fn absent_boot_signature_yields_no_label() {
        let mut s = fat32_boot_sector();
        s[OFF_BOOT_SIGNATURE] = 0x00;

        let boot = parse_boot_sector(&s, FIXTURE_EXTENT).expect("the label is optional");
        assert_eq!(boot.volume_id, None);
        assert_eq!(boot.volume_label, None);
    }

    // FAT12 and FAT16 boot sectors (`ADR-0028` Decisions A, B and D).

    use crate::fat::tests::fat1216_sector;

    /// The extent of a FAT16 volume of `fat1216_sector(true)`'s size, at the
    /// first-partition LBA.
    const FAT16_EXTENT: VolumeExtent = VolumeExtent {
        start_lba: 2048,
        sector_count: 40_000,
    };

    const FAT12_EXTENT: VolumeExtent = VolumeExtent {
        start_lba: 2048,
        sector_count: 14_336,
    };

    #[test]
    fn a_fat16_boot_sector_parses_with_a_fixed_root_region() {
        let boot = parse_boot_sector(&fat1216_sector(true), FAT16_EXTENT)
            .expect("the synthetic sector is valid FAT16");

        assert_eq!(boot.width, FatWidth::Sixteen);
        // One reserved sector and two 40-sector FATs, then 32 sectors of root.
        assert_eq!(
            boot.root,
            RootLocation::Region {
                first_sector: 81,
                sectors: 32,
                entries: 512
            }
        );
        assert_eq!(boot.root_cluster(), None);
        assert_eq!(boot.fat32, None);
        assert_eq!(boot.volume_id, Some(0x1234_ABCD));
        assert_eq!(boot.volume_label.as_deref(), Some("TAPHFIX"));
        assert!(boot.mirroring_enabled(), "no field says otherwise");
        assert_eq!(boot.active_fat(), None, "FAT 0 is read, Decision D");
    }

    #[test]
    fn a_fat12_boot_sector_parses_at_the_fat12_width() {
        let boot = parse_boot_sector(&fat1216_sector(false), FAT12_EXTENT)
            .expect("the synthetic sector is valid FAT12");

        assert_eq!(boot.width, FatWidth::Twelve);
        assert_eq!(boot.geometry.cluster_count, 3569);
        assert_eq!(
            boot.root,
            RootLocation::Region {
                first_sector: 28,
                sectors: 32,
                entries: 512
            }
        );
    }

    /// Decision B. `identify` tolerates a zero `BPB_RootEntCnt`: the root
    /// region then takes no sectors and the volume is typed from the clusters
    /// left, FAT16 for this one. Parsing refuses it, naming the volume's type.
    #[test]
    fn a_fat1216_volume_with_no_root_entries_is_refused() {
        for (fat16, extent, filesystem) in [
            (true, FAT16_EXTENT, Filesystem::Fat16),
            (false, FAT12_EXTENT, Filesystem::Fat12),
        ] {
            let mut s = fat1216_sector(fat16);
            s[OFF_ROOT_ENTRY_COUNT..OFF_ROOT_ENTRY_COUNT + 2].copy_from_slice(&0u16.to_le_bytes());

            let refused = parse_boot_sector(&s, extent).expect_err("no root region");
            // The volume is typed from its cluster count, which the missing
            // root region changes; whichever type that is, it is named.
            assert!(
                matches!(
                    refused,
                    FatBootError::InvalidField {
                        field: "root_entry_count",
                        value: 0,
                        ..
                    }
                ),
                "{refused:?} for {filesystem}"
            );
        }
    }

    /// Decision B, and FINDINGS 2.2 item 21: with `BPB_FATSz16` zero,
    /// `identify` reads the FAT size from the 32-bit field at 0x24 and may
    /// accept the volume; parsing refuses it for the 16-bit field.
    #[test]
    fn a_fat1216_volume_with_a_zero_16_bit_fat_size_is_refused() {
        for (fat16, extent) in [(true, FAT16_EXTENT), (false, FAT12_EXTENT)] {
            let mut s = fat1216_sector(fat16);
            let size: u32 = if fat16 { 40 } else { 12 };
            s[OFF_FAT_SIZE_16..OFF_FAT_SIZE_16 + 2].copy_from_slice(&0u16.to_le_bytes());
            // Bytes 0x24 to 0x27 are the FAT12/16 drive number, a reserved
            // byte, the boot signature and the first byte of the serial
            // number; a FAT32 reader sees them as the FAT size.
            s[OFF_FAT_SIZE_32..OFF_FAT_SIZE_32 + 4].copy_from_slice(&size.to_le_bytes());

            let refused = parse_boot_sector(&s, extent).expect_err("no 16-bit FAT size");

            assert!(
                matches!(
                    refused,
                    FatBootError::InvalidField {
                        field: "fat_size_16",
                        value: 0,
                        ..
                    }
                ),
                "{refused:?}"
            );
        }
    }

    /// A root entry count that does not fill whole sectors is accepted, and
    /// the region is rounded up, as `RootDirSectors` rounds it.
    #[test]
    fn a_root_entry_count_that_is_not_whole_sectors_is_rounded_up() {
        let mut s = fat1216_sector(true);
        s[OFF_ROOT_ENTRY_COUNT..OFF_ROOT_ENTRY_COUNT + 2].copy_from_slice(&500u16.to_le_bytes());

        let boot = parse_boot_sector(&s, FAT16_EXTENT).expect("500 entries are 31.25 sectors");

        // 500 * 32 bytes is 16,000: 32 whole sectors, 500 entries of them.
        assert_eq!(
            boot.root,
            RootLocation::Region {
                first_sector: 81,
                sectors: 32,
                entries: 500
            }
        );
    }

    /// The FAT must hold an entry for every cluster, at the width's size.
    #[test]
    fn a_fat12_or_fat16_fat_too_small_for_its_clusters_is_refused() {
        // FAT16 needs (9971 + 2) * 2 = 19,946 bytes: 39 sectors. FAT12 needs
        // (3569 + 2) * 3 / 2 rounded up = 5,357 bytes: 11 sectors.
        for (fat16, extent, too_small, enough) in [
            (true, FAT16_EXTENT, 38u16, 39u16),
            (false, FAT12_EXTENT, 10u16, 11u16),
        ] {
            let with_fat_size = |size: u16| {
                let mut s = fat1216_sector(fat16);
                s[OFF_FAT_SIZE_16..OFF_FAT_SIZE_16 + 2].copy_from_slice(&size.to_le_bytes());
                parse_boot_sector(&s, extent)
            };

            assert!(
                matches!(
                    with_fat_size(too_small),
                    Err(FatBootError::FatTooSmall { .. })
                ),
                "fat16: {fat16}"
            );
            assert!(with_fat_size(enough).is_ok(), "fat16: {fat16}");
        }
    }

    /// A refusal's text names the volume's own type, and FAT32's is as it
    /// was before FAT12 and FAT16 were read.
    #[test]
    fn a_refusal_names_the_volumes_own_type() {
        let invalid = |filesystem| FatBootError::InvalidField {
            filesystem,
            field: "root_entry_count",
            value: 0,
        };

        assert_eq!(
            invalid(Filesystem::Fat32).to_string(),
            "invalid FAT32 field root_entry_count: 0"
        );
        assert_eq!(
            invalid(Filesystem::Fat16).to_string(),
            "invalid FAT16 field root_entry_count: 0"
        );
        assert_eq!(
            invalid(Filesystem::Fat12).to_string(),
            "invalid FAT12 field root_entry_count: 0"
        );
    }

    #[test]
    fn error_display_is_human_readable() {
        let errors = [
            FatBootError::NotFat {
                identified: Some(Filesystem::Ntfs),
            },
            FatBootError::NotFat { identified: None },
            FatBootError::UnsupportedSectorSize { bytes: 4096 },
            FatBootError::InvalidField {
                filesystem: Filesystem::Fat32,
                field: "fs_version",
                value: 1,
            },
            FatBootError::VolumeExceedsExtent {
                declared_sectors: 200_000,
                extent_sectors: 129_024,
            },
            FatBootError::InvalidRootCluster {
                cluster: 1,
                cluster_count: 127_006,
            },
            FatBootError::FatTooSmall {
                fat_bytes: 2048,
                required_bytes: 508_032,
            },
        ];

        for e in &errors {
            let rendered = e.to_string();
            assert!(!rendered.is_empty());
            assert!(
                !rendered.contains('{') && !rendered.contains('}'),
                "Debug-style struct syntax leaked into Display output: {rendered:?}"
            );
        }
    }

    #[test]
    fn observation_display_is_human_readable() {
        let observations = [
            FatObservation::HiddenSectorsDisagree {
                declared: 0,
                actual: 2048,
            },
            FatObservation::VolumeSmallerThanExtent {
                declared_sectors: 129_024,
                extent_sectors: 200_000,
            },
            FatObservation::FatMirroringDisabled { active_fat: 1 },
        ];

        for o in &observations {
            let rendered = o.to_string();
            assert!(!rendered.is_empty());
            assert!(
                !rendered.contains('{') && !rendered.contains('}'),
                "Debug-style struct syntax leaked into Display output: {rendered:?}"
            );
        }
    }
}
