//! The NTFS boot sector: its geometry, checked against the space it occupies.
//!
//! Stage S0 of NTFS support (`ADR-0032`). This module reads nothing: the boot
//! sector is the 512 bytes `identify` already read. The `$MFT` it locates is
//! read by `ntfs_mft` (`ADR-0033`) and listed by `ntfs_list` (`ADR-0034`).
//!
//! Which fields are checked, and how, was settled by reading how The Sleuth
//! Kit, Linux `ntfs3`, `ntfs-3g` and `libfsntfs` decide a volume is NTFS; no
//! code of theirs is used. The volume holds `total sectors + 1` sectors, the
//! last being a copy of the boot sector that the count leaves out, so a volume
//! is refused only when the sectors it counts do not fit its extent.
//!
//! Every number is evidence. Sizes are compared in bytes and in `u128` where a
//! product could overflow, and no field is trusted to index anything.

use std::fmt;

use crate::filesystem::{OFF_OEM, VBR_SIZE, VolumeExtent, le_u16, le_u64};

const OEM_NAME: [u8; 8] = *b"NTFS    ";

const OFF_BYTES_PER_SECTOR: usize = 0x0B;
const OFF_SECTORS_PER_CLUSTER: usize = 0x0D;
const OFF_TOTAL_SECTORS: usize = 0x28;
const OFF_MFT_CLUSTER: usize = 0x30;
const OFF_MIRROR_CLUSTER: usize = 0x38;
const OFF_MFT_RECORD: usize = 0x40;
const OFF_INDEX_RECORD: usize = 0x44;
const OFF_VOLUME_SERIAL: usize = 0x48;

/// The sector sizes NTFS volumes are formatted with.
const BYTES_PER_SECTOR: [u16; 4] = [512, 1024, 2048, 4096];

/// A sectors-per-cluster byte above 0x80 means `2^(256 - value)` sectors. The
/// largest shift `ntfs3` and `libfsntfs` accept is 12.
const MAX_ENCODED_SHIFT: u32 = 12;

/// The largest cluster `ntfs-3g` and `libfsntfs` accept.
pub const MAX_CLUSTER_BYTES: u64 = 2 << 20;

/// The range of an MFT record and of an index record, in bytes. The 4096 cap
/// is a bound this project chose, taken from `ntfs3`, not a limit of the
/// format; Windows writes 1024 or 4096.
pub const MIN_RECORD_BYTES: u64 = 512;
pub const MAX_RECORD_BYTES: u64 = 4096;

/// A validated NTFS boot sector.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NtfsBootSector {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u32,
    /// The count at 0x28, which leaves out the backup boot sector.
    pub total_sectors: u64,
    /// Whole clusters in the counted sectors.
    pub cluster_count: u64,
    pub mft_cluster: u64,
    pub mft_mirror_cluster: u64,
    pub mft_record_bytes: u32,
    pub index_record_bytes: u32,
    pub volume_serial: u64,
}

/// The first check a boot sector failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NtfsBootError {
    NotNtfs {
        found: [u8; 8],
    },
    BytesPerSector {
        value: u16,
    },
    SectorsPerCluster {
        value: u8,
    },
    ClusterTooLarge {
        bytes: u64,
    },
    NoSectors,
    VolumeExceedsExtent {
        volume_bytes: u128,
        extent_bytes: u64,
    },
    ClusterOutsideVolume {
        field: &'static str,
        cluster: u64,
        cluster_count: u64,
    },
    RecordSize {
        field: &'static str,
        raw: u8,
    },
}

impl fmt::Display for NtfsBootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotNtfs { found } => write!(f, "OEM id is {found:02x?}, not \"NTFS    \""),
            Self::BytesPerSector { value } => {
                write!(f, "invalid NTFS bytes per sector: {value}")
            }
            Self::SectorsPerCluster { value } => {
                write!(f, "invalid NTFS sectors per cluster: {value:#04x}")
            }
            Self::ClusterTooLarge { bytes } => write!(
                f,
                "cluster of {bytes} bytes is larger than the {MAX_CLUSTER_BYTES} NTFS allows"
            ),
            Self::NoSectors => f.write_str("volume declares no sectors"),
            Self::VolumeExceedsExtent {
                volume_bytes,
                extent_bytes,
            } => write!(
                f,
                "volume declares {volume_bytes} bytes but its extent holds {extent_bytes}"
            ),
            Self::ClusterOutsideVolume {
                field,
                cluster,
                cluster_count,
            } => write!(
                f,
                "{field} {cluster} is outside the volume's {cluster_count} clusters"
            ),
            Self::RecordSize { field, raw } => {
                write!(f, "invalid NTFS {field} size: {raw:#04x}")
            }
        }
    }
}

/// Sectors in a cluster from the byte at 0x0D: a power of two up to 128, or
/// the encoded form `2^(256 - value)` for 0xF4 to 0xFF.
fn decode_sectors_per_cluster(raw: u8) -> Option<u32> {
    match raw {
        1..=0x80 if raw.is_power_of_two() => Some(u32::from(raw)),
        _ if 256 - u32::from(raw) <= MAX_ENCODED_SHIFT && raw > 0x80 => {
            Some(1 << (256 - u32::from(raw)))
        }
        _ => None,
    }
}

/// A record size from its signed byte: positive counts clusters, negative is
/// `2^-n` bytes. `unsigned_abs` because `-(-128_i8)` does not exist.
fn decode_record_bytes(raw: u8, cluster_bytes: u64) -> Option<u32> {
    let signed = i8::from_le_bytes([raw]);
    let bytes = if signed >= 0 {
        u64::from(raw).checked_mul(cluster_bytes)?
    } else {
        1u64.checked_shl(u32::from(signed.unsigned_abs()))?
    };
    if !(MIN_RECORD_BYTES..=MAX_RECORD_BYTES).contains(&bytes) || !bytes.is_power_of_two() {
        return None;
    }
    u32::try_from(bytes).ok()
}

/// Parses and checks a volume's first sector against the extent it occupies.
pub fn parse_boot_sector(
    sector: &[u8; VBR_SIZE],
    extent: VolumeExtent,
) -> Result<NtfsBootSector, NtfsBootError> {
    let mut oem = [0u8; 8];
    oem.copy_from_slice(&sector[OFF_OEM..OFF_OEM + 8]);
    if oem != OEM_NAME {
        return Err(NtfsBootError::NotNtfs { found: oem });
    }

    let bytes_per_sector = le_u16(sector, OFF_BYTES_PER_SECTOR);
    if !BYTES_PER_SECTOR.contains(&bytes_per_sector) {
        return Err(NtfsBootError::BytesPerSector {
            value: bytes_per_sector,
        });
    }

    let raw = sector[OFF_SECTORS_PER_CLUSTER];
    let sectors_per_cluster =
        decode_sectors_per_cluster(raw).ok_or(NtfsBootError::SectorsPerCluster { value: raw })?;
    let cluster_bytes = u64::from(bytes_per_sector) * u64::from(sectors_per_cluster);
    if cluster_bytes > MAX_CLUSTER_BYTES {
        return Err(NtfsBootError::ClusterTooLarge {
            bytes: cluster_bytes,
        });
    }

    let total_sectors = le_u64(sector, OFF_TOTAL_SECTORS);
    if total_sectors == 0 {
        return Err(NtfsBootError::NoSectors);
    }
    // At most 2^64 sectors of 4096 bytes, which fits u128.
    let volume_bytes = u128::from(total_sectors) * u128::from(bytes_per_sector);
    let extent_bytes = extent.length_bytes().unwrap_or(u64::MAX);
    if volume_bytes > u128::from(extent_bytes) {
        return Err(NtfsBootError::VolumeExceedsExtent {
            volume_bytes,
            extent_bytes,
        });
    }

    // A cluster below the count times the cluster size is below the volume's
    // bytes, so a later stage's `cluster * cluster_bytes` cannot overflow.
    let cluster_count = total_sectors / u64::from(sectors_per_cluster);
    let mut clusters = [0u64; 2];
    for (slot, (offset, field)) in clusters.iter_mut().zip([
        (OFF_MFT_CLUSTER, "MFT first cluster"),
        (OFF_MIRROR_CLUSTER, "MFT mirror cluster"),
    ]) {
        let cluster = le_u64(sector, offset);
        if !(1..cluster_count).contains(&cluster) {
            return Err(NtfsBootError::ClusterOutsideVolume {
                field,
                cluster,
                cluster_count,
            });
        }
        *slot = cluster;
    }

    let mut records = [0u32; 2];
    for (slot, (offset, field)) in records.iter_mut().zip([
        (OFF_MFT_RECORD, "MFT record"),
        (OFF_INDEX_RECORD, "index record"),
    ]) {
        let raw = sector[offset];
        *slot = decode_record_bytes(raw, cluster_bytes)
            .ok_or(NtfsBootError::RecordSize { field, raw })?;
    }

    Ok(NtfsBootSector {
        bytes_per_sector,
        sectors_per_cluster,
        total_sectors,
        cluster_count,
        mft_cluster: clusters[0],
        mft_mirror_cluster: clusters[1],
        mft_record_bytes: records[0],
        index_record_bytes: records[1],
        volume_serial: le_u64(sector, OFF_VOLUME_SERIAL),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// `dfr-01-ntfs` from the NIST images: the geometry The Sleuth Kit's
    /// `fsstat` prints for it (cluster size 4096, 73360 clusters, `$MFT` at 4,
    /// mirror at 36680, records 1024 and 4096, serial 1FC905327871D29F).
    pub(crate) fn sector() -> [u8; VBR_SIZE] {
        let mut s = [0u8; VBR_SIZE];
        s[0] = 0xEB;
        s[OFF_OEM..OFF_OEM + 8].copy_from_slice(&OEM_NAME);
        s[OFF_BYTES_PER_SECTOR..OFF_BYTES_PER_SECTOR + 2].copy_from_slice(&512u16.to_le_bytes());
        s[OFF_SECTORS_PER_CLUSTER] = 8;
        put(&mut s, OFF_TOTAL_SECTORS, 586_880);
        put(&mut s, OFF_MFT_CLUSTER, 4);
        put(&mut s, OFF_MIRROR_CLUSTER, 36_680);
        s[OFF_MFT_RECORD] = 0xF6;
        s[OFF_INDEX_RECORD] = 0x01;
        put(&mut s, OFF_VOLUME_SERIAL, 0x1FC9_0532_7871_D29F);
        s[0x1FE] = 0x55;
        s[0x1FF] = 0xAA;
        s
    }

    pub(crate) fn extent() -> VolumeExtent {
        VolumeExtent {
            start_lba: 61,
            sector_count: 586_881,
        }
    }

    fn put(s: &mut [u8; VBR_SIZE], at: usize, value: u64) {
        s[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn parse(edit: impl FnOnce(&mut [u8; VBR_SIZE])) -> Result<NtfsBootSector, NtfsBootError> {
        let mut s = sector();
        edit(&mut s);
        parse_boot_sector(&s, extent())
    }

    /// A volume of 2^30 sectors in an extent that holds any sector size, for
    /// tests of one field that must not trip over the volume's size.
    fn roomy(edit: impl FnOnce(&mut [u8; VBR_SIZE])) -> Result<NtfsBootSector, NtfsBootError> {
        let mut s = sector();
        put(&mut s, OFF_TOTAL_SECTORS, 1 << 30);
        // 4096 bytes whatever the cluster size.
        s[OFF_INDEX_RECORD] = 0xF4;
        edit(&mut s);
        let extent = VolumeExtent {
            start_lba: 0,
            sector_count: 1 << 40,
        };
        parse_boot_sector(&s, extent)
    }

    #[test]
    fn the_geometry_of_a_real_volume_is_read() {
        assert_eq!(
            parse(|_| {}),
            Ok(NtfsBootSector {
                bytes_per_sector: 512,
                sectors_per_cluster: 8,
                total_sectors: 586_880,
                cluster_count: 73_360,
                mft_cluster: 4,
                mft_mirror_cluster: 36_680,
                mft_record_bytes: 1024,
                index_record_bytes: 4096,
                volume_serial: 0x1FC9_0532_7871_D29F,
            })
        );
    }

    #[test]
    fn the_oem_id_must_be_ntfs() {
        for oem in [*b"NTFS   X", *b"EXFAT   ", [0; 8]] {
            let result = parse(|s| s[OFF_OEM..OFF_OEM + 8].copy_from_slice(&oem));
            assert_eq!(result, Err(NtfsBootError::NotNtfs { found: oem }));
        }
    }

    #[test]
    fn bytes_per_sector_is_512_to_4096_and_a_power_of_two() {
        for value in [0u16, 256, 300, 511, 513, 8192] {
            let result = roomy(|s| s[0x0B..0x0D].copy_from_slice(&value.to_le_bytes()));
            assert_eq!(result, Err(NtfsBootError::BytesPerSector { value }));
        }
        for value in [512u16, 1024, 2048, 4096] {
            let result = roomy(|s| s[0x0B..0x0D].copy_from_slice(&value.to_le_bytes()));
            assert_eq!(result.map(|b| b.bytes_per_sector), Ok(value));
        }
    }

    #[test]
    fn sectors_per_cluster_is_a_power_of_two_to_128() {
        for value in [0u8, 3, 7, 0x81, 0xC0, 0xF3] {
            let result = roomy(|s| s[OFF_SECTORS_PER_CLUSTER] = value);
            assert_eq!(result, Err(NtfsBootError::SectorsPerCluster { value }));
        }
        for value in [1u8, 2, 16, 64, 128] {
            let result = roomy(|s| s[OFF_SECTORS_PER_CLUSTER] = value);
            assert_eq!(result.map(|b| b.sectors_per_cluster), Ok(u32::from(value)));
        }
    }

    #[test]
    fn the_encoded_sectors_per_cluster_is_two_to_the_256_minus_the_byte() {
        // 0xF4 is 2^12 sectors of 512 bytes: the 2 MiB limit exactly.
        let result = roomy(|s| s[OFF_SECTORS_PER_CLUSTER] = 0xF4);
        assert_eq!(result.map(|b| b.sectors_per_cluster), Ok(4096));
        let result = roomy(|s| s[OFF_SECTORS_PER_CLUSTER] = 0xFF);
        assert_eq!(result.map(|b| b.sectors_per_cluster), Ok(2));
    }

    #[test]
    fn a_cluster_over_two_mebibytes_is_refused() {
        // 4096-byte sectors at 128 sectors: 512 KiB, allowed.
        let result = roomy(|s| {
            s[0x0B..0x0D].copy_from_slice(&4096u16.to_le_bytes());
            s[OFF_SECTORS_PER_CLUSTER] = 128;
        });
        assert!(result.is_ok());
        for (bytes_per_sector, bytes) in [(1024u16, 4 << 20), (4096, 16 << 20)] {
            let result = roomy(|s| {
                s[0x0B..0x0D].copy_from_slice(&bytes_per_sector.to_le_bytes());
                s[OFF_SECTORS_PER_CLUSTER] = 0xF4;
            });
            assert_eq!(result, Err(NtfsBootError::ClusterTooLarge { bytes }));
        }
    }

    #[test]
    fn a_volume_with_no_sectors_is_refused() {
        assert_eq!(
            parse(|s| put(s, OFF_TOTAL_SECTORS, 0)),
            Err(NtfsBootError::NoSectors)
        );
    }

    #[test]
    fn a_volume_whose_sectors_exceed_its_extent_is_refused() {
        // The backup sector is outside the count: a count equal to the extent
        // (backup outside) and one sector short of it are both read.
        assert!(parse(|s| put(s, OFF_TOTAL_SECTORS, 586_881)).is_ok());
        assert!(parse(|s| put(s, OFF_TOTAL_SECTORS, 586_880)).is_ok());
        assert_eq!(
            parse(|s| put(s, OFF_TOTAL_SECTORS, 586_882)),
            Err(NtfsBootError::VolumeExceedsExtent {
                volume_bytes: 586_882 * 512,
                extent_bytes: 586_881 * 512,
            })
        );
        // Compared in bytes: 4096-byte sectors, a count that fits in sectors
        // of 512 and not in bytes.
        let result = parse(|s| {
            s[0x0B..0x0D].copy_from_slice(&4096u16.to_le_bytes());
            put(s, OFF_TOTAL_SECTORS, 100_000);
        });
        assert!(matches!(
            result,
            Err(NtfsBootError::VolumeExceedsExtent { .. })
        ));
        let result = parse(|s| {
            s[0x0B..0x0D].copy_from_slice(&4096u16.to_le_bytes());
            put(s, OFF_TOTAL_SECTORS, u64::MAX);
        });
        assert!(matches!(
            result,
            Err(NtfsBootError::VolumeExceedsExtent { .. })
        ));
    }

    #[test]
    fn both_mft_clusters_must_start_inside_the_volume() {
        for (offset, field) in [
            (OFF_MFT_CLUSTER, "MFT first cluster"),
            (OFF_MIRROR_CLUSTER, "MFT mirror cluster"),
        ] {
            for cluster in [0, 73_360, u64::MAX] {
                let result = parse(|s| put(s, offset, cluster));
                assert_eq!(
                    result,
                    Err(NtfsBootError::ClusterOutsideVolume {
                        field,
                        cluster,
                        cluster_count: 73_360
                    })
                );
            }
            assert!(parse(|s| put(s, offset, 73_359)).is_ok());
            assert!(parse(|s| put(s, offset, 1)).is_ok());
        }
        // `$MFT` and its mirror at one cluster are not refused.
        assert!(
            parse(|s| {
                put(s, OFF_MFT_CLUSTER, 4);
                put(s, OFF_MIRROR_CLUSTER, 4);
            })
            .is_ok()
        );
    }

    #[test]
    fn a_record_size_is_a_power_of_two_from_512_to_4096_bytes() {
        // (byte, sectors per cluster, bytes) with 512-byte sectors.
        let cases: [(u8, u8, Option<u32>); 12] = [
            (0xF6, 8, Some(1024)),
            (0xF7, 8, Some(512)),
            (0xF4, 8, Some(4096)),
            (0xF8, 8, None),
            (0xF3, 8, None),
            (0x80, 8, None),
            (0x00, 8, None),
            (0x01, 8, Some(4096)),
            (0x7F, 8, None),
            (0x01, 1, Some(512)),
            (0x03, 1, None),
            (0x08, 1, Some(4096)),
        ];
        for (offset, field) in [
            (OFF_MFT_RECORD, "MFT record"),
            (OFF_INDEX_RECORD, "index record"),
        ] {
            for (raw, spc, expected) in cases {
                let result = roomy(|s| {
                    s[OFF_SECTORS_PER_CLUSTER] = spc;
                    s[offset] = raw;
                });
                let got = result.map(|b| {
                    if offset == OFF_MFT_RECORD {
                        b.mft_record_bytes
                    } else {
                        b.index_record_bytes
                    }
                });
                match expected {
                    Some(bytes) => assert_eq!(got, Ok(bytes), "{field} {raw:#x}"),
                    None => assert_eq!(
                        got,
                        Err(NtfsBootError::RecordSize { field, raw }),
                        "{field} {raw:#x}"
                    ),
                }
            }
        }
    }

    #[test]
    fn no_sector_makes_the_parser_panic() {
        for fill in [0x00u8, 0xFF] {
            let _ = parse_boot_sector(&[fill; VBR_SIZE], extent());
        }
        for at in 0..VBR_SIZE {
            for value in [0x00u8, 0x80, 0xFF] {
                let mut s = sector();
                s[at] = value;
                let _ = parse_boot_sector(&s, extent());
            }
        }
    }
}
