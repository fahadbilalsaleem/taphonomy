//! An NTFS file record: its header, its fixups and the walk over its
//! attributes (stage S1, `ADR-0033`).
//!
//! Pure over a buffer, so it is fuzzed alone and every later stage calls it.
//! The last two bytes of each 512 are a placeholder backed by the update
//! sequence array; a record whose placeholders disagree is refused, not
//! repaired. The checks follow what The Sleuth Kit, `ntfs3`, `ntfs-3g` and
//! `libfsntfs` decide, none of their code. Every number is evidence: offsets
//! are checked before use and the walk is bounded by the bytes in use.

use std::fmt;

use crate::filesystem::{le_u16, le_u32, le_u64};
use crate::ntfs_boot::{MAX_RECORD_BYTES, MIN_RECORD_BYTES};

/// Bytes protected by one update sequence value.
const SECTOR: usize = 512;

/// The first byte a header of NTFS 3.0 or later leaves for the update
/// sequence array (`libfsntfs`, `ntfs3`).
const MIN_USA_OFFSET: usize = 0x2A;

/// The header of NTFS 3.1 holds the record's own number at 0x2C and the
/// array at 0x30.
const NUMBER_FIELD_END: usize = 0x30;

const END_OF_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const ATTRIBUTE_HEADER: usize = 16;
const RESIDENT_HEADER: usize = 0x18;
const NON_RESIDENT_HEADER: usize = 0x40;
const NON_RESIDENT_HEADER_TOTAL: usize = 0x48;

/// The largest compression unit, as a power of two of clusters.
const MAX_COMPRESSION_UNIT: u8 = 16;

/// Attribute type codes the NTFS stages look for.
pub(crate) const TYPE_ATTRIBUTE_LIST: u32 = 0x20;
pub(crate) const TYPE_FILE_NAME: u32 = 0x30;
pub(crate) const TYPE_DATA: u32 = 0x80;

pub const FLAG_IN_USE: u16 = 0x0001;
pub const FLAG_DIRECTORY: u16 = 0x0002;

/// Attribute data flags.
pub const ATTRIBUTE_COMPRESSED: u16 = 0x00FF;
pub const ATTRIBUTE_ENCRYPTED: u16 = 0x4000;
pub const ATTRIBUTE_SPARSE: u16 = 0x8000;

/// The first check a record failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordError {
    /// A buffer that is not a power of two of 512 to 4096 bytes.
    Size {
        bytes: usize,
    },
    /// An all-zero signature: a record never used. Not damage.
    Unused,
    Baad,
    BadSignature {
        found: [u8; 4],
    },
    /// The update sequence array fails a check; `what` says which.
    Usa {
        what: &'static str,
        offset: usize,
        count: usize,
    },
    /// A sector's last two bytes are not the placeholder: a torn write.
    TornWrite {
        sector: usize,
    },
    /// A header size that disagrees with the record; `what` names it.
    HeaderSize {
        what: &'static str,
        value: u32,
        record_bytes: usize,
    },
    FirstAttribute {
        offset: u16,
    },
    /// The header states another record's number: a write that went to the
    /// wrong place, or a read from one.
    Number {
        stated: u32,
    },
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size { bytes } => write!(f, "record of {bytes} bytes"),
            Self::Unused => f.write_str("record is unused"),
            Self::Baad => f.write_str("record is marked BAAD"),
            Self::BadSignature { found } => write!(f, "record signature is {found:02x?}"),
            Self::Usa {
                what,
                offset,
                count,
            } => write!(
                f,
                "update sequence array {what} ({count} values at {offset})"
            ),
            Self::TornWrite { sector } => write!(f, "sector {sector} of the record was torn"),
            Self::HeaderSize {
                what,
                value,
                record_bytes,
            } => write!(f, "record {what} is {value} of its {record_bytes} bytes"),
            Self::FirstAttribute { offset } => write!(f, "first attribute at offset {offset}"),
            Self::Number { stated } => write!(f, "record states the number {stated}"),
        }
    }
}

/// The first check an attribute failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AttributeError {
    NoEndMarker,
    Truncated {
        offset: usize,
    },
    /// A length under 16, not a multiple of 8, or past the bytes in use.
    Length {
        offset: usize,
        length: u32,
    },
    TypeZero,
    TypeOrder {
        previous: u32,
        found: u32,
    },
    NonResidentFlag {
        value: u8,
    },
    /// A part of the attribute that lies outside it (a header shorter than
    /// its kind needs, the value, the name, the run list); `what` says which.
    Outside {
        what: &'static str,
        value: u32,
    },
    /// Two numbers out of order; `what` says which.
    Order {
        what: &'static str,
        first: u64,
        second: u64,
    },
    CompressionUnit {
        unit: u8,
    },
}

impl fmt::Display for AttributeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEndMarker => f.write_str("attributes have no end marker in the bytes in use"),
            Self::Truncated { offset } => {
                write!(f, "attribute at {offset} has no room for a header")
            }
            Self::Length { offset, length } => {
                write!(f, "attribute at {offset} has length {length}")
            }
            Self::TypeZero => f.write_str("attribute of type 0"),
            Self::TypeOrder { previous, found } => {
                write!(f, "attribute type {found:#x} follows {previous:#x}")
            }
            Self::NonResidentFlag { value } => write!(f, "non-resident byte is {value}"),
            Self::Outside { what, value } => write!(f, "attribute {what} ({value})"),
            Self::Order {
                what,
                first,
                second,
            } => write!(f, "attribute {what} ({first} then {second})"),
            Self::CompressionUnit { unit } => write!(f, "compression unit {unit}"),
        }
    }
}

/// A record's header fields.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecordHeader {
    /// The `$LogFile` sequence number of the record's last logged change;
    /// ntfs-3g leaves it 0.
    pub lsn: u64,
    pub sequence: u16,
    pub link_count: u16,
    pub flags: u16,
    pub bytes_in_use: u32,
    /// The base record's number and sequence, or `None` for a base record.
    pub base: Option<(u64, u16)>,
    /// The record's own number as the header states it, or 0, as real unused
    /// system records hold. `None` where the header has no field.
    pub stated_number: Option<u32>,
    pub next_attribute_id: u16,
    pub first_attribute: u16,
}

impl RecordHeader {
    pub const fn in_use(&self) -> bool {
        self.flags & FLAG_IN_USE != 0
    }

    pub const fn is_directory(&self) -> bool {
        self.flags & FLAG_DIRECTORY != 0
    }
}

/// A record with its fixups applied and its header checked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MftRecord {
    pub number: u64,
    bytes: Vec<u8>,
    pub header: RecordHeader,
}

impl MftRecord {
    /// Checks `bytes`, one record read from the `$MFT`, and puts back the
    /// bytes its update sequence array protects.
    pub fn parse(number: u64, bytes: Vec<u8>) -> Result<Self, RecordError> {
        Self::parse_anywhere(number, bytes)?.placed()
    }

    /// The record itself, or an error if it states another record's number.
    pub(crate) fn placed(self) -> Result<Self, RecordError> {
        match self.misplaced() {
            Some(stated) => Err(RecordError::Number { stated }),
            None => Ok(self),
        }
    }

    /// The number the record states, if it is another record's.
    pub(crate) fn misplaced(&self) -> Option<u32> {
        self.header
            .stated_number
            .filter(|&stated| stated != 0 && u64::from(stated) != self.number)
    }

    /// As [`Self::parse`], but whatever number the record states.
    pub(crate) fn parse_anywhere(number: u64, mut bytes: Vec<u8>) -> Result<Self, RecordError> {
        let len = bytes.len();
        if !(MIN_RECORD_BYTES..=MAX_RECORD_BYTES).contains(&(len as u64)) || !len.is_power_of_two()
        {
            return Err(RecordError::Size { bytes: len });
        }
        let signature = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match &signature {
            b"FILE" => {}
            b"BAAD" => return Err(RecordError::Baad),
            [0, 0, 0, 0] => return Err(RecordError::Unused),
            _ => return Err(RecordError::BadSignature { found: signature }),
        }

        let usa = usize::from(le_u16(&bytes, 4));
        let count = usize::from(le_u16(&bytes, 6));
        let expected = len / SECTOR + 1;
        let usa_error = |what| RecordError::Usa {
            what,
            offset: usa,
            count,
        };
        if usa % 2 != 0 || usa < MIN_USA_OFFSET {
            return Err(usa_error("is odd or before 0x2A"));
        }
        if count != expected {
            return Err(usa_error("does not hold one value more than the sectors"));
        }
        // `usa` is 16 bits and `count` was just checked to be at most 9, so
        // this sum cannot overflow.
        let usa_end = usa + 2 * count;
        if usa_end > SECTOR - 2 {
            return Err(usa_error("ends past byte 510"));
        }
        let placeholder = [bytes[usa], bytes[usa + 1]];
        for sector in 0..count - 1 {
            let at = sector * SECTOR + SECTOR - 2;
            if bytes[at..at + 2] != placeholder {
                return Err(RecordError::TornWrite { sector });
            }
        }
        for sector in 0..count - 1 {
            let at = sector * SECTOR + SECTOR - 2;
            let original = usa + 2 + 2 * sector;
            bytes.copy_within(original..original + 2, at);
        }

        let header_size = |what, value| RecordError::HeaderSize {
            what,
            value,
            record_bytes: len,
        };
        let allocated = le_u32(&bytes, 0x1C);
        if usize::try_from(allocated) != Ok(len) {
            return Err(header_size("allocated size", allocated));
        }
        let first_attribute = le_u16(&bytes, 0x14);
        let first = usize::from(first_attribute);
        // The array starts at 0x2A or later and must end before the first
        // attribute, or attribute bytes would be the array's.
        if first % 8 != 0 || first < usa_end {
            return Err(RecordError::FirstAttribute {
                offset: first_attribute,
            });
        }
        let bytes_in_use = le_u32(&bytes, 0x18);
        let used = usize::try_from(bytes_in_use).unwrap_or(usize::MAX);
        if used > len || used < first + 4 {
            return Err(header_size("bytes in use", bytes_in_use));
        }

        let stated_number = (usa >= NUMBER_FIELD_END).then(|| le_u32(&bytes, 0x2C));
        let base = le_u64(&bytes, 0x20);
        let header = RecordHeader {
            lsn: le_u64(&bytes, 8),
            sequence: le_u16(&bytes, 0x10),
            link_count: le_u16(&bytes, 0x12),
            flags: le_u16(&bytes, 0x16),
            bytes_in_use,
            base: (base != 0).then_some((base & 0xFFFF_FFFF_FFFF, (base >> 48) as u16)),
            stated_number,
            next_attribute_id: le_u16(&bytes, 0x28),
            first_attribute,
        };
        Ok(Self {
            number,
            bytes,
            header,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The record's attributes in order, each checked as it is reached. After
    /// an error the walk ends.
    pub fn attributes(&self) -> Attributes<'_> {
        Attributes {
            record: &self.bytes,
            used: usize::try_from(self.header.bytes_in_use).unwrap_or(0),
            at: usize::from(self.header.first_attribute),
            previous_type: 0,
            done: false,
        }
    }

    /// Whether it has `name`, in UTF-16LE.
    pub(crate) fn has_name(&self, name: &[u8]) -> bool {
        self.attributes().map_while(Result::ok).any(|a| {
            matches!(a.body, Body::Resident { value }
                if a.type_code == TYPE_FILE_NAME && value.get(66..) == Some(name))
        })
    }

    /// Whether the two hold the same bytes, wherever they lie.
    pub(crate) fn is_copy_of(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }

    /// Every run list the record still holds, for the clusters it may claim,
    /// never for a file's content: a refused attribute does not hide those
    /// after it, and its own list is taken from where its header says. `false`
    /// with them if an attribute was refused or its type is the end marker's.
    pub(crate) fn run_lists(&self) -> (Vec<RunList<'_>>, bool) {
        let (mut lists, mut whole) = (Vec::new(), true);
        let mut walk = self.attributes();
        for place in 0.. {
            let (type_code, a) = match walk.raw() {
                Ok(Some(raw)) => raw,
                Ok(None) => break,
                Err(_) => {
                    whole = false;
                    break;
                }
            };
            walk.at += a.len();
            whole &= type_code != END_OF_ATTRIBUTES;
            match parse_attribute(a, type_code).map(|a| a.body) {
                Ok(Body::NonResident(stream)) => lists.push(RunList {
                    place,
                    start_vcn: stream.start_vcn,
                    end_vcn: stream.end_vcn,
                    bytes: stream.run_list,
                }),
                // Where a resident header has its value's offset, one that is
                // not resident has a zero: the flag may be what is wrong.
                Ok(Body::Resident { .. }) if le_u16(a, 0x14) != 0 => {}
                _ => {
                    whole = false;
                    if a.len() > NON_RESIDENT_HEADER
                        && (a[8] != 0 || le_u16(a, 0x14) == 0)
                        && let Some(bytes) = a.get(usize::from(le_u16(a, 0x20))..)
                    {
                        lists.push(RunList {
                            place,
                            start_vcn: le_u64(a, 0x10),
                            end_vcn: le_u64(a, 0x18),
                            bytes,
                        });
                    }
                }
            }
        }
        (lists, whole)
    }
}

/// The run list of the attribute at `place` in its record.
pub(crate) struct RunList<'a> {
    pub place: usize,
    pub start_vcn: u64,
    pub end_vcn: u64,
    pub bytes: &'a [u8],
}

/// An attribute of a record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Attribute<'a> {
    pub type_code: u32,
    pub id: u16,
    /// The name's UTF-16 bytes, not decoded; empty for an unnamed attribute.
    pub name: &'a [u8],
    pub flags: u16,
    pub body: Body<'a>,
}

impl Attribute<'_> {
    pub const fn is_compressed(&self) -> bool {
        self.flags & ATTRIBUTE_COMPRESSED != 0
    }

    pub const fn is_encrypted(&self) -> bool {
        self.flags & ATTRIBUTE_ENCRYPTED != 0
    }

    pub const fn is_sparse(&self) -> bool {
        self.flags & ATTRIBUTE_SPARSE != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Body<'a> {
    Resident { value: &'a [u8] },
    NonResident(NonResident<'a>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NonResident<'a> {
    pub start_vcn: u64,
    pub end_vcn: u64,
    pub compression_unit: u8,
    pub allocated: u64,
    pub data: u64,
    pub valid: u64,
    /// Present only in the first extent of a compressed or sparse attribute.
    pub total_allocated: Option<u64>,
    /// The bytes [`crate::ntfs_runs::decode_runs`] reads.
    pub run_list: &'a [u8],
}

/// The attributes of one record; see [`MftRecord::attributes`].
pub struct Attributes<'a> {
    record: &'a [u8],
    used: usize,
    at: usize,
    previous_type: u32,
    done: bool,
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Result<Attribute<'a>, AttributeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let step = self.step();
        self.done = !matches!(step, Ok(Some(_)));
        step.transpose()
    }
}

impl<'a> Attributes<'a> {
    /// The type and bytes of the attribute at `self.at`, its length checked;
    /// `None` at the end marker. One with a length after it that fits is an
    /// attribute whose type was overwritten: the marker ends the bytes in use.
    /// Only the claims look behind it.
    fn raw(&self) -> Result<Option<(u32, &'a [u8])>, AttributeError> {
        let at = self.at;
        // The header checked `used <= record.len()` and `first + 4 <= used`.
        if at.checked_add(4).is_none_or(|end| end > self.used) {
            return Err(AttributeError::NoEndMarker);
        }
        let type_code = le_u32(self.record, at);
        let marker = type_code == END_OF_ATTRIBUTES;
        if at + ATTRIBUTE_HEADER > self.used {
            return if marker {
                Ok(None)
            } else {
                Err(AttributeError::Truncated { offset: at })
            };
        }
        let raw_length = le_u32(self.record, at + 4);
        let length = usize::try_from(raw_length).unwrap_or(usize::MAX);
        if length < ATTRIBUTE_HEADER
            || length % 8 != 0
            || at.checked_add(length).is_none_or(|end| end > self.used)
        {
            return if marker {
                Ok(None)
            } else {
                Err(AttributeError::Length {
                    offset: at,
                    length: raw_length,
                })
            };
        }
        let record: &'a [u8] = self.record;
        Ok(Some((type_code, &record[at..at + length])))
    }

    fn step(&mut self) -> Result<Option<Attribute<'a>>, AttributeError> {
        let Some((type_code, bytes)) = self.raw()?.filter(|a| a.0 != END_OF_ATTRIBUTES) else {
            return Ok(None);
        };
        if type_code == 0 {
            return Err(AttributeError::TypeZero);
        }
        if type_code < self.previous_type {
            return Err(AttributeError::TypeOrder {
                previous: self.previous_type,
                found: type_code,
            });
        }
        let attribute = parse_attribute(bytes, type_code)?;
        self.previous_type = type_code;
        self.at += bytes.len();
        Ok(Some(attribute))
    }
}

fn outside(what: &'static str, value: usize) -> AttributeError {
    AttributeError::Outside {
        what,
        value: u32::try_from(value).unwrap_or(u32::MAX),
    }
}

/// Checks one attribute held in `a`, whose length was checked.
fn parse_attribute(a: &[u8], type_code: u32) -> Result<Attribute<'_>, AttributeError> {
    let length = a.len();
    let flags = le_u16(a, 0x0C);
    let (header, body) = match a[8] {
        0 => {
            if length < RESIDENT_HEADER {
                return Err(outside("header is too short", length));
            }
            let value_at = usize::from(le_u16(a, 0x14));
            let value_len = usize::try_from(le_u32(a, 0x10)).unwrap_or(usize::MAX);
            if value_at > length || value_len > length - value_at {
                return Err(outside("value is outside it", value_at));
            }
            (
                RESIDENT_HEADER,
                Body::Resident {
                    value: &a[value_at..value_at + value_len],
                },
            )
        }
        1 => {
            if length < NON_RESIDENT_HEADER {
                return Err(outside("header is too short", length));
            }
            (
                NON_RESIDENT_HEADER,
                Body::NonResident(non_resident(a, flags)?),
            )
        }
        value => return Err(AttributeError::NonResidentFlag { value }),
    };

    // A name lies between the header and the attribute's end.
    let name_at = usize::from(le_u16(a, 0x0A));
    let name_len = 2 * usize::from(a[9]);
    let name_end = name_at + name_len;
    let header = match &body {
        Body::NonResident(n) if n.total_allocated.is_some() => NON_RESIDENT_HEADER_TOTAL,
        _ => header,
    };
    if name_len > 0 && (name_at < header || name_end > length) {
        return Err(outside("name is outside it", name_at));
    }
    let contents_at = header.max(if name_len > 0 { name_end } else { 0 });
    Ok(Attribute {
        type_code,
        id: le_u16(a, 0x0E),
        name: if name_len > 0 {
            &a[name_at..name_end]
        } else {
            &[]
        },
        flags,
        body: match body {
            // The run list starts after the name, which sits after the header.
            Body::NonResident(n) => {
                let run_at = usize::from(le_u16(a, 0x20));
                if run_at < contents_at || run_at >= length {
                    return Err(outside("run list is outside it", run_at));
                }
                Body::NonResident(NonResident {
                    run_list: &a[run_at..],
                    ..n
                })
            }
            // So does the value. A $DATA is refused, as its content; any other
            // holds nothing, so that it does not cost the record its $DATA.
            Body::Resident { value } => {
                let value_at = usize::from(le_u16(a, 0x14));
                let inside = value_at < contents_at;
                if inside && type_code == TYPE_DATA {
                    return Err(outside("value is outside it", value_at));
                }
                Body::Resident {
                    value: if inside { &[] } else { value },
                }
            }
        },
    })
}

/// The fields of a non-resident header, 0x40 bytes of which are in `a`.
fn non_resident(a: &[u8], flags: u16) -> Result<NonResident<'_>, AttributeError> {
    let start_vcn = le_u64(a, 0x10);
    let end_vcn = le_u64(a, 0x18);
    // The 0x48-byte header, with its total, holds for the first extent of a
    // compressed or sparse attribute.
    let has_total = start_vcn == 0 && flags & (ATTRIBUTE_COMPRESSED | ATTRIBUTE_SPARSE) != 0;
    if has_total && a.len() < NON_RESIDENT_HEADER_TOTAL {
        return Err(outside("header is too short", a.len()));
    }
    let order = |what, first, second| AttributeError::Order {
        what,
        first,
        second,
    };
    // `-1` as the end of an empty attribute makes `end + 1` wrap to 0.
    if start_vcn > end_vcn.wrapping_add(1) {
        return Err(order("starts after its end", start_vcn, end_vcn));
    }
    let (allocated, data, valid) = (le_u64(a, 0x28), le_u64(a, 0x30), le_u64(a, 0x38));
    if valid > data {
        return Err(order("valid size is over the data size", valid, data));
    }
    if data > allocated {
        return Err(order("data size is over the allocation", data, allocated));
    }
    let compression_unit = a[0x22];
    if compression_unit > MAX_COMPRESSION_UNIT {
        return Err(AttributeError::CompressionUnit {
            unit: compression_unit,
        });
    }
    Ok(NonResident {
        start_vcn,
        end_vcn,
        compression_unit,
        allocated,
        data,
        valid,
        total_allocated: has_total.then(|| le_u64(a, 0x40)),
        run_list: &[],
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const PLACEHOLDER: [u8; 2] = [0x07, 0x00];

    /// A resident attribute: type, id, name (UTF-16 bytes) and value.
    pub(crate) fn resident(type_code: u32, id: u16, name: &[u8], value: &[u8]) -> Vec<u8> {
        let name_at = RESIDENT_HEADER;
        let value_at = (name_at + name.len()).next_multiple_of(8);
        let length = (value_at + value.len()).next_multiple_of(8);
        let mut a = vec![0u8; length];
        a[0..4].copy_from_slice(&type_code.to_le_bytes());
        a[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        a[9] = (name.len() / 2) as u8;
        a[0x0A..0x0C].copy_from_slice(&(name_at as u16).to_le_bytes());
        a[0x0E..0x10].copy_from_slice(&id.to_le_bytes());
        a[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&(value_at as u16).to_le_bytes());
        a[name_at..name_at + name.len()].copy_from_slice(name);
        a[value_at..value_at + value.len()].copy_from_slice(value);
        a
    }

    /// A non-resident attribute with the clusters `start..=end`, sizes
    /// `allocated`, `data`, `valid` and the run list `runs` (terminated).
    pub(crate) fn non_resident_attribute(
        type_code: u32,
        name: &[u8],
        vcns: (u64, u64),
        sizes: (u64, u64, u64),
        runs: &[u8],
    ) -> Vec<u8> {
        let name_at = NON_RESIDENT_HEADER;
        let run_at = (name_at + name.len()).next_multiple_of(8);
        let length = (run_at + runs.len()).next_multiple_of(8);
        let mut a = vec![0u8; length];
        a[0..4].copy_from_slice(&type_code.to_le_bytes());
        a[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        a[8] = 1;
        a[9] = (name.len() / 2) as u8;
        a[0x0A..0x0C].copy_from_slice(&(name_at as u16).to_le_bytes());
        a[0x10..0x18].copy_from_slice(&vcns.0.to_le_bytes());
        a[0x18..0x20].copy_from_slice(&vcns.1.to_le_bytes());
        a[0x20..0x22].copy_from_slice(&(run_at as u16).to_le_bytes());
        a[0x28..0x30].copy_from_slice(&sizes.0.to_le_bytes());
        a[0x30..0x38].copy_from_slice(&sizes.1.to_le_bytes());
        a[0x38..0x40].copy_from_slice(&sizes.2.to_le_bytes());
        a[name_at..name_at + name.len()].copy_from_slice(name);
        a[run_at..run_at + runs.len()].copy_from_slice(runs);
        a
    }

    /// A sealed record of `record_bytes` holding `attributes` then the end
    /// marker, flags `flags`: the way the volume writes one.
    pub(crate) fn record(record_bytes: usize, flags: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut r = vec![0u8; record_bytes];
        r[0..4].copy_from_slice(b"FILE");
        let count = record_bytes / SECTOR + 1;
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&(count as u16).to_le_bytes());
        let first = (0x30 + 2 * count).next_multiple_of(8);
        r[0x14..0x16].copy_from_slice(&(first as u16).to_le_bytes());
        r[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        r[0x1C..0x20].copy_from_slice(&(record_bytes as u32).to_le_bytes());
        let mut at = first;
        for a in attributes {
            r[at..at + a.len()].copy_from_slice(a);
            at += a.len();
        }
        r[at..at + 4].copy_from_slice(&END_OF_ATTRIBUTES.to_le_bytes());
        r[0x18..0x1C].copy_from_slice(&((at + 8) as u32).to_le_bytes());
        seal(&mut r);
        r
    }

    /// Replaces each sector's last two bytes with the placeholder and keeps
    /// the originals in the array.
    pub(crate) fn seal(r: &mut [u8]) {
        r[0x30..0x32].copy_from_slice(&PLACEHOLDER);
        for sector in 0..r.len() / SECTOR {
            let end = sector * SECTOR + SECTOR - 2;
            let original = [r[end], r[end + 1]];
            r[0x32 + 2 * sector..0x34 + 2 * sector].copy_from_slice(&original);
            r[end..end + 2].copy_from_slice(&PLACEHOLDER);
        }
    }

    fn parse(r: Vec<u8>) -> Result<MftRecord, RecordError> {
        MftRecord::parse(7, r)
    }

    fn attributes(r: &[u8]) -> Result<Vec<Attribute<'_>>, AttributeError> {
        // The record is parsed by the caller; this re-walks the raw bytes.
        let header_first = usize::from(le_u16(r, 0x14));
        Attributes {
            record: r,
            used: usize::try_from(le_u32(r, 0x18)).unwrap(),
            at: header_first,
            previous_type: 0,
            done: false,
        }
        .collect()
    }

    fn plain() -> Vec<u8> {
        record(1024, FLAG_IN_USE, &[resident(0x10, 0, &[], &[1, 2, 3])])
    }

    /// `edit` a sealed record's bytes, then parse.
    fn edited(edit: impl FnOnce(&mut Vec<u8>)) -> Result<MftRecord, RecordError> {
        let mut r = plain();
        edit(&mut r);
        parse(r)
    }

    #[test]
    fn a_sealed_record_parses_and_reads_back_its_header() {
        let r = parse(record(1024, FLAG_IN_USE | FLAG_DIRECTORY, &[])).unwrap();
        assert_eq!(r.number, 7);
        assert!(r.header.in_use() && r.header.is_directory());
        assert_eq!(r.header.base, None);
        assert_eq!(r.header.first_attribute, 0x38);
        assert_eq!(r.header.stated_number, Some(0));
        assert_eq!(r.attributes().count(), 0);
    }

    #[test]
    fn a_record_that_states_another_records_number_is_refused() {
        let stating = |n: u32| edited(|r| r[0x2C..0x30].copy_from_slice(&n.to_le_bytes()));
        for own in [0, 7] {
            assert_eq!(stating(own).unwrap().header.stated_number, Some(own));
        }
        for stated in [6, 8, 7 << 16, u32::MAX] {
            assert_eq!(stating(stated), Err(RecordError::Number { stated }));
        }
        // A header without the field: the array lies there.
        let old = edited(|r| {
            r[4..6].copy_from_slice(&0x2Au16.to_le_bytes());
            r[0x2A..0x2C].copy_from_slice(&PLACEHOLDER);
            r[0x2C..0x30].copy_from_slice(&[1, 2, 3, 4]);
        });
        assert_eq!(old.unwrap().header.stated_number, None);
    }

    #[test]
    fn a_record_that_is_not_in_use_still_parses() {
        let r = parse(record(1024, 0, &[])).unwrap();
        assert!(!r.header.in_use());
    }

    #[test]
    fn a_base_reference_is_decoded() {
        let r = edited(|r| r[0x20..0x28].copy_from_slice(&((3u64 << 48) | 0x1234).to_le_bytes()))
            .unwrap();
        assert_eq!(r.header.base, Some((0x1234, 3)));
    }

    #[test]
    fn the_signature_decides_unused_baad_or_refused() {
        assert_eq!(edited(|r| r[0..4].fill(0)), Err(RecordError::Unused));
        assert_eq!(
            edited(|r| r[0..4].copy_from_slice(b"BAAD")),
            Err(RecordError::Baad)
        );
        assert_eq!(
            edited(|r| r[0..4].copy_from_slice(b"FIEL")),
            Err(RecordError::BadSignature { found: *b"FIEL" })
        );
    }

    #[test]
    fn a_record_not_a_power_of_two_of_512_to_4096_is_refused() {
        for bytes in [0, 256, 1000, 8192] {
            assert_eq!(parse(vec![0; bytes]), Err(RecordError::Size { bytes }));
        }
    }

    /// What the refusal says was wrong, for the refusals that carry a reason.
    fn why(r: Result<MftRecord, RecordError>) -> Option<&'static str> {
        match r {
            Err(RecordError::Usa { what, .. } | RecordError::HeaderSize { what, .. }) => Some(what),
            _ => None,
        }
    }

    #[test]
    fn the_update_sequence_array_is_even_after_0x2a_counted_and_ends_by_byte_510() {
        for offset in [0x2B, 0x28, 0] {
            let r = edited(|r| r[4..6].copy_from_slice(&(offset as u16).to_le_bytes()));
            assert_eq!(why(r), Some("is odd or before 0x2A"));
        }
        // One more value than the sectors: 3, not 0, 2 or 4.
        for count in [0u16, 2, 4] {
            let r = edited(|r| r[6..8].copy_from_slice(&count.to_le_bytes()));
            assert_eq!(
                why(r),
                Some("does not hold one value more than the sectors")
            );
        }
        // Offset and count valid in themselves; the array ends at 512.
        let r = edited(|r| r[4..6].copy_from_slice(&0x1FAu16.to_le_bytes()));
        assert_eq!(why(r), Some("ends past byte 510"));
    }

    #[test]
    fn a_torn_sector_is_refused_and_the_fixups_put_the_bytes_back() {
        assert_eq!(
            edited(|r| r[1022] = 0x55),
            Err(RecordError::TornWrite { sector: 1 })
        );
        let mut r = record(1024, FLAG_IN_USE, &[resident(0x10, 0, &[], &[1, 2, 3])]);
        // The originals the array holds are what must come back.
        for sector in 0..2 {
            r[0x32 + 2 * sector..0x34 + 2 * sector].copy_from_slice(&[0xAA, 0xBB]);
        }
        let parsed = parse(r).unwrap();
        assert_eq!(&parsed.bytes()[510..512], [0xAA, 0xBB]);
        assert_eq!(&parsed.bytes()[1022..1024], [0xAA, 0xBB]);
    }

    #[test]
    fn the_allocated_size_and_bytes_in_use_fit_the_record() {
        let r = edited(|r| r[0x1C..0x20].copy_from_slice(&512u32.to_le_bytes()));
        assert_eq!(why(r), Some("allocated size"));
        // Over the record, and under the first attribute and its end marker.
        for value in [1025u32, 0x38] {
            let r = edited(|r| r[0x18..0x1C].copy_from_slice(&value.to_le_bytes()));
            assert_eq!(why(r), Some("bytes in use"));
        }
    }

    #[test]
    fn the_first_attribute_is_aligned_after_the_array_and_after_0x2a() {
        for offset in [0x39u16, 0x28, 0x30] {
            assert_eq!(
                edited(|r| r[0x14..0x16].copy_from_slice(&offset.to_le_bytes())),
                Err(RecordError::FirstAttribute { offset })
            );
        }
    }

    #[test]
    fn a_resident_attribute_is_read_with_its_name_and_value() {
        let name = [b'$', 0, b'I', 0];
        let r = parse(record(1024, 1, &[resident(0x10, 5, &name, &[9, 8, 7])])).unwrap();
        let attrs: Vec<_> = r.attributes().collect::<Result<_, _>>().unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(
            (attrs[0].type_code, attrs[0].id, attrs[0].name),
            (0x10, 5, &name[..])
        );
        assert!(matches!(attrs[0].body, Body::Resident { value } if value.starts_with(&[9, 8, 7])));
    }

    #[test]
    fn a_non_resident_attribute_is_read_with_its_sizes_and_run_list() {
        let runs = [0x11, 4, 8, 0];
        let a = non_resident_attribute(0x80, &[], (0, 3), (4096, 4000, 4000), &runs);
        let r = parse(record(1024, 1, &[a])).unwrap();
        let attrs: Vec<_> = r.attributes().collect::<Result<_, _>>().unwrap();
        let Body::NonResident(n) = attrs[0].body else {
            panic!("resident")
        };
        assert_eq!(
            (n.start_vcn, n.end_vcn, n.allocated, n.data, n.valid),
            (0, 3, 4096, 4000, 4000)
        );
        assert_eq!(&n.run_list[..4], runs);
    }

    #[test]
    fn an_empty_non_resident_attribute_with_end_cluster_minus_one_is_accepted() {
        let a = non_resident_attribute(0x80, &[], (0, u64::MAX), (0, 0, 0), &[0]);
        assert!(
            parse(record(1024, 1, &[a]))
                .unwrap()
                .attributes()
                .all(|x| x.is_ok())
        );
    }

    /// An attribute whose bytes `edit` changes, in a record of its own.
    fn walk(
        attribute: Vec<u8>,
        edit: impl FnOnce(&mut Vec<u8>),
    ) -> Result<Vec<u32>, AttributeError> {
        let mut a = attribute;
        edit(&mut a);
        let r = record(1024, 1, &[a]);
        let r = parse(r).unwrap();
        r.attributes().map(|x| x.map(|a| a.type_code)).collect()
    }

    fn res() -> Vec<u8> {
        resident(0x10, 0, &[], &[1, 2, 3, 4])
    }

    fn nonres() -> Vec<u8> {
        non_resident_attribute(0x80, &[], (0, 3), (4096, 100, 100), &[0x11, 4, 8, 0])
    }

    #[test]
    fn an_attribute_length_under_16_or_unaligned_or_past_the_bytes_in_use_is_refused() {
        for length in [0u32, 8, 20, 4000] {
            assert_eq!(
                walk(res(), |a| a[4..8].copy_from_slice(&length.to_le_bytes())),
                Err(AttributeError::Length {
                    offset: 0x38,
                    length
                })
            );
        }
    }

    #[test]
    fn a_missing_end_marker_inside_the_bytes_in_use_is_refused() {
        let mut r = record(1024, 1, &[res()]);
        // Bytes in use end where the attribute does, leaving no room for it.
        let used = 0x38 + res().len();
        r[0x18..0x1C].copy_from_slice(&(used as u32).to_le_bytes());
        let r = parse(r).unwrap();
        assert_eq!(
            r.attributes().last(),
            Some(Err(AttributeError::NoEndMarker))
        );
    }

    #[test]
    fn an_end_marker_ends_the_attributes_and_hides_no_run_list() {
        let mut lost = res();
        lost[0..4].fill(0xFF);
        let r = parse(record(1024, 1, &[res(), lost, nonres()])).unwrap();
        assert!(r.attributes().all(|a| a.is_ok()));
        assert_eq!(r.attributes().count(), 1);
        let (lists, whole) = r.run_lists();
        assert_eq!((lists.len(), whole), (1, false));
        // Bytes in use that reach further, over no attribute, change nothing.
        let mut r = record(1024, 1, &[nonres()]);
        r[0x18..0x1C].copy_from_slice(&0x100u32.to_le_bytes());
        let r = parse(r).unwrap();
        let (lists, whole) = r.run_lists();
        assert_eq!((lists.len(), whole), (1, true));
    }

    #[test]
    fn an_attribute_with_no_room_for_its_header_is_refused() {
        let mut r = record(1024, 1, &[res()]);
        // The bytes in use end 8 bytes into the attribute.
        r[0x18..0x1C].copy_from_slice(&0x40u32.to_le_bytes());
        let r = parse(r).unwrap();
        assert_eq!(
            r.attributes().next(),
            Some(Err(AttributeError::Truncated { offset: 0x38 }))
        );
    }

    #[test]
    fn an_attribute_ending_past_the_bytes_in_use_is_refused_inside_the_record() {
        let mut r = record(1024, 1, &[res()]);
        // The attribute is 0x20 bytes; the bytes in use end 0x18 into it.
        r[0x18..0x1C].copy_from_slice(&0x50u32.to_le_bytes());
        let r = parse(r).unwrap();
        assert_eq!(
            r.attributes().next(),
            Some(Err(AttributeError::Length {
                offset: 0x38,
                length: 0x20
            }))
        );
    }

    #[test]
    fn an_attribute_type_of_zero_or_out_of_order_is_refused() {
        assert_eq!(
            walk(res(), |a| a[0..4].fill(0)),
            Err(AttributeError::TypeZero)
        );
        let r = record(1024, 1, &[nonres(), res()]);
        let r = parse(r).unwrap();
        assert_eq!(
            r.attributes().last(),
            Some(Err(AttributeError::TypeOrder {
                previous: 0x80,
                found: 0x10
            }))
        );
        // Equal types are not out of order.
        let r = parse(record(1024, 1, &[res(), res()])).unwrap();
        assert_eq!(r.attributes().filter(|a| a.is_ok()).count(), 2);
    }

    #[test]
    fn the_non_resident_byte_is_0_or_1() {
        assert_eq!(
            walk(res(), |a| a[8] = 2),
            Err(AttributeError::NonResidentFlag { value: 2 })
        );
    }

    /// What the refusal says was wrong, for the refusals that carry a reason.
    fn attr_why(r: Result<Vec<u32>, AttributeError>) -> Option<&'static str> {
        match r {
            Err(AttributeError::Outside { what, .. } | AttributeError::Order { what, .. }) => {
                Some(what)
            }
            _ => None,
        }
    }

    #[test]
    fn a_header_shorter_than_its_kind_is_refused() {
        let short = |attr: Vec<u8>, length: u32| {
            walk(attr, |a| {
                a.truncate(length as usize);
                a[4..8].copy_from_slice(&length.to_le_bytes());
            })
        };
        assert_eq!(attr_why(short(res(), 16)), Some("header is too short"));
        assert_eq!(attr_why(short(nonres(), 0x38)), Some("header is too short"));
    }

    #[test]
    fn a_resident_value_outside_its_attribute_is_refused() {
        let value_len = walk(res(), |a| {
            a[0x10..0x14].copy_from_slice(&200u32.to_le_bytes())
        });
        let value_at = walk(res(), |a| {
            a[0x14..0x16].copy_from_slice(&200u16.to_le_bytes())
        });
        assert_eq!(attr_why(value_len), Some("value is outside it"));
        assert_eq!(attr_why(value_at), Some("value is outside it"));
        // Inside the header, as a non-resident attribute whose flag was lost
        // reads, or inside the name.
        let content = |name: &[u8]| resident(0x80, 0, name, &[]);
        for (a, at) in [
            (content(&[]), 0),
            (content(&[]), 0x17),
            (content(b"n\0"), 0x19),
        ] {
            let inside = walk(a, |a| a[0x14] = at);
            assert_eq!(attr_why(inside), Some("value is outside it"));
        }
        // Any other then holds nothing, and what follows it is still read.
        let mut other = res();
        other[0x14] = 0x10;
        let r = parse(record(1024, 1, &[other, nonres()])).unwrap();
        let bodies: Vec<_> = r.attributes().map(|a| a.unwrap().body).collect();
        assert_eq!(bodies[0], Body::Resident { value: &[] });
        assert_eq!(bodies.len(), 2);
    }

    #[test]
    fn a_name_outside_its_attribute_or_inside_its_header_is_refused() {
        let named = || resident(0x10, 0, &[b'a', 0], &[1]);
        let long = walk(named(), |a| a[9] = 100);
        let early = walk(named(), |a| {
            a[0x0A..0x0C].copy_from_slice(&0x10u16.to_le_bytes())
        });
        assert_eq!(attr_why(long), Some("name is outside it"));
        assert_eq!(attr_why(early), Some("name is outside it"));
    }

    #[test]
    fn a_run_list_inside_the_header_or_the_name_or_past_the_end_is_refused() {
        let named = || {
            non_resident_attribute(
                0x80,
                &[b'a', 0, b'b', 0],
                (0, 3),
                (4096, 1, 1),
                &[0x11, 4, 8, 0],
            )
        };
        for run_at in [0x20u16, 0x42, 0x400] {
            let r = walk(named(), |a| {
                a[0x20..0x22].copy_from_slice(&run_at.to_le_bytes())
            });
            assert_eq!(attr_why(r), Some("run list is outside it"));
        }
    }

    #[test]
    fn the_start_cluster_is_not_past_the_end_cluster_plus_one() {
        let late = walk(nonres(), |a| {
            a[0x10..0x18].copy_from_slice(&5u64.to_le_bytes())
        });
        assert_eq!(attr_why(late), Some("starts after its end"));
        assert!(
            walk(nonres(), |a| a[0x10..0x18]
                .copy_from_slice(&4u64.to_le_bytes()))
            .is_ok()
        );
    }

    #[test]
    fn valid_data_and_allocated_sizes_are_in_order() {
        let cases = [
            (4096u64, 100u64, 101u64, "valid size is over the data size"),
            (99, 100, 100, "data size is over the allocation"),
        ];
        for (allocated, data, valid, what) in cases {
            let r = walk(nonres(), |a| {
                a[0x28..0x30].copy_from_slice(&allocated.to_le_bytes());
                a[0x30..0x38].copy_from_slice(&data.to_le_bytes());
                a[0x38..0x40].copy_from_slice(&valid.to_le_bytes());
            });
            assert_eq!(attr_why(r), Some(what));
        }
    }

    #[test]
    fn a_compression_unit_over_16_is_refused() {
        assert_eq!(
            walk(nonres(), |a| a[0x22] = 17),
            Err(AttributeError::CompressionUnit { unit: 17 })
        );
        assert!(walk(nonres(), |a| a[0x22] = 16).is_ok());
    }

    #[test]
    fn a_compressed_first_extent_has_the_longer_header_and_a_total() {
        let mut a = non_resident_attribute(0x80, &[], (0, 3), (4096, 100, 100), &[0; 16]);
        a[0x0C] = 1;
        a[0x20..0x22].copy_from_slice(&0x48u16.to_le_bytes());
        a[0x40..0x48].copy_from_slice(&2048u64.to_le_bytes());
        let r = parse(record(1024, 1, &[a])).unwrap();
        let attr = r.attributes().next().unwrap().unwrap();
        assert!(attr.is_compressed() && !attr.is_sparse() && !attr.is_encrypted());
        assert!(matches!(attr.body, Body::NonResident(n) if n.total_allocated == Some(2048)));
        // Shortened to 0x40 it no longer holds the total.
        let mut short = non_resident_attribute(0x80, &[], (0, 3), (4096, 100, 100), &[]);
        short.truncate(0x40);
        short[4..8].copy_from_slice(&0x40u32.to_le_bytes());
        short[0x0C] = 1;
        assert_eq!(attr_why(walk(short, |_| {})), Some("header is too short"));
    }

    #[test]
    fn the_walk_stops_after_its_first_error() {
        let r = parse(record(1024, 1, &[res(), res()])).unwrap();
        let mut bytes = r.bytes().to_vec();
        bytes[0x38 + 4..0x38 + 8].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            attributes(&bytes).unwrap_err(),
            AttributeError::Length {
                offset: 0x38,
                length: 0
            }
        );
        let mut walk = Attributes {
            record: &bytes,
            used: bytes.len(),
            at: 0x38,
            previous_type: 0,
            done: false,
        };
        assert!(walk.next().is_some_and(|x| x.is_err()));
        assert!(walk.next().is_none());
    }

    #[test]
    fn no_prefix_of_a_record_panics() {
        let whole = record(1024, 1, &[res(), nonres()]);
        for len in 0..=whole.len() {
            if let Ok(r) = parse(whole[..len].to_vec()) {
                r.attributes().for_each(drop);
            }
        }
    }
}
