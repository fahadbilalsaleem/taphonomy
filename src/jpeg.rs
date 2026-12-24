//! Whether bytes are one whole JPEG, by ITU-T T.81 alone (`ADR-0036`).
//!
//! The marker segments are parsed and every scan's entropy-coded data is
//! decoded as far as its codes and its block count; no image is produced.
//! Only baseline and extended sequential Huffman coding at 8 bits is
//! checked. Nothing here is sized by a value the evidence states, and no
//! file or filesystem is touched.
//!
//! A pass means the bytes parse as one JPEG. Parts of two photos of one
//! size and one set of tables can parse too.

use std::fmt;

/// Bytes from the start of image to the first scan header, at most. A
/// bound of this project's: ICC and XMP profiles span several segments.
pub const MAX_HEADER: u64 = 16 << 20;

/// Why the source gave no further byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stop {
    /// The image ends here.
    End,
    /// The evidence could not be read.
    Unreadable,
    /// The bound on one candidate is reached.
    TooLong,
    /// The bound on all candidates together is reached.
    WorkBound,
}

/// The bytes of one candidate, in order.
pub trait ByteSource {
    /// The next byte.
    fn byte(&mut self) -> Result<u8, Stop>;

    /// Offset of the byte [`Self::byte`] gives next.
    fn offset(&self) -> u64;
}

/// A source over bytes already in memory, starting at offset zero.
pub struct SliceSource<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> SliceSource<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
}

impl ByteSource for SliceSource<'_> {
    fn byte(&mut self) -> Result<u8, Stop> {
        let byte = *self.bytes.get(self.at).ok_or(Stop::End)?;
        self.at += 1;
        Ok(byte)
    }

    fn offset(&self) -> u64 {
        self.at as u64
    }
}

/// What a candidate that passed holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Whole {
    /// Bytes from the start of image to the end of image, both included.
    pub len: u64,
    pub width: u16,
    pub height: u16,
}

/// A coding this check does not decode. Such a file is never written.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unchecked {
    Progressive,
    Arithmetic,
    Lossless,
    Hierarchical,
    Precision,
    LinesLater,
    Components,
}

/// Why a candidate is not whole.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// A marker or segment breaks T.81's syntax.
    Malformed(&'static str),
    /// A marker stands where coded data is still owed.
    MarkerInScan(u8),
    /// A code no table defines, or a coefficient past a block's end.
    BadCode,
    /// The coded data holds fewer or more blocks than the frame requires.
    BlockCount,
    /// A restart marker is missing or out of order.
    Restart,
    /// The last scan is not followed by the end of image marker.
    NoEoi,
    NotChecked(Unchecked),
    HeaderTooLong,
    Stopped(Stop),
}

/// A candidate that did not pass.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reject {
    pub fault: Fault,
    /// Offset reached when the fault was found.
    pub at: u64,
    /// Offset the walk of the header segments reached: the first scan's
    /// data, or `at` where no scan was reached.
    pub header_end: u64,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed {what}"),
            Self::MarkerInScan(code) => write!(f, "marker {code:02x} in scan data"),
            Self::BadCode => f.write_str("invalid code in scan data"),
            Self::BlockCount => f.write_str("scan data does not hold the frame's blocks"),
            Self::Restart => f.write_str("restart marker missing or out of order"),
            Self::NoEoi => f.write_str("no end of image after the last scan"),
            Self::NotChecked(what) => f.write_str(match what {
                Unchecked::Progressive => "progressive",
                Unchecked::Arithmetic => "arithmetic coding",
                Unchecked::Lossless => "lossless",
                Unchecked::Hierarchical => "hierarchical",
                Unchecked::Precision => "sample precision other than 8 bits",
                Unchecked::LinesLater => "line count defined after the scan",
                Unchecked::Components => "more than four components",
            }),
            Self::HeaderTooLong => f.write_str("header longer than the bound"),
            Self::Stopped(Stop::End) => f.write_str("the image ends inside it"),
            Self::Stopped(Stop::Unreadable) => f.write_str("evidence unreadable"),
            Self::Stopped(Stop::TooLong) => f.write_str("longer than the bound"),
            Self::Stopped(Stop::WorkBound) => f.write_str("work bound reached"),
        }
    }
}

impl From<Stop> for Fault {
    fn from(stop: Stop) -> Self {
        Self::Stopped(stop)
    }
}

/// A Huffman table as T.81 Annex C derives it: codes of up to 9 bits by
/// lookup, longer ones by the largest code of each length.
#[derive(Clone, Copy)]
struct Table {
    /// `length << 8 | value`, or 0 where the code is longer.
    short: [u16; 512],
    largest: [i32; 17],
    /// Added to a code of this length to index `values`.
    offset: [i32; 17],
    values: [u8; 256],
}

impl Table {
    fn build(counts: &[u8; 16], values: [u8; 256]) -> Result<Self, Fault> {
        let mut table = Self {
            short: [0; 512],
            largest: [-1; 17],
            offset: [0; 17],
            values,
        };
        let (mut code, mut index) = (0i32, 0i32);
        for length in 1..=16 {
            let count = i32::from(counts[length - 1]);
            if code + count > 1 << length {
                return Err(Fault::Malformed("Huffman table"));
            }
            table.offset[length] = index - code;
            for _ in 0..count {
                if length <= 9 {
                    let first = (code << (9 - length)) as usize;
                    let entry = (length as u16) << 8 | u16::from(values[index as usize]);
                    table.short[first..first + (1 << (9 - length))].fill(entry);
                }
                code += 1;
                index += 1;
            }
            table.largest[length] = code - 1;
            code <<= 1;
        }
        Ok(table)
    }
}

/// The bits of one entropy-coded segment. Reading stops at a marker, which
/// is kept in `marker` (F.1.2.3).
struct Bits<'s, S> {
    source: &'s mut S,
    held: u32,
    count: u32,
    marker: Option<u8>,
}

impl<S: ByteSource> Bits<'_, S> {
    fn fill(&mut self) -> Result<(), Fault> {
        while self.count <= 24 && self.marker.is_none() {
            let mut byte = self.source.byte()?;
            if byte == 0xff {
                let mut next = self.source.byte()?;
                if next != 0 {
                    while next == 0xff {
                        next = self.source.byte()?;
                    }
                    self.marker = Some(next);
                    break;
                }
                byte = 0xff;
            }
            self.held |= u32::from(byte) << (24 - self.count);
            self.count += 8;
        }
        Ok(())
    }

    fn take(&mut self, length: u32) -> Result<(), Fault> {
        if length > self.count {
            self.fill()?;
        }
        if length > self.count {
            return Err(match self.marker {
                Some(0xd9) | None => Fault::BlockCount,
                Some(code) => Fault::MarkerInScan(code),
            });
        }
        self.held <<= length;
        self.count -= length;
        Ok(())
    }

    fn symbol(&mut self, table: &Table) -> Result<u8, Fault> {
        if self.count < 16 {
            self.fill()?;
        }
        let short = table.short[(self.held >> 23) as usize];
        if short != 0 {
            self.take(u32::from(short >> 8))?;
            return Ok(short as u8);
        }
        for length in 10..=16 {
            let code = (self.held >> (32 - length)) as i32;
            if code <= table.largest[length] {
                self.take(length as u32)?;
                return Ok(table.values[(code + table.offset[length]) as usize]);
            }
        }
        // Too few bits left to tell is a short scan, not a bad code.
        self.take(16)?;
        Err(Fault::BadCode)
    }

    /// One block: F.2.2.1 and F.2.2.2, values skipped.
    fn block(&mut self, dc: &Table, ac: &Table) -> Result<(), Fault> {
        let size = self.symbol(dc)?;
        if size > 11 {
            return Err(Fault::BadCode);
        }
        self.take(u32::from(size))?;
        let mut k = 1;
        while k < 64 {
            let value = self.symbol(ac)?;
            let (run, size) = (usize::from(value >> 4), u32::from(value & 15));
            match (run, size) {
                (0, 0) => break,
                (15, 0) => k += 16,
                (_, 0 | 11..) => return Err(Fault::BadCode),
                _ => {
                    self.take(size)?;
                    // Past 64, refused below.
                    k += run + 1;
                }
            }
        }
        if k > 64 {
            return Err(Fault::BadCode);
        }
        Ok(())
    }

    /// The marker ending this segment. Up to seven padding bits may remain.
    fn end(&mut self) -> Result<u8, Fault> {
        if self.count >= 8 {
            return Err(Fault::BlockCount);
        }
        self.count = 0;
        self.held = 0;
        if let Some(code) = self.marker.take() {
            return Ok(code);
        }
        marker(self.source).map_err(|fault| match fault {
            Fault::Malformed(_) => Fault::BlockCount,
            other => other,
        })
    }
}

/// The next marker's code, after any fill bytes (B.1.1.2).
fn marker(source: &mut impl ByteSource) -> Result<u8, Fault> {
    if source.byte()? != 0xff {
        return Err(Fault::Malformed("marker"));
    }
    loop {
        let code = source.byte()?;
        if code != 0xff {
            return Ok(code);
        }
    }
}

fn word(source: &mut impl ByteSource) -> Result<u16, Fault> {
    Ok(u16::from_be_bytes([source.byte()?, source.byte()?]))
}

#[derive(Clone, Copy, Default)]
struct Component {
    id: u8,
    h: u8,
    v: u8,
    quant: u8,
    scanned: bool,
}

#[derive(Default)]
struct Frame {
    width: u16,
    height: u16,
    count: usize,
    components: [Component; 4],
}

/// What the segments read so far define.
#[derive(Default)]
struct Header {
    /// DC tables 0 to 3, then AC tables 0 to 3.
    huffman: [Option<Table>; 8],
    quant: [bool; 4],
    restart: u16,
    frame: Option<Frame>,
}

impl Header {
    fn huffman(&mut self, source: &mut impl ByteSource, mut left: u16) -> Result<(), Fault> {
        let bad = Fault::Malformed("DHT segment");
        while left > 0 {
            left = left.checked_sub(17).ok_or(bad)?;
            let id = source.byte()?;
            if id >> 4 > 1 || id & 15 > 3 {
                return Err(bad);
            }
            let mut counts = [0u8; 16];
            for count in &mut counts {
                *count = source.byte()?;
            }
            let total: u16 = counts.iter().map(|&c| u16::from(c)).sum();
            if total > 256 {
                return Err(bad);
            }
            left = left.checked_sub(total).ok_or(bad)?;
            let mut values = [0u8; 256];
            for value in values.iter_mut().take(usize::from(total)) {
                *value = source.byte()?;
            }
            self.huffman[usize::from(id >> 4) * 4 + usize::from(id & 15)] =
                Some(Table::build(&counts, values)?);
        }
        Ok(())
    }

    /// DQT: only which tables exist matters here (B.2.4.1).
    fn quant(&mut self, source: &mut impl ByteSource, mut left: u16) -> Result<(), Fault> {
        let bad = Fault::Malformed("DQT segment");
        while left > 0 {
            let id = source.byte()?;
            if id >> 4 > 1 || id & 15 > 3 {
                return Err(bad);
            }
            let size = 64 << (id >> 4);
            left = left.checked_sub(1 + size).ok_or(bad)?;
            for _ in 0..size {
                source.byte()?;
            }
            self.quant[usize::from(id & 15)] = true;
        }
        Ok(())
    }

    /// The frame header (B.2.2, Table B.2).
    fn frame(&mut self, source: &mut impl ByteSource, length: u16) -> Result<(), Fault> {
        let bad = Fault::Malformed("frame header");
        if self.frame.is_some() || length < 6 {
            return Err(bad);
        }
        if source.byte()? != 8 {
            return Err(Fault::NotChecked(Unchecked::Precision));
        }
        let (height, width) = (word(source)?, word(source)?);
        let count = usize::from(source.byte()?);
        if width == 0 || count == 0 || usize::from(length) != 6 + 3 * count {
            return Err(bad);
        }
        if height == 0 {
            return Err(Fault::NotChecked(Unchecked::LinesLater));
        }
        if count > 4 {
            return Err(Fault::NotChecked(Unchecked::Components));
        }
        let mut frame = Frame {
            width,
            height,
            count,
            ..Frame::default()
        };
        for i in 0..count {
            let (id, sampling, quant) = (source.byte()?, source.byte()?, source.byte()?);
            let (h, v) = (sampling >> 4, sampling & 15);
            let repeated = frame.components[..i].iter().any(|c| c.id == id);
            if repeated || !(1..=4).contains(&h) || !(1..=4).contains(&v) || quant > 3 {
                return Err(bad);
            }
            frame.components[i] = Component {
                id,
                h,
                v,
                quant,
                scanned: false,
            };
        }
        self.frame = Some(frame);
        Ok(())
    }

    /// One scan header and its entropy-coded data. Returns the marker that
    /// follows, the header's end offset being given to `data_at`.
    fn scan(
        &mut self,
        source: &mut impl ByteSource,
        length: u16,
        data_at: &mut Option<u64>,
    ) -> Result<u8, Fault> {
        let bad = Fault::Malformed("scan header");
        let frame = self.frame.as_mut().ok_or(bad)?;
        let count = usize::from(source.byte()?);
        if !(1..=frame.count).contains(&count) || usize::from(length) != 4 + 2 * count {
            return Err(bad);
        }
        // For each component of the scan: frame index and table numbers.
        let mut parts = [(0usize, 0usize, 0usize); 4];
        for part in parts.iter_mut().take(count) {
            let (id, tables) = (source.byte()?, source.byte()?);
            let index = frame.components[..frame.count]
                .iter()
                .position(|c| c.id == id)
                .ok_or(bad)?;
            let component = &mut frame.components[index];
            let (dc, ac) = (usize::from(tables >> 4), usize::from(tables & 15));
            if component.scanned || !self.quant[usize::from(component.quant)] || dc > 3 || ac > 3 {
                return Err(bad);
            }
            component.scanned = true;
            *part = (index, dc, 4 + ac);
        }
        if (source.byte()?, source.byte()?, source.byte()?) != (0, 63, 0) {
            return Err(bad);
        }
        data_at.get_or_insert(source.offset());

        let parts = &parts[..count];
        let components = &frame.components;
        let widest = components[..frame.count].iter().map(|c| c.h).max();
        let tallest = components[..frame.count].iter().map(|c| c.v).max();
        let (h_max, v_max) = (
            u32::from(widest.ok_or(bad)?),
            u32::from(tallest.ok_or(bad)?),
        );
        let (x, y) = (u32::from(frame.width), u32::from(frame.height));
        let blocks = |index: usize| u32::from(components[index].h * components[index].v);
        // A scan of one component is its own blocks (A.2.2); several are
        // interleaved in units padded to whole MCUs (A.2.3, A.2.4).
        let units = if let [(index, ..)] = parts {
            let c = components[*index];
            (x * u32::from(c.h)).div_ceil(h_max).div_ceil(8)
                * (y * u32::from(c.v)).div_ceil(v_max).div_ceil(8)
        } else {
            if parts.iter().map(|&(i, ..)| blocks(i)).sum::<u32>() > 10 {
                return Err(bad);
            }
            x.div_ceil(8 * h_max) * y.div_ceil(8 * v_max)
        };

        let mut bits = Bits {
            source,
            held: 0,
            count: 0,
            marker: None,
        };
        let interval = u32::from(self.restart);
        let mut next_restart = 0;
        for unit in 0..units {
            if interval != 0 && unit != 0 && unit % interval == 0 {
                if bits.end()? != 0xd0 + next_restart {
                    return Err(Fault::Restart);
                }
                next_restart = (next_restart + 1) % 8;
            }
            for &(index, dc, ac) in parts {
                let (Some(dc), Some(ac)) = (&self.huffman[dc], &self.huffman[ac]) else {
                    return Err(bad);
                };
                let each = if parts.len() == 1 { 1 } else { blocks(index) };
                for _ in 0..each {
                    bits.block(dc, ac)?;
                }
            }
        }
        bits.end()
    }
}

/// Checks that `source` begins with one whole JPEG.
pub fn check(source: &mut impl ByteSource) -> Result<Whole, Reject> {
    let start = source.offset();
    let mut data_at = None;
    walk(source, start, &mut data_at).map_err(|fault| Reject {
        fault,
        at: source.offset(),
        header_end: data_at.unwrap_or(source.offset()),
    })
}

fn walk(
    source: &mut impl ByteSource,
    start: u64,
    data_at: &mut Option<u64>,
) -> Result<Whole, Fault> {
    if marker(source)? != 0xd8 {
        return Err(Fault::Malformed("start of image"));
    }
    let mut header = Header::default();
    let mut code = marker(source)?;
    loop {
        if data_at.is_none() && source.offset() - start > MAX_HEADER {
            return Err(Fault::HeaderTooLong);
        }
        let unchecked = match code {
            0xc2 => Some(Unchecked::Progressive),
            0xc3 => Some(Unchecked::Lossless),
            0xc5..=0xc7 | 0xde => Some(Unchecked::Hierarchical),
            0xc9..=0xcf => Some(Unchecked::Arithmetic),
            _ => None,
        };
        if let Some(what) = unchecked {
            return Err(Fault::NotChecked(what));
        }
        if !matches!(
            code,
            0xc0 | 0xc1 | 0xc4 | 0xda | 0xdb | 0xdd | 0xe0..=0xef | 0xfe
        ) {
            return Err(Fault::Malformed("marker"));
        }
        let length = word(source)?
            .checked_sub(2)
            .ok_or(Fault::Malformed("segment length"))?;
        match code {
            0xc0 | 0xc1 => header.frame(source, length)?,
            0xc4 => header.huffman(source, length)?,
            0xdb => header.quant(source, length)?,
            0xdd => {
                if length != 2 {
                    return Err(Fault::Malformed("DRI segment"));
                }
                header.restart = word(source)?;
            }
            0xda => {
                code = header.scan(source, length, data_at)?;
                let Some(frame) = &header.frame else {
                    return Err(Fault::Malformed("scan header"));
                };
                if frame.components[..frame.count].iter().all(|c| c.scanned) {
                    if code != 0xd9 {
                        return Err(Fault::NoEoi);
                    }
                    return Ok(Whole {
                        len: source.offset() - start,
                        width: frame.width,
                        height: frame.height,
                    });
                }
                continue;
            }
            _ => {
                for _ in 0..length {
                    source.byte()?;
                }
            }
        }
        code = marker(source)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_jpeg::{Spec, encode, marker_at, with_app1};

    fn run(bytes: &[u8]) -> Result<Whole, Reject> {
        check(&mut SliceSource::new(bytes))
    }

    fn fault(bytes: &[u8]) -> Fault {
        run(bytes).expect_err("rejected").fault
    }

    fn photo(seed: u64) -> Vec<u8> {
        encode(&Spec {
            seed,
            ..Spec::default()
        })
    }

    /// `jpeg` with the byte `add` bytes after the first `FF code` set.
    fn patched(jpeg: &[u8], code: u8, add: usize, value: u8) -> Vec<u8> {
        let mut out = jpeg.to_vec();
        let at = marker_at(jpeg, code) + add;
        out[at] = value;
        out
    }

    /// Offset of the first scan's coded data.
    fn data_at(jpeg: &[u8]) -> usize {
        let sos = marker_at(jpeg, 0xda);
        sos + 2 + usize::from(u16::from_be_bytes([jpeg[sos + 2], jpeg[sos + 3]]))
    }

    const SAMPLINGS: [&[(u8, u8)]; 7] = [
        &[(1, 1)],
        &[(2, 2)],
        &[(1, 1), (1, 1), (1, 1)],
        &[(2, 1), (1, 1), (1, 1)],
        &[(1, 2), (1, 1), (1, 1)],
        &[(2, 2), (1, 1), (1, 1)],
        &[(4, 1), (1, 1), (1, 1), (1, 1)],
    ];

    #[test]
    fn whole_photos_of_every_sampling_and_odd_sizes_pass() {
        for sampling in SAMPLINGS {
            for (width, height) in [(1, 1), (8, 8), (17, 9), (33, 40), (64, 48)] {
                for interleaved in [true, false] {
                    let mut bytes = encode(&Spec {
                        width,
                        height,
                        sampling,
                        interleaved,
                        ..Spec::default()
                    });
                    let len = bytes.len() as u64;
                    bytes.extend([0x55; 40]);
                    let whole = Whole { len, width, height };
                    assert_eq!(run(&bytes), Ok(whole), "{sampling:?} {interleaved}");
                }
            }
        }
    }

    /// A frame one block row taller or shorter than its data is refused.
    #[test]
    fn the_block_count_must_be_the_frames() {
        for sampling in SAMPLINGS {
            for interleaved in [true, false] {
                let spec = Spec {
                    width: 64,
                    height: 64,
                    sampling,
                    interleaved,
                    ..Spec::default()
                };
                let bytes = encode(&spec);
                for height in [32, 96] {
                    let lied = patched(&bytes, 0xc0, 6, height);
                    assert!(run(&lied).is_err(), "{sampling:?} {interleaved} {height}");
                }
            }
        }
    }

    #[test]
    fn extended_sequential_is_checked_too() {
        let bytes = photo(1);
        assert!(run(&patched(&bytes, 0xc0, 1, 0xc1)).is_ok());
    }

    #[test]
    fn restart_markers_must_come_in_order() {
        for (restart, interleaved) in [(1, true), (3, true), (2, false)] {
            let bytes = encode(&Spec {
                width: 80,
                height: 80,
                restart,
                interleaved,
                ..Spec::default()
            });
            assert!(run(&bytes).is_ok(), "{restart} {interleaved}");
            let second = marker_at(&bytes, 0xd1);
            assert_eq!(fault(&patched(&bytes, 0xd1, 1, 0xd2)), Fault::Restart);
            let mut missing = bytes.clone();
            missing.drain(second..second + 2);
            assert!(run(&missing).is_err());
            let mut early = bytes.clone();
            early.splice(second - 3..second - 3, [0xff, 0xd1]);
            assert!(run(&early).is_err());
        }
    }

    #[test]
    fn a_restart_marker_no_interval_announced_is_refused() {
        let mut bytes = photo(1);
        let at = data_at(&bytes) + 20;
        bytes.splice(at..at, [0xff, 0xd0]);
        assert_eq!(fault(&bytes), Fault::MarkerInScan(0xd0));
    }

    #[test]
    fn a_photo_cut_short_is_refused() {
        let bytes = photo(1);
        let cut = bytes.len() / 2;
        assert_eq!(fault(&bytes[..cut]), Fault::Stopped(Stop::End));
        let zeros = [&bytes[..cut], &[0; 4096]].concat();
        assert!(run(&zeros).is_err());
        let next = [&bytes[..cut], &photo(2)].concat();
        assert_eq!(fault(&next), Fault::MarkerInScan(0xd8));
        assert_eq!(
            fault(&[&bytes[..cut], &[0xff, 0xd9]].concat()),
            Fault::BlockCount
        );
    }

    #[test]
    fn a_damaged_photo_is_refused() {
        let spec = |seed| Spec {
            width: 160,
            height: 160,
            seed,
            ..Spec::default()
        };
        let (a, b) = (encode(&spec(1)), encode(&spec(2)));
        let at = data_at(&a) + 200;
        for fill in [vec![0; 512], b[1024..1536].to_vec(), vec![0xa7; 512]] {
            let mut damaged = a.clone();
            damaged[at..at + 512].copy_from_slice(&fill);
            assert!(run(&damaged).is_err());
        }
        let removed = [&a[..at], &a[at + 512..]].concat();
        assert!(run(&removed).is_err());
    }

    #[test]
    fn coded_data_after_the_last_block_is_refused() {
        let bytes = photo(1);
        let mut extra = bytes[..bytes.len() - 2].to_vec();
        extra.extend([0x12, 0x34, 0xff, 0xd9]);
        assert_eq!(fault(&extra), Fault::BlockCount);
        let mut no_eoi = bytes.clone();
        *no_eoi.last_mut().expect("bytes") = 0xfe;
        assert_eq!(fault(&no_eoi), Fault::NoEoi);
    }

    #[test]
    fn other_codings_are_named_and_not_checked() {
        let bytes = photo(1);
        for (code, what) in [
            (0xc2, Unchecked::Progressive),
            (0xc3, Unchecked::Lossless),
            (0xc5, Unchecked::Hierarchical),
            (0xc9, Unchecked::Arithmetic),
            (0xcc, Unchecked::Arithmetic),
            (0xde, Unchecked::Hierarchical),
        ] {
            let other = patched(&bytes, 0xc0, 1, code);
            assert_eq!(fault(&other), Fault::NotChecked(what), "{code:02x}");
        }
        let precision = patched(&bytes, 0xc0, 4, 12);
        assert_eq!(fault(&precision), Fault::NotChecked(Unchecked::Precision));
        let mut lines = patched(&bytes, 0xc0, 5, 0);
        lines[marker_at(&bytes, 0xc0) + 6] = 0;
        assert_eq!(fault(&lines), Fault::NotChecked(Unchecked::LinesLater));
        let five = encode(&Spec {
            sampling: &[(1, 1); 5],
            interleaved: false,
            ..Spec::default()
        });
        assert_eq!(fault(&five), Fault::NotChecked(Unchecked::Components));
    }

    #[test]
    fn broken_headers_are_malformed() {
        let bytes = photo(1);
        let sof = marker_at(&bytes, 0xc0);
        let sos = marker_at(&bytes, 0xda);
        let dht = marker_at(&bytes, 0xc4);
        let dqt = marker_at(&bytes, 0xdb);
        for (at, value, what) in [
            (1, 0xd0, "start of image"),
            (dqt, 0x00, "marker"),
            (dqt + 1, 0x01, "marker"),
            (dqt + 3, 1, "segment length"),
            (dqt + 3, 66, "DQT segment"),
            (dqt + 4, 0x20, "DQT segment"),
            (dqt + 4, 0x04, "DQT segment"),
            (dht + 3, 10, "DHT segment"),
            (dht + 3, 30, "DHT segment"),
            (dht + 4, 0x20, "DHT segment"),
            (dht + 4, 0x04, "DHT segment"),
            (dht + 5, 255, "DHT segment"),
            (sof + 3, 16, "frame header"),
            (sof + 8, 0, "frame header"),
            (sof + 9, 2, "frame header"),
            (sof + 11, 0x02, "frame header"),
            (sof + 11, 0x20, "frame header"),
            (sof + 11, 0x52, "frame header"),
            (sof + 12, 4, "frame header"),
            (sof + 13, 1, "frame header"),
            // A quantisation table no DQT defined.
            (sof + 12, 1, "scan header"),
            (sos + 3, 13, "scan header"),
            (sos + 4, 0, "scan header"),
            (sos + 4, 4, "scan header"),
            (sos + 5, 9, "scan header"),
            (sos + 6, 0x40, "scan header"),
            (sos + 6, 0x04, "scan header"),
            // A Huffman table no DHT defined.
            (sos + 6, 0x22, "scan header"),
            (sos + 7, 1, "scan header"),
            (sos + 11, 1, "scan header"),
            (sos + 12, 62, "scan header"),
            (sos + 13, 1, "scan header"),
        ] {
            let mut broken = bytes.clone();
            broken[at] = value;
            assert_eq!(fault(&broken), Fault::Malformed(what), "{at} {value}");
        }
        // Three codes of one bit, the segment's total kept.
        let over = patched(&patched(&bytes, 0xc4, 5, 3), 0xc4, 7, 2);
        assert_eq!(fault(&over), Fault::Malformed("Huffman table"));
        let width = patched(&patched(&bytes, 0xc0, 7, 0), 0xc0, 8, 0);
        assert_eq!(fault(&width), Fault::Malformed("frame header"));
        // Ten blocks an MCU is the most (B.2.3).
        let big = encode(&Spec {
            sampling: &[(4, 2), (2, 1), (1, 1)],
            ..Spec::default()
        });
        assert_eq!(fault(&big), Fault::Malformed("scan header"));
        let twice = [&bytes[..sos], &bytes[sof..]].concat();
        assert_eq!(fault(&twice), Fault::Malformed("frame header"));
        let no_frame = [&bytes[..sof], &bytes[sos..]].concat();
        assert_eq!(fault(&no_frame), Fault::Malformed("scan header"));
        let restarts = encode(&Spec {
            restart: 1,
            ..Spec::default()
        });
        let long = patched(&restarts, 0xdd, 3, 5);
        assert_eq!(fault(&long), Fault::Malformed("DRI segment"));
        // More symbols than a table holds, in code counts that fit.
        let mut many = vec![0xff, 0xd8, 0xff, 0xc4, 2, 17, 0];
        many.extend([0; 14].into_iter().chain([255, 255]));
        many.resize(many.len() + 510, 0);
        assert_eq!(fault(&many), Fault::Malformed("DHT segment"));
    }

    #[test]
    fn every_component_is_scanned_exactly_once() {
        let bytes = encode(&Spec {
            interleaved: false,
            ..Spec::default()
        });
        let first = marker_at(&bytes, 0xda);
        let second = first + 2 + marker_at(&bytes[first + 2..], 0xda);
        let short = [&bytes[..second], &[0xff, 0xd9]].concat();
        assert_eq!(fault(&short), Fault::Malformed("marker"));
        let again = [&bytes[..second], &bytes[first..]].concat();
        assert_eq!(fault(&again), Fault::Malformed("scan header"));
    }

    /// DC categories stop at 11 and AC at 10 (Tables F.1, F.2), and no
    /// coefficient or run passes a block's end.
    #[test]
    fn values_outside_a_block_are_refused() {
        // One gray block; the DHT for class `id` is replaced by one code,
        // "0", for `value`.
        let with = |id: u8, value: u8, data: &[u8]| {
            let bytes = encode(&Spec {
                width: 8,
                height: 8,
                sampling: &[(1, 1)],
                ..Spec::default()
            });
            let sos = marker_at(&bytes, 0xda);
            let mut table = vec![0xff, 0xc4, 0, 20, id, 1];
            table.extend([0; 15]);
            table.push(value);
            let mut out = [&bytes[..sos], &table, &bytes[sos..data_at(&bytes)]].concat();
            out.extend_from_slice(data);
            out.extend([0xff, 0xd9]);
            fault(&out)
        };
        let zeros = [0; 64];
        assert_eq!(with(0x00, 12, &zeros), Fault::BadCode);
        for symbol in [0x0b, 0x10, 0xf1] {
            assert_eq!(with(0x10, symbol, &zeros), Fault::BadCode, "{symbol:02x}");
        }
        assert_eq!(with(0x10, 0xf0, &zeros), Fault::BadCode);
        // A code the one-code table does not define.
        assert_eq!(with(0x00, 0, &[0x80, 0, 0, 0]), Fault::BadCode);
    }

    #[test]
    fn the_header_is_bounded() {
        let mut bytes = photo(1);
        let filler = vec![0; 65_000];
        for _ in 0..(MAX_HEADER / 65_000) + 1 {
            bytes = with_app1(&bytes, &filler);
        }
        assert_eq!(fault(&bytes), Fault::HeaderTooLong);
    }

    /// The thumbnail in a parent's APP1 is stepped over with its segment,
    /// and the reject of a parent says where its header ends.
    #[test]
    fn a_thumbnail_is_skipped_inside_its_segment() {
        let parent = with_app1(&photo(1), &photo(2));
        assert_eq!(run(&parent).expect("whole").len, parent.len() as u64);
        let cut = run(&parent[..parent.len() - 30]).expect_err("cut");
        assert_eq!(
            cut.header_end,
            data_at(&parent[photo(2).len() + 6..]) as u64 + photo(2).len() as u64 + 6
        );
        let progressive = patched(&photo(1), 0xc0, 1, 0xc2);
        let parent = with_app1(&progressive, &photo(2));
        let reject = run(&parent).expect_err("not checked");
        assert!(reject.header_end > 6 + photo(2).len() as u64);
    }

    #[test]
    fn a_false_start_is_refused() {
        assert_eq!(fault(&[0xff, 0xd8, 0xff, 0xd9]), Fault::Malformed("marker"));
        let noise = [&[0xff, 0xd8, 0xff][..], &[0x5a; 100]].concat();
        assert_eq!(fault(&noise), Fault::Malformed("marker"));
        // Fill bytes before a marker are allowed (B.1.1.2).
        let mut filled = photo(1);
        let eoi = filled.len() - 2;
        filled.splice(eoi..eoi, [0xff, 0xff]);
        filled.splice(2..2, [0xff, 0xff]);
        assert_eq!(run(&filled).expect("whole").len, filled.len() as u64);
    }

    /// Hostile input ends in a verdict: every prefix, and every byte
    /// changed, of a photo with restart markers and several scans.
    #[test]
    fn no_prefix_or_changed_byte_panics() {
        for interleaved in [true, false] {
            let bytes = encode(&Spec {
                width: 24,
                height: 24,
                restart: 1,
                interleaved,
                ..Spec::default()
            });
            for end in 0..bytes.len() {
                assert!(run(&bytes[..end]).is_err(), "{end}");
            }
            for at in 0..bytes.len() {
                for value in [0x00, 0x01, 0x7f, 0xff, bytes[at] ^ 0x10] {
                    let mut changed = bytes.clone();
                    changed[at] = value;
                    let _ = run(&changed);
                }
            }
        }
        let mut huge = photo(1);
        for add in 5..9 {
            huge = patched(&huge, 0xc0, add, 0xff);
        }
        assert!(run(&huge).is_err());
    }
}
