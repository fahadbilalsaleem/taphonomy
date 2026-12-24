//! LZNT1, the form NTFS compresses a unit in (\[MS-XCA\] 2.5), as `ADR-0040`
//! Decision B reads it.
//!
//! The clusters of a deleted file may hold anything by now, so every chunk is
//! checked and nothing is repaired.

/// The bytes a chunk gives, all but a last one.
const CHUNK: usize = 4096;

/// Writes the first `want` bytes (at most `out.len()`) of the unit in `input`
/// to `out`, and zeros after them. `None` if the unit does not decompress.
/// Chunks past those bytes are not examined.
pub fn decompress(input: &[u8], want: usize, out: &mut [u8]) -> Option<()> {
    let want = want.min(out.len());
    out.fill(0);
    let mut chunk = [0u8; CHUNK];
    let (mut at, mut done) = (0, 0);
    while done < want {
        let header = word(input, at)?;
        // The signature; an end of buffer, all zero, fails here too.
        if header >> 12 & 7 != 3 {
            return None;
        }
        let end = at + usize::from(header & 0x0FFF) + 3;
        let body = input.get(at + 2..end)?;
        let data = if header & 0x8000 == 0 {
            body
        } else {
            let length = expand(body, &mut chunk)?;
            &chunk[..length]
        };
        let take = data.len().min(want - done);
        out[done..done + take].copy_from_slice(&data[..take]);
        done += take;
        if data.len() < CHUNK && done < want {
            return None;
        }
        at = end;
    }
    Some(())
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    let pair = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([pair[0], pair[1]]))
}

/// The bytes one compressed chunk gives; a word refers only to them.
fn expand(body: &[u8], chunk: &mut [u8; CHUNK]) -> Option<usize> {
    let (mut at, mut done) = (0, 0);
    while at < body.len() {
        let flags = body[at];
        at += 1;
        for bit in 0..8 {
            if at == body.len() {
                break;
            }
            if flags >> bit & 1 == 0 {
                *chunk.get_mut(done)? = body[at];
                at += 1;
                done += 1;
                continue;
            }
            let pair = word(body, at)?;
            at += 2;
            // The further into the chunk, the more bits say how far back.
            let mut far = 4;
            while far < 12 && (1 << far) < done {
                far += 1;
            }
            let back = usize::from(pair >> (16 - far)) + 1;
            let length = usize::from(pair & (0xFFFF >> far)) + 3;
            if back > done || length > CHUNK - done {
                return None;
            }
            // Byte by byte: a word may copy what it is writing.
            for _ in 0..length {
                chunk[done] = chunk[done - back];
                done += 1;
            }
        }
    }
    Some(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [MS-XCA] 3.3: the compressed bytes and the 142 they stand for.
    const EXAMPLE: [u8; 59] = [
        0x38, 0xb0, 0x88, 0x46, 0x23, 0x20, 0x00, 0x20, //
        0x47, 0x20, 0x41, 0x00, 0x10, 0xa2, 0x47, 0x01, //
        0xa0, 0x45, 0x20, 0x44, 0x00, 0x08, 0x45, 0x01, //
        0x50, 0x79, 0x00, 0xc0, 0x45, 0x20, 0x05, 0x24, //
        0x13, 0x88, 0x05, 0xb4, 0x02, 0x4a, 0x44, 0xef, //
        0x03, 0x58, 0x02, 0x8c, 0x09, 0x16, 0x01, 0x48, //
        0x45, 0x00, 0xbe, 0x00, 0x9e, 0x00, 0x04, 0x01, //
        0x18, 0x90, 0x00,
    ];
    const TEXT: &[u8] = b"F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# \
E D D E E F# D E F# G F# D E F# G F# E D E A F# F# G A A G F# E D D E F# E D D\0";

    fn chunk(compressed: bool, body: &[u8]) -> Vec<u8> {
        let flag = if compressed { 0x8000 } else { 0 };
        let header = 0x3000 | flag | (body.len() - 1) as u16;
        [&header.to_le_bytes(), body].concat()
    }

    fn run(input: &[u8], want: usize) -> Option<Vec<u8>> {
        // Dirty, so that what is not written shows.
        let mut out = vec![0xEE; 3 * CHUNK];
        decompress(input, want, &mut out).map(|()| out)
    }

    /// `a`, then a word one byte back of `length` bytes.
    fn repeated(length: usize) -> Vec<u8> {
        let pair = (length - 3) as u16;
        let [low, high] = pair.to_le_bytes();
        chunk(true, &[0b10, b'a', low, high])
    }

    #[test]
    fn the_ms_xca_example_decompresses() {
        assert_eq!(TEXT.len(), 142);
        let out = run(&EXAMPLE, 142).unwrap();
        assert_eq!(&out[..142], TEXT);
        assert!(out[142..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn an_uncompressed_chunk_is_copied_and_a_full_one_is_followed() {
        let first: Vec<u8> = (0..CHUNK).map(|i| (i % 251) as u8).collect();
        let input = [chunk(false, &first), chunk(false, b"tail")].concat();
        let out = run(&input, CHUNK + 4).unwrap();
        assert_eq!(&out[..CHUNK], first);
        assert_eq!(&out[CHUNK..CHUNK + 4], b"tail");
        assert!(out[CHUNK + 4..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn nothing_wanted_reads_nothing_and_no_more_than_wanted_is_written() {
        assert!(run(&[], 0).unwrap().iter().all(|&byte| byte == 0));
        // What follows the wanted bytes is no chunk, and is not read.
        let input = [chunk(false, b"abcdef"), vec![0xFF; 4]].concat();
        let out = run(&input, 3).unwrap();
        assert_eq!(&out[..6], b"abc\0\0\0");
        let mut small = [0u8; 2];
        assert_eq!(decompress(&input, 9, &mut small), Some(()));
        assert_eq!(&small, b"ab");
    }

    #[test]
    fn a_word_before_its_chunks_start_is_refused() {
        // Nothing before it at all.
        assert_eq!(run(&chunk(true, &[0b1, 0, 0]), 3), None);
        // Two back with one byte of its own.
        assert_eq!(run(&chunk(true, &[0b10, b'a', 0x00, 0x10]), 4), None);
        // The chunk before does not count.
        let input = [repeated(CHUNK - 1), chunk(true, &[0b1, 0, 0])].concat();
        assert!(run(&input, CHUNK).is_some());
        assert_eq!(run(&input, CHUNK + 3), None);
    }

    #[test]
    fn a_chunk_past_the_input_over_4096_or_of_another_signature_is_refused() {
        let whole = chunk(false, b"abcd");
        assert!(run(&whole, 4).is_some());
        assert_eq!(run(&whole[..whole.len() - 1], 3), None);
        let mut other = whole.clone();
        other[1] ^= 0x10;
        assert_eq!(run(&other, 4), None);
        let out = run(&repeated(CHUNK - 1), CHUNK).unwrap();
        assert!(out[..CHUNK].iter().all(|&byte| byte == b'a'));
        assert_eq!(run(&repeated(CHUNK), CHUNK), None);
        // A literal past the 4096th byte.
        let mut body = repeated(CHUNK - 1)[2..].to_vec();
        body.push(b'b');
        assert_eq!(run(&chunk(true, &body), CHUNK), None);
    }

    #[test]
    fn a_cut_word_and_an_early_end_are_refused() {
        assert_eq!(run(&chunk(true, &[0b10, b'a', 0x00]), 1), None);
        let full = chunk(false, &[7; CHUNK]);
        for tail in [&[][..], &[0][..], &[0, 0][..]] {
            let input = [&full, tail].concat();
            assert!(run(&input, CHUNK).is_some());
            assert_eq!(run(&input, CHUNK + 1), None);
        }
    }

    #[test]
    fn a_short_chunk_is_accepted_only_where_it_reaches_the_wanted_length() {
        for short in [chunk(false, b"abc"), chunk(true, &[0, b'a', b'b', b'c'])] {
            // Followed by a good chunk: still refused.
            let input = [short, chunk(false, b"d")].concat();
            assert_eq!(&run(&input, 3).unwrap()[..3], b"abc");
            assert_eq!(&run(&input, 2).unwrap()[..3], b"ab\0");
            assert_eq!(run(&input, 4), None);
        }
    }
}
