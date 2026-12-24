//! A baseline JPEG encoder for tests: T.81 K.3's example Huffman tables and
//! chosen coefficients. Every byte of every test photo comes from here.

#![allow(dead_code)]

/// What to encode. `sampling` holds each component's `(H, V)`.
pub struct Spec<'a> {
    pub width: u16,
    pub height: u16,
    pub sampling: &'a [(u8, u8)],
    /// Restart interval in MCUs, or 0 for none.
    pub restart: u16,
    /// One scan for all components, or one scan each.
    pub interleaved: bool,
    pub seed: u64,
}

impl Default for Spec<'_> {
    fn default() -> Self {
        Self {
            width: 33,
            height: 40,
            sampling: &[(2, 2), (1, 1), (1, 1)],
            restart: 0,
            interleaved: true,
            seed: 1,
        }
    }
}

struct Table {
    bits: &'static str,
    values: &'static str,
}

/// DC then AC, luminance then chrominance (K.3.3).
const TABLES: [Table; 4] = [
    Table {
        bits: "00010501010101010100000000000000",
        values: "000102030405060708090a0b",
    },
    Table {
        bits: "0002010303020403050504040000017d",
        values: "0102030004110512213141061351610722711432\
                 8191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435\
                 363738393a434445464748494a535455565758595a636465666768696a737475\
                 767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2\
                 b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6\
                 e7e8e9eaf1f2f3f4f5f6f7f8f9fa",
    },
    Table {
        bits: "00030101010101010101010000000000",
        values: "000102030405060708090a0b",
    },
    Table {
        bits: "00020102040403040705040400010277",
        values: "000102031104052131061241510761711322328108144291a1b1c109233352f0\
                 156272d10a162434e125f11718191a262728292a35363738393a434445464748\
                 494a535455565758595a636465666768696a737475767778797a828384858687\
                 88898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3\
                 c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8\
                 f9fa",
    },
];

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// `(code, length)` for each value, as Annex C derives them.
fn codes(table: &Table) -> [(u32, u32); 256] {
    let (bits, values) = (hex(table.bits), hex(table.values));
    let mut out = [(0, 0); 256];
    let (mut code, mut index) = (0, 0);
    for (length, &count) in (1u32..).zip(&bits) {
        for _ in 0..count {
            out[usize::from(values[index])] = (code, length);
            code += 1;
            index += 1;
        }
        code <<= 1;
    }
    out
}

struct Writer {
    out: Vec<u8>,
    held: u64,
    count: u32,
}

impl Writer {
    fn put(&mut self, value: u32, length: u32) {
        self.held = self.held << length | u64::from(value) & ((1 << length) - 1);
        self.count += length;
        while self.count >= 8 {
            self.count -= 8;
            let byte = (self.held >> self.count) as u8;
            self.out.push(byte);
            if byte == 0xff {
                self.out.push(0);
            }
        }
    }

    /// Pads with 1-bits to a byte (B.1.1.5 note 1).
    fn pad(&mut self) {
        if self.count > 0 {
            self.put(0xff, 8 - self.count);
        }
    }

    fn segment(&mut self, marker: u8, payload: &[u8]) {
        self.out.extend([0xff, marker]);
        self.out.extend((payload.len() as u16 + 2).to_be_bytes());
        self.out.extend_from_slice(payload);
    }
}

fn category(value: i32) -> u32 {
    32 - value.unsigned_abs().leading_zeros()
}

fn amplitude(value: i32) -> u32 {
    (if value < 0 { value - 1 } else { value }) as u32
}

fn next(state: &mut u64, below: u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state % below
}

pub fn encode(spec: &Spec<'_>) -> Vec<u8> {
    let codes: Vec<_> = TABLES.iter().map(codes).collect();
    let mut w = Writer {
        out: vec![0xff, 0xd8],
        held: 0,
        count: 0,
    };
    let mut quant = vec![1u8; 65];
    quant[0] = 0;
    w.segment(0xdb, &quant);
    for (id, table) in [0x00, 0x10, 0x01, 0x11].into_iter().zip(&TABLES) {
        let payload = [vec![id], hex(table.bits), hex(table.values)].concat();
        w.segment(0xc4, &payload);
    }
    let count = spec.sampling.len();
    let mut frame = vec![8];
    frame.extend(spec.height.to_be_bytes());
    frame.extend(spec.width.to_be_bytes());
    frame.push(count as u8);
    for (i, &(h, v)) in spec.sampling.iter().enumerate() {
        frame.extend([i as u8 + 1, h << 4 | v, 0]);
    }
    w.segment(0xc0, &frame);
    if spec.restart > 0 {
        w.segment(0xdd, &spec.restart.to_be_bytes());
    }

    let h_max = spec.sampling.iter().map(|s| u32::from(s.0)).max().unwrap();
    let v_max = spec.sampling.iter().map(|s| u32::from(s.1)).max().unwrap();
    let (x, y) = (u32::from(spec.width), u32::from(spec.height));
    let scans: Vec<Vec<usize>> = if spec.interleaved {
        vec![(0..count).collect()]
    } else {
        (0..count).map(|i| vec![i]).collect()
    };
    let mut state = spec.seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    for scan in scans {
        let mut header = vec![scan.len() as u8];
        for &i in &scan {
            header.extend([i as u8 + 1, if i == 0 { 0x00 } else { 0x11 }]);
        }
        header.extend([0, 63, 0]);
        w.segment(0xda, &header);

        let units = if let [i] = scan[..] {
            let (h, v) = spec.sampling[i];
            (x * u32::from(h)).div_ceil(h_max).div_ceil(8)
                * (y * u32::from(v)).div_ceil(v_max).div_ceil(8)
        } else {
            x.div_ceil(8 * h_max) * y.div_ceil(8 * v_max)
        };
        let mut previous = [0i32; 8];
        for unit in 0..units {
            let interval = u32::from(spec.restart);
            if interval > 0 && unit > 0 && unit % interval == 0 {
                w.pad();
                w.out
                    .extend([0xff, 0xd0 + ((unit / interval - 1) % 8) as u8]);
                previous = [0; 8];
            }
            for &i in &scan {
                let (h, v) = spec.sampling[i];
                let blocks = if scan.len() == 1 { 1 } else { h * v };
                let set = if i == 0 { 0 } else { 2 };
                for _ in 0..blocks {
                    let value = next(&mut state, 401) as i32 - 200;
                    let difference = value - previous[i];
                    previous[i] = value;
                    let (code, length) = codes[set][category(difference) as usize];
                    w.put(code, length);
                    w.put(amplitude(difference), category(difference));
                    let mut k = 1;
                    for _ in 0..next(&mut state, 12) {
                        let run = next(&mut state, 8) as usize;
                        if k + run > 63 {
                            break;
                        }
                        k += run + 1;
                        let magnitude = 1 + next(&mut state, 40) as i32;
                        let value = if next(&mut state, 2) == 0 {
                            magnitude
                        } else {
                            -magnitude
                        };
                        let symbol = run * 16 + category(value) as usize;
                        let (code, length) = codes[set + 1][symbol];
                        w.put(code, length);
                        w.put(amplitude(value), category(value));
                    }
                    if k <= 63 {
                        let (code, length) = codes[set + 1][0];
                        w.put(code, length);
                    }
                }
            }
        }
        w.pad();
    }
    w.out.extend([0xff, 0xd9]);
    w.out
}

/// `jpeg` with an APP1 segment holding `payload` right after its start.
pub fn with_app1(jpeg: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = jpeg[..2].to_vec();
    out.extend([0xff, 0xe1]);
    out.extend((payload.len() as u16 + 2).to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&jpeg[2..]);
    out
}

/// Offset of the first `FF code` pair.
pub fn marker_at(jpeg: &[u8], code: u8) -> usize {
    jpeg.windows(2)
        .position(|pair| pair == [0xff, code])
        .expect("the marker is present")
}
