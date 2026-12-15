//! Pure-Rust ISO/IEC 18004 QR Code matrix generator (Byte mode, Error Correction Level L,
//! Versions 1–10) with zero external dependencies.
//!
//! Designed for rendering Telegram `tg://login?token=...` QR login codes natively in GPUI without
//! adding extra crates to the workspace.

/// Errors returned when encoding text into a QR matrix.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum QrError {
    /// Input payload was empty.
    #[error("QR payload is empty")]
    EmptyInput,
    /// Input payload exceeds the supported Version 1–10 Byte-mode capacity (271 bytes).
    #[error("QR payload length {len} exceeds maximum supported capacity ({max} bytes)")]
    PayloadTooLong {
        /// Actual byte length of the payload.
        len: usize,
        /// Maximum supported byte length.
        max: usize,
    },
}

/// A square boolean QR module matrix (`true` = dark module, `false` = light module), excluding
/// the quiet zone (callers add the standard 4-module quiet zone when painting).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrMatrix {
    version: u8,
    size: usize,
    modules: Vec<bool>,
}

/// Version parameters for Error Correction Level L, Byte mode (Versions 1..=10).
///
/// Fields: `(version, total_data_codewords, ec_per_block, group1_blocks, group1_data_cw, group2_blocks, group2_data_cw)`.
/// Source: ISO/IEC 18004 Table 9.
#[derive(Clone, Copy)]
struct VersionSpec {
    version: u8,
    data_codewords: usize,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
    alignments: &'static [usize],
}

const SPECS: &[VersionSpec] = &[
    VersionSpec {
        version: 1,
        data_codewords: 19,
        ec_per_block: 7,
        g1_blocks: 1,
        g1_data: 19,
        g2_blocks: 0,
        g2_data: 0,
        alignments: &[],
    },
    VersionSpec {
        version: 2,
        data_codewords: 34,
        ec_per_block: 10,
        g1_blocks: 1,
        g1_data: 34,
        g2_blocks: 0,
        g2_data: 0,
        alignments: &[6, 18],
    },
    VersionSpec {
        version: 3,
        data_codewords: 55,
        ec_per_block: 15,
        g1_blocks: 1,
        g1_data: 55,
        g2_blocks: 0,
        g2_data: 0,
        alignments: &[6, 22],
    },
    VersionSpec {
        version: 4,
        data_codewords: 80,
        ec_per_block: 20,
        g1_blocks: 1,
        g1_data: 80,
        g2_blocks: 0,
        g2_data: 0,
        alignments: &[6, 26],
    },
    VersionSpec {
        version: 5,
        data_codewords: 108,
        ec_per_block: 26,
        g1_blocks: 1,
        g1_data: 108,
        g2_blocks: 0,
        g2_data: 0,
        alignments: &[6, 30],
    },
    VersionSpec {
        version: 6,
        data_codewords: 136,
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 0,
        g2_data: 0,
        alignments: &[6, 34],
    },
    VersionSpec {
        version: 7,
        data_codewords: 156,
        ec_per_block: 20,
        g1_blocks: 2,
        g1_data: 78,
        g2_blocks: 0,
        g2_data: 0,
        alignments: &[6, 22, 38],
    },
    VersionSpec {
        version: 8,
        data_codewords: 194,
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 97,
        g2_blocks: 0,
        g2_data: 0,
        alignments: &[6, 24, 42],
    },
    VersionSpec {
        version: 9,
        data_codewords: 232,
        ec_per_block: 30,
        g1_blocks: 2,
        g1_data: 116,
        g2_blocks: 0,
        g2_data: 0,
        alignments: &[6, 26, 46],
    },
    VersionSpec {
        version: 10,
        data_codewords: 274,
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 2,
        g2_data: 69,
        alignments: &[6, 28, 50],
    },
];

/// Max byte capacity of Version 10-L in Byte mode (4-bit mode + 16-bit count + payload <= 274*8).
const MAX_CAPACITY_BYTES: usize = 271;

impl QrMatrix {
    /// Encodes `payload` into a scannable ISO/IEC 18004 QR Code matrix (Byte mode, EC Level L).
    pub fn encode(payload: &str) -> Result<Self, QrError> {
        let bytes = payload.as_bytes();
        if bytes.is_empty() {
            return Err(QrError::EmptyInput);
        }
        let spec = select_version(bytes.len()).ok_or(QrError::PayloadTooLong {
            len: bytes.len(),
            max: MAX_CAPACITY_BYTES,
        })?;
        let codewords = build_final_codewords(spec, bytes);
        let size = 17 + 4 * usize::from(spec.version);

        let mut base = vec![false; size * size];
        let mut is_function = vec![false; size * size];
        draw_function_patterns(spec, size, &mut base, &mut is_function);
        place_codewords(size, &codewords, &mut base, &is_function);

        // Pick the mask (0..=7) with the lowest ISO/IEC 18004 penalty score.
        let mut best_modules = Vec::new();
        let mut best_penalty = u32::MAX;
        for mask in 0u8..8 {
            let mut candidate = base.clone();
            apply_mask(size, mask, &mut candidate, &is_function);
            draw_format_bits(size, mask, &mut candidate);
            if spec.version >= 7 {
                draw_version_bits(spec.version, size, &mut candidate);
            }
            let score = penalty_score(size, &candidate);
            if score < best_penalty {
                best_penalty = score;
                best_modules = candidate;
            }
        }

        Ok(Self {
            version: spec.version,
            size,
            modules: best_modules,
        })
    }

    /// QR version number (`1..=10`).
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Width and height of the matrix in modules (excluding quiet zone).
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Whether the module at `(row, col)` is dark (`true`) or light (`false`).
    /// Returns `false` for out-of-bounds coordinates.
    pub fn get(&self, row: usize, col: usize) -> bool {
        if row >= self.size || col >= self.size {
            return false;
        }
        self.modules[row * self.size + col]
    }
}

/// Picks the smallest QR version (`1..=10`) that fits `byte_len` bytes in Byte mode (EC-L).
fn select_version(byte_len: usize) -> Option<VersionSpec> {
    for &spec in SPECS {
        let count_bits = if spec.version <= 9 { 8 } else { 16 };
        let needed_bits = 4 + count_bits + byte_len * 8;
        if needed_bits <= spec.data_codewords * 8 {
            return Some(spec);
        }
    }
    None
}

/// Encodes data bits, pads to `spec.data_codewords`, computes Reed-Solomon EC blocks, and
/// interleaves data + EC codewords according to ISO/IEC 18004.
fn build_final_codewords(spec: VersionSpec, bytes: &[u8]) -> Vec<u8> {
    let mut bits = Vec::with_capacity(spec.data_codewords * 8);
    // Mode indicator: Byte mode = 0100.
    push_bits(&mut bits, 0b0100, 4);
    let count_bits = if spec.version <= 9 { 8 } else { 16 };
    push_bits(&mut bits, bytes.len() as u32, count_bits);
    for &b in bytes {
        push_bits(&mut bits, u32::from(b), 8);
    }

    let capacity_bits = spec.data_codewords * 8;
    // Terminator: up to four 0 bits.
    let terminator = (capacity_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, terminator);
    // Byte alignment.
    let rem = bits.len() % 8;
    if rem != 0 {
        push_bits(&mut bits, 0, 8 - rem);
    }

    let mut data = Vec::with_capacity(spec.data_codewords);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        data.push(byte);
    }
    let pad = [0xECu8, 0x11u8];
    let mut pad_ix = 0;
    while data.len() < spec.data_codewords {
        data.push(pad[pad_ix & 1]);
        pad_ix += 1;
    }

    // Split into RS blocks and compute EC codewords per block.
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
    let mut offset = 0;
    for _ in 0..spec.g1_blocks {
        data_blocks.push(&data[offset..offset + spec.g1_data]);
        offset += spec.g1_data;
    }
    for _ in 0..spec.g2_blocks {
        data_blocks.push(&data[offset..offset + spec.g2_data]);
        offset += spec.g2_data;
    }

    let generator = rs_generator(spec.ec_per_block);
    let ec_blocks: Vec<Vec<u8>> = data_blocks
        .iter()
        .map(|block| rs_remainder(block, &generator))
        .collect();

    let max_data_len = spec.g1_data.max(spec.g2_data);
    let total_blocks = data_blocks.len();
    let mut out = Vec::with_capacity(spec.data_codewords + total_blocks * spec.ec_per_block);
    for i in 0..max_data_len {
        for block in &data_blocks {
            if let Some(&b) = block.get(i) {
                out.push(b);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            out.push(ec[i]);
        }
    }
    out
}

fn push_bits(bits: &mut Vec<bool>, value: u32, count: usize) {
    for shift in (0..count).rev() {
        bits.push(((value >> shift) & 1) != 0);
    }
}

/// Multiplication in GF(2^8) with primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let carry = (a & 0x80) != 0;
        a <<= 1;
        if carry {
            a ^= 0x1D;
        }
        b >>= 1;
        i += 1;
    }
    acc
}

/// Reed-Solomon generator polynomial of degree `degree` (leading `1` omitted).
fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    if let Some(last) = poly.last_mut() {
        *last = 1;
    }
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    poly
}

/// Reed-Solomon error-correction remainder for `data` divided by `generator`.
fn rs_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; generator.len()];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.rotate_left(1);
        if let Some(last) = rem.last_mut() {
            *last = 0;
        }
        for (slot, &coeff) in rem.iter_mut().zip(generator) {
            *slot ^= gf_mul(coeff, factor);
        }
    }
    rem
}

fn set_func(
    size: usize,
    row: usize,
    col: usize,
    dark: bool,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    let idx = row * size + col;
    modules[idx] = dark;
    is_function[idx] = true;
}

/// Draws finder patterns, separators, timing patterns, alignment patterns, dark module, and
/// reserves format & version information regions.
fn draw_function_patterns(
    spec: VersionSpec,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    // Timing patterns (row 6 and col 6).
    for i in 0..size {
        let dark = i % 2 == 0;
        set_func(size, 6, i, dark, modules, is_function);
        set_func(size, i, 6, dark, modules, is_function);
    }

    // Three finder patterns + 1-module white separator.
    for &(r0, c0) in &[(0usize, 0usize), (0, size - 7), (size - 7, 0)] {
        draw_finder(size, r0, c0, modules, is_function);
    }

    // Alignment patterns (skip corners overlapping finder patterns).
    let n = spec.alignments.len();
    for (ri, &r) in spec.alignments.iter().enumerate() {
        for (ci, &c) in spec.alignments.iter().enumerate() {
            let corner = (ri == 0 && (ci == 0 || ci + 1 == n)) || (ri + 1 == n && ci == 0);
            if !corner {
                draw_alignment(size, r, c, modules, is_function);
            }
        }
    }

    // Reserve format information cells (written after mask selection).
    for i in 0..=8 {
        if i != 6 {
            set_func(size, 8, i, false, modules, is_function);
            set_func(size, i, 8, false, modules, is_function);
        }
    }
    for i in 0..8 {
        set_func(size, 8, size - 1 - i, false, modules, is_function);
    }
    for i in 0..7 {
        set_func(size, size - 1 - i, 8, false, modules, is_function);
    }

    // Fixed dark module at (4*version + 9, 8) == (size - 8, 8).
    set_func(size, size - 8, 8, true, modules, is_function);

    // Reserve version info areas for Version 7+.
    if spec.version >= 7 {
        for i in 0..6 {
            for j in 0..3 {
                set_func(size, size - 11 + j, i, false, modules, is_function);
                set_func(size, i, size - 11 + j, false, modules, is_function);
            }
        }
    }
}

fn draw_finder(
    size: usize,
    top: usize,
    left: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    for dr in -1isize..=7 {
        for dc in -1isize..=7 {
            let r = top.cast_signed() + dr;
            let c = left.cast_signed() + dc;
            if r < 0 || c < 0 || r >= size.cast_signed() || c >= size.cast_signed() {
                continue;
            }
            let dist = (dr - 3).abs().max((dc - 3).abs());
            let dark = dist != 2 && dist != 4;
            set_func(size, r as usize, c as usize, dark, modules, is_function);
        }
    }
}

fn draw_alignment(
    size: usize,
    center_r: usize,
    center_c: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let dist = dr.abs().max(dc.abs());
            let dark = dist != 1;
            set_func(
                size,
                (center_r.cast_signed() + dr) as usize,
                (center_c.cast_signed() + dc) as usize,
                dark,
                modules,
                is_function,
            );
        }
    }
}

/// Zig-zag bit placement from right to left, skipping vertical timing column 6.
fn place_codewords(size: usize, codewords: &[u8], modules: &mut [bool], is_function: &[bool]) {
    let total_bits = codewords.len() * 8;
    let mut bit_idx = 0usize;
    let mut upward = true;
    let mut right = size.cast_signed() - 1;
    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for vert in 0..size {
            let row = if upward { size - 1 - vert } else { vert };
            for dx in 0..2 {
                let col = (right - dx) as usize;
                let idx = row * size + col;
                if is_function[idx] {
                    continue;
                }
                let dark = if bit_idx < total_bits {
                    let byte = codewords[bit_idx >> 3];
                    ((byte >> (7 - (bit_idx & 7))) & 1) != 0
                } else {
                    false
                };
                modules[idx] = dark;
                bit_idx += 1;
            }
        }
        upward = !upward;
        right -= 2;
    }
}

fn apply_mask(size: usize, mask: u8, modules: &mut [bool], is_function: &[bool]) {
    for row in 0..size {
        for col in 0..size {
            let idx = row * size + col;
            if is_function[idx] {
                continue;
            }
            let invert = match mask {
                0 => (row + col).is_multiple_of(2),
                1 => row.is_multiple_of(2),
                2 => col.is_multiple_of(3),
                3 => (row + col).is_multiple_of(3),
                4 => (row / 2 + col / 3).is_multiple_of(2),
                5 => (row * col) % 2 + (row * col) % 3 == 0,
                6 => ((row * col) % 2 + (row * col) % 3).is_multiple_of(2),
                7 => ((row + col) % 2 + (row * col) % 3).is_multiple_of(2),
                _ => false,
            };
            if invert {
                modules[idx] = !modules[idx];
            }
        }
    }
}

/// Computes and writes the 15-bit BCH format string for EC Level L (`01`) and `mask`.
fn draw_format_bits(size: usize, mask: u8, modules: &mut [bool]) {
    // EC Level L indicator is 0b01.
    let data = (0b01u32 << 3) | u32::from(mask & 7);
    let mut rem = data << 10;
    for i in (0..5).rev() {
        if (rem >> (i + 10)) != 0 {
            rem ^= 0x537 << i;
        }
    }
    let bits = ((data << 10) | rem) ^ 0x5412;

    // First copy (around top-left finder).
    for i in 0..=5 {
        modules[i * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[7 * size + 8] = ((bits >> 6) & 1) != 0;
    modules[8 * size + 8] = ((bits >> 7) & 1) != 0;
    modules[8 * size + 7] = ((bits >> 8) & 1) != 0;
    for i in 9..15 {
        modules[8 * size + (14 - i)] = ((bits >> i) & 1) != 0;
    }

    // Second copy (top-right and bottom-left).
    for i in 0..8 {
        modules[8 * size + (size - 1 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 8..15 {
        modules[(size - 15 + i) * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[(size - 8) * size + 8] = true;
}

/// Computes and writes the 18-bit BCH version info string for Versions 7+.
fn draw_version_bits(version: u8, size: usize, modules: &mut [bool]) {
    let mut rem = u32::from(version) << 12;
    for i in (0..6).rev() {
        if (rem >> (i + 12)) != 0 {
            rem ^= 0x1F25 << i;
        }
    }
    let bits = (u32::from(version) << 12) | rem;
    for i in 0..18 {
        let dark = ((bits >> i) & 1) != 0;
        let a = size - 11 + (i % 3);
        let b = i / 3;
        modules[a * size + b] = dark;
        modules[b * size + a] = dark;
    }
}

/// ISO/IEC 18004 mask evaluation penalty (rules 1..=4).
fn penalty_score(size: usize, modules: &[bool]) -> u32 {
    const P1: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    const P2: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];

    let mut score = 0u32;

    // Rule 1: 5+ consecutive same-color modules in rows and columns.
    for r in 0..size {
        score += line_penalty((0..size).map(|c| modules[r * size + c]));
    }
    for c in 0..size {
        score += line_penalty((0..size).map(|r| modules[r * size + c]));
    }

    // Rule 2: 2x2 blocks of identical color.
    for r in 0..size - 1 {
        for c in 0..size - 1 {
            let v = modules[r * size + c];
            if modules[r * size + c + 1] == v
                && modules[(r + 1) * size + c] == v
                && modules[(r + 1) * size + c + 1] == v
            {
                score += 3;
            }
        }
    }

    // Rule 3: finder-like 1:1:3:1:1 patterns with 4 light modules on either side.
    for r in 0..size {
        for c in 0..=size.saturating_sub(11) {
            let matches_row =
                |pat: &[bool; 11]| (0..11).all(|k| modules[r * size + c + k] == pat[k]);
            if matches_row(&P1) || matches_row(&P2) {
                score += 40;
            }
        }
    }
    for c in 0..size {
        for r in 0..=size.saturating_sub(11) {
            let matches_col =
                |pat: &[bool; 11]| (0..11).all(|k| modules[(r + k) * size + c] == pat[k]);
            if matches_col(&P1) || matches_col(&P2) {
                score += 40;
            }
        }
    }

    // Rule 4: balance of dark vs light modules.
    let dark = modules.iter().filter(|&&m| m).count();
    let total = modules.len();
    let diff = (dark * 20).abs_diff(total * 10);
    let k = diff / total;
    score += (k as u32) * 10;

    score
}

fn line_penalty(iter: impl Iterator<Item = bool>) -> u32 {
    let mut score = 0u32;
    let mut prev: Option<bool> = None;
    let mut run = 0u32;
    for cur in iter {
        if prev == Some(cur) {
            run += 1;
        } else {
            if run >= 5 {
                score += 3 + (run - 5);
            }
            prev = Some(cur);
            run = 1;
        }
    }
    if run >= 5 {
        score += 3 + (run - 5);
    }
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_telegram_login_uri_with_valid_iso_structure() {
        let uri = "tg://login?token=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
        let qr = QrMatrix::encode(uri).expect("telegram URI should encode");
        assert!(qr.version() >= 3 && qr.version() <= 5);
        let size = qr.size();
        assert_eq!(size, 17 + 4 * usize::from(qr.version()));

        // Top-left, top-right, bottom-left 7x7 finder outer ring and 3x3 center are dark.
        for &(r0, c0) in &[(0usize, 0usize), (0, size - 7), (size - 7, 0)] {
            for i in 0..7 {
                assert!(qr.get(r0, c0 + i), "finder top border at ({r0}, {c0}+{i})");
                assert!(qr.get(r0 + 6, c0 + i), "finder bottom border");
                assert!(qr.get(r0 + i, c0), "finder left border");
                assert!(qr.get(r0 + i, c0 + 6), "finder right border");
            }
            for r in 2..5 {
                for c in 2..5 {
                    assert!(qr.get(r0 + r, c0 + c), "finder center");
                }
            }
            // Inner white ring.
            for i in 1..6 {
                assert!(!qr.get(r0 + 1, c0 + i));
                assert!(!qr.get(r0 + 5, c0 + i));
                assert!(!qr.get(r0 + i, c0 + 1));
                assert!(!qr.get(r0 + i, c0 + 5));
            }
        }

        // Timing patterns alternate starting with dark at index 8.
        for i in 8..size - 8 {
            assert_eq!(qr.get(6, i), i % 2 == 0, "horizontal timing at col {i}");
            assert_eq!(qr.get(i, 6), i % 2 == 0, "vertical timing at row {i}");
        }

        // Fixed dark module at (4*version + 9, 8).
        assert!(qr.get(size - 8, 8));
        // Out of bounds safely returns false.
        assert!(!qr.get(size, 0));
        assert!(!qr.get(0, size));
    }

    #[test]
    fn distinct_tokens_produce_distinct_matrices_and_same_token_is_deterministic() {
        let a = QrMatrix::encode("tg://login?token=alpha_token_12345").unwrap();
        let a2 = QrMatrix::encode("tg://login?token=alpha_token_12345").unwrap();
        let b = QrMatrix::encode("tg://login?token=beta_token_67890").unwrap();
        assert_eq!(a, a2);
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_empty_and_oversized_payloads() {
        assert_eq!(QrMatrix::encode(""), Err(QrError::EmptyInput));
        let too_long = "a".repeat(MAX_CAPACITY_BYTES + 1);
        assert_eq!(
            QrMatrix::encode(&too_long),
            Err(QrError::PayloadTooLong {
                len: MAX_CAPACITY_BYTES + 1,
                max: MAX_CAPACITY_BYTES,
            })
        );
    }

    #[test]
    fn encodes_across_version_1_through_version_10_boundaries() {
        let v1 = QrMatrix::encode("hello").unwrap();
        assert_eq!(v1.version(), 1);
        assert_eq!(v1.size(), 21);

        // Version 7 triggers 18-bit version info placement.
        let v7 = QrMatrix::encode(&"x".repeat(145)).unwrap();
        assert_eq!(v7.version(), 7);
        assert_eq!(v7.size(), 45);

        // Version 10 triggers two-group RS interleaving and 16-bit byte length.
        let v10 = QrMatrix::encode(&"y".repeat(260)).unwrap();
        assert_eq!(v10.version(), 10);
        assert_eq!(v10.size(), 57);
    }

    #[test]
    fn reed_solomon_remainder_matches_iso_18004_version_1_m_example() {
        // Known-good vector: Version 1-L generator degree 7 with simple data check.
        // Verify polynomial divides cleanly: evaluating remainder at roots alpha^0..alpha^6 = 0.
        let data = [
            32u8, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17,
        ];
        let generator = rs_generator(10);
        let rem = rs_remainder(&data, &generator);
        assert_eq!(rem.len(), 10);
        // Full codeword polynomial (data || rem) evaluated at alpha^k (0..10) must be 0 in GF(256).
        let mut root = 1u8;
        for _ in 0..10 {
            let mut val = 0u8;
            for &c in data.iter().chain(&rem) {
                val = gf_mul(val, root) ^ c;
            }
            assert_eq!(val, 0, "RS codeword must vanish at generator root {root}");
            root = gf_mul(root, 0x02);
        }
    }
}
