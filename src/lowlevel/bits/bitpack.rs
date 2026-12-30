//! Zero-allocation LSB-first packed bitfield reader/writer for protocols and ML-KEM polynomials.

#[inline(always)]
const fn low_mask(bits: u32) -> u32 {
    match u32::MAX.checked_shr(32 - bits) {
        Some(m) => m,
        None => 0,
    }
}

/// LSB-first bitstream reader over a borrowed byte slice (matches FIPS 203 `ByteDecode_d`).
pub struct BitReader<'a> {
    buf: &'a [u8],
    byte_pos: usize,
    acc: u64,
    acc_bits: u32,
}

impl<'a> BitReader<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, byte_pos: 0, acc: 0, acc_bits: 0 }
    }

    #[inline]
    pub const fn remaining_bits(&self) -> usize {
        (self.buf.len() - self.byte_pos) * 8 + self.acc_bits as usize
    }

    #[inline]
    pub const fn bits_read(&self) -> usize {
        self.byte_pos * 8 - self.acc_bits as usize
    }

    /// Reads `bits` (`0..=32`) LSB-first into the low bits of the returned `u32`.
    #[inline]
    pub fn read_bits(&mut self, bits: u32) -> Option<u32> {
        if bits > 32 { return None; }
        while self.acc_bits < bits {
            if self.byte_pos >= self.buf.len() { return None; }
            self.acc |= (self.buf[self.byte_pos] as u64) << self.acc_bits;
            self.byte_pos += 1;
            self.acc_bits += 8;
        }
        let val = (self.acc as u32) & low_mask(bits);
        self.acc >>= bits;
        self.acc_bits -= bits;
        Some(val)
    }

    #[inline]
    pub fn read_bit(&mut self) -> Option<bool> { self.read_bits(1).map(|v| v != 0) }

    /// Discards remaining bits in the current partial byte to align to the next byte boundary.
    #[inline]
    pub fn align_byte(&mut self) {
        let rem = self.acc_bits & 7;
        if rem != 0 {
            self.acc >>= rem;
            self.acc_bits -= rem;
        }
    }
}

/// LSB-first bitstream writer into a borrowed byte slice (matches FIPS 203 `ByteEncode_d`).
pub struct BitWriter<'a> {
    buf: &'a mut [u8],
    byte_pos: usize,
    acc: u64,
    acc_bits: u32,
}

impl<'a> BitWriter<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, byte_pos: 0, acc: 0, acc_bits: 0 }
    }

    #[inline]
    pub const fn bits_written(&self) -> usize { self.byte_pos * 8 + self.acc_bits as usize }

    #[inline]
    pub const fn bytes_written(&self) -> usize { self.byte_pos }

    /// Writes the lowest `bits` (`0..=32`) of `value` LSB-first. Returns `false` on overflow.
    #[inline]
    pub fn write_bits(&mut self, value: u32, bits: u32) -> bool {
        if bits > 32 { return false; }
        let rem_bytes = self.buf.len().saturating_sub(self.byte_pos);
        let needed_bits = (self.acc_bits as usize).saturating_add(bits as usize);
        if needed_bits > rem_bytes.saturating_mul(8) { return false; }
        self.acc |= ((value & low_mask(bits)) as u64) << self.acc_bits;
        self.acc_bits += bits;
        while self.acc_bits >= 8 {
            self.buf[self.byte_pos] = self.acc as u8;
            self.byte_pos += 1;
            self.acc >>= 8;
            self.acc_bits -= 8;
        }
        true
    }

    #[inline]
    pub fn write_bit(&mut self, bit: bool) -> bool { self.write_bits(u32::from(bit), 1) }

    /// Zero-pads the current partial byte to the next byte boundary.
    #[inline]
    pub fn align_byte(&mut self) -> bool {
        if self.acc_bits > 0 {
            if self.byte_pos >= self.buf.len() { return false; }
            self.buf[self.byte_pos] = self.acc as u8;
            self.byte_pos += 1;
            self.acc = 0;
            self.acc_bits = 0;
        }
        true
    }

    /// Flushes any trailing partial byte (zero-padded) and returns total bytes written.
    #[inline]
    pub fn finish(mut self) -> Option<usize> {
        if self.align_byte() { Some(self.byte_pos) } else { None }
    }
}

/// Packs `coeffs` into `out` at `bit_width` (`1..=16`) bits each (LSB-first).
#[inline]
pub fn pack_u16_slice(coeffs: &[u16], bit_width: u32, out: &mut [u8]) -> Option<usize> {
    if bit_width == 0 || bit_width > 16 { return None; }
    let mut w = BitWriter::new(out);
    for &c in coeffs {
        if !w.write_bits(c as u32, bit_width) { return None; }
    }
    w.finish()
}

/// Unpacks `out.len()` elements of `bit_width` (`1..=16`) bits each (LSB-first) from `input`.
#[inline]
pub fn unpack_u16_slice(input: &[u8], bit_width: u32, out: &mut [u16]) -> bool {
    if bit_width == 0 || bit_width > 16 { return false; }
    let mut r = BitReader::new(input);
    for slot in out.iter_mut() {
        match r.read_bits(bit_width) {
            Some(v) => *slot = v as u16,
            None => return false,
        }
    }
    true
}
