//! RAR5 / RAR7 compressed stream decoder (`Unpack50` / `Unpack70`).
//!
//! The decoder maintains the state shared across solid files: circular window,
//! four repeated distances, last match length and the Huffman tables from the
//! previous stream (RAR5 `Compression information` bit 6).

pub mod filter;
pub mod huffman;

use std::collections::VecDeque;

use crate::codec::bitstream::BitReader;
use crate::error::{RarError, Result};
use crate::format::types::AlgorithmVersion;
use filter::{apply_filter, read_filter_record, FilterRecord};
use huffman::{read_tables, Rar5Tables};

fn alloc_window(size: usize) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(size)
        .map_err(|_| RarError::LimitExceeded("dictionary window allocation"))?;
    v.resize(size, 0);
    Ok(v)
}

struct StreamOut<F: FnMut(&[u8]) -> Result<()>> {
    emit: F,
    produced: u64,
    buf_start: u64,
    buf: Vec<u8>,
    filters: VecDeque<FilterRecord>,
    filters_applied: usize,
}

impl<F: FnMut(&[u8]) -> Result<()>> StreamOut<F> {
    fn new(emit: F) -> Self {
        Self {
            emit,
            produced: 0,
            buf_start: 0,
            buf: Vec::new(),
            filters: VecDeque::new(),
            filters_applied: 0,
        }
    }

    #[inline(always)]
    fn push_byte(&mut self, b: u8) -> Result<()> {
        self.buf.push(b);
        self.produced += 1;
        if self.buf.len() >= 64 * 1024 {
            self.drain(false)?;
        }
        Ok(())
    }

    #[inline(always)]
    fn push_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.buf.extend_from_slice(bytes);
        self.produced += bytes.len() as u64;
        if self.buf.len() >= 64 * 1024 {
            self.drain(false)?;
        }
        Ok(())
    }

    fn add_filter(&mut self, rec: FilterRecord) -> Result<()> {
        if rec.length == 0 {
            return Ok(());
        }
        if rec.start < self.buf_start {
            return Err(RarError::InvalidStream("filter starts before buffered output"));
        }
        self.filters.push_back(rec);
        self.drain(false)?;
        Ok(())
    }

    fn drain(&mut self, force: bool) -> Result<()> {
        loop {
            if let Some(front) = self.filters.front().copied() {
                if self.buf_start < front.start {
                    let to_boundary = (front.start - self.buf_start) as usize;
                    let take = to_boundary.min(self.buf.len());
                    if take > 0 {
                        (self.emit)(&self.buf[..take])?;
                        self.buf.drain(..take);
                        self.buf_start += take as u64;
                    }
                    if self.buf_start < front.start {
                        return Ok(());
                    }
                }
                if self.buf_start == front.start {
                    let end = front
                        .start
                        .checked_add(front.length)
                        .ok_or(RarError::InvalidStream("filter range overflow"))?;
                    if self.produced >= end {
                        let len = front.length as usize;
                        if self.buf.len() < len {
                            return Err(RarError::InvalidStream(
                                "filter range exceeds unpacked data",
                            ));
                        }
                        let rec = self.filters.pop_front().unwrap();
                        apply_filter(
                            &mut self.buf[..len],
                            rec.start,
                            rec.kind,
                            rec.channels,
                        );
                        self.filters_applied += 1;
                        continue;
                    }
                    return Ok(());
                }
                return Err(RarError::InvalidStream(
                    "filter starts before available output",
                ));
            } else {
                if !self.buf.is_empty() && (force || self.buf.len() >= 64 * 1024) {
                    (self.emit)(&self.buf)?;
                    self.buf.clear();
                    self.buf_start = self.produced;
                }
                return Ok(());
            }
        }
    }

    fn finish(mut self) -> Result<usize> {
        self.drain(true)?;
        if self.filters.front().is_some() {
            return Err(RarError::InvalidStream(
                "filter range exceeds unpacked data",
            ));
        }
        Ok(self.filters_applied)
    }
}

/// Stateful RAR5/RAR7 unpacker. One instance can decode a whole archive or a
/// chain of solid files.
pub struct Rar5Unpacker {
    window: Vec<u8>,
    pos: usize,
    /// Number of valid bytes in the window (starts at 0 for a non-solid file,
    /// grows to the dictionary size).
    available: usize,
    rep: [u64; 4],
    last_len: u64,
    tables: Option<Rar5Tables>,
}

impl Default for Rar5Unpacker {
    fn default() -> Self {
        Self::new()
    }
}

/// Statistics / diagnostics for one decoded file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecodeStats {
    pub blocks: usize,
    pub literals: u64,
    pub matches: u64,
    pub filters: usize,
    pub last_block_seen: bool,
}

impl Rar5Unpacker {
    pub fn new() -> Self {
        Self {
            window: Vec::new(),
            pos: 0,
            available: 0,
            rep: [0; 4],
            last_len: 0,
            tables: None,
        }
    }

    /// Forget all shared state (window content, repeated distances, tables).
    pub fn reset(&mut self) {
        self.pos = 0;
        self.available = 0;
        self.rep = [0; 4];
        self.last_len = 0;
        self.tables = None;
    }

    fn reset_window(&mut self, dict_size: u64) -> Result<()> {
        let size =
            usize::try_from(dict_size).map_err(|_| RarError::LimitExceeded("dictionary size"))?;
        if size == 0 {
            return Err(RarError::InvalidHeader("zero dictionary size"));
        }
        if self.window.len() != size {
            self.window = alloc_window(size)?;
        }
        self.pos = 0;
        self.available = 0;
        Ok(())
    }

    /// Adapt the window size for a solid continuation. Existing bytes are kept
    /// in chronological order (oldest first, newest last).
    fn resize_window_preserving(&mut self, dict_size: u64) -> Result<()> {
        let new_size =
            usize::try_from(dict_size).map_err(|_| RarError::LimitExceeded("dictionary size"))?;
        if new_size == 0 {
            return Err(RarError::InvalidHeader("zero dictionary size"));
        }
        if self.window.is_empty() {
            self.window = alloc_window(new_size)?;
            self.pos = 0;
            self.available = 0;
            return Ok(());
        }
        let old_size = self.window.len();
        if old_size == new_size {
            return Ok(());
        }
        let keep = self.available.min(new_size);
        let mut new_window = alloc_window(new_size)?;
        let oldest = (self.pos + old_size - keep) % old_size;
        for i in 0..keep {
            new_window[i] = self.window[(oldest + i) % old_size];
        }
        self.window = new_window;
        self.pos = keep % new_size;
        self.available = keep;
        Ok(())
    }

    /// Feed bytes from a stored file into the solid history so that a later
    /// solid compressed file can reference them.
    pub fn feed_stored(&mut self, data: &[u8], dict_size: u64) {
        let Ok(size) = usize::try_from(dict_size) else {
            return;
        };
        if size == 0 {
            return;
        }
        if self.window.len() != size && self.resize_window_preserving(dict_size).is_err() {
            return;
        }
        if self.window.len() != size {
            return;
        }
        for &b in data {
            let p = self.pos;
            self.window[p] = b;
            self.pos = if p + 1 == size { 0 } else { p + 1 };
            if self.available < size {
                self.available += 1;
            }
        }
    }

    /// Decode one file's packed data area.
    ///
    /// - `solid == false` resets window/repeated distances/tables before decoding.
    /// - `solid == true` continues from the previous file's state.
    /// - `unpacked_size == None` means "unknown size": decode until the last block.
    pub fn decode_file(
        &mut self,
        packed: &[u8],
        unpacked_size: Option<u64>,
        solid: bool,
        algorithm: AlgorithmVersion,
        dictionary_size: u64,
    ) -> Result<Vec<u8>> {
        self.decode_file_with_stats(packed, unpacked_size, solid, algorithm, dictionary_size)
            .map(|(data, _)| data)
    }

    pub fn decode_file_with_stats(
        &mut self,
        packed: &[u8],
        unpacked_size: Option<u64>,
        solid: bool,
        algorithm: AlgorithmVersion,
        dictionary_size: u64,
    ) -> Result<(Vec<u8>, DecodeStats)> {
        self.decode_file_with_stats_progress(
            packed,
            unpacked_size,
            solid,
            algorithm,
            dictionary_size,
            None,
        )
    }

    /// Decode one file while reporting decompressed byte counts periodically.
    pub fn decode_file_with_stats_progress(
        &mut self,
        packed: &[u8],
        unpacked_size: Option<u64>,
        solid: bool,
        algorithm: AlgorithmVersion,
        dictionary_size: u64,
        progress: Option<&dyn Fn(u64)>,
    ) -> Result<(Vec<u8>, DecodeStats)> {
        let mut out = Vec::new();
        if let Some(expected) = unpacked_size {
            if expected <= 16 * 1024 * 1024 {
                out.try_reserve_exact(expected as usize)
                    .map_err(|_| RarError::LimitExceeded("output allocation"))?;
            }
        }
        let stats = self.decode_file_with_stats_to(
            packed,
            unpacked_size,
            solid,
            algorithm,
            dictionary_size,
            progress,
            |chunk| {
                out.extend_from_slice(chunk);
                Ok(())
            },
        )?;
        Ok((out, stats))
    }

    /// Decode one file and emit final (post-filter) bytes to a sink.
    pub(crate) fn decode_file_with_stats_to<F>(
        &mut self,
        packed: &[u8],
        unpacked_size: Option<u64>,
        solid: bool,
        algorithm: AlgorithmVersion,
        dictionary_size: u64,
        progress: Option<&dyn Fn(u64)>,
        emit: F,
    ) -> Result<DecodeStats>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        let dc_symbols = match algorithm {
            AlgorithmVersion::Unpack50 => 64usize,
            AlgorithmVersion::Unpack70 => 80usize,
        };

        if solid {
            self.resize_window_preserving(dictionary_size)?;
        } else {
            self.reset();
            self.reset_window(dictionary_size)?;
        }

        let mut out = StreamOut::new(emit);
        let mut stats = DecodeStats::default();
        let dict_size = self.window.len();
        if dict_size == 0 {
            return Err(RarError::InvalidHeader("zero dictionary size"));
        }

        let mut pos = 0usize;
        let mut output_done = false;
        let mut last_progress = 0u64;

        while pos < packed.len() && !output_done {
            if let Some(expected) = unpacked_size {
                if out.produced >= expected {
                    break;
                }
            }
            if pos + 2 > packed.len() {
                return Err(RarError::Truncated("block header"));
            }
            let flags = packed[pos];
            let checksum = packed[pos + 1];
            let size_field = ((flags >> 3) & 3) as usize;
            if size_field == 3 {
                return Err(RarError::InvalidStream("invalid block size field"));
            }
            let size_bytes = size_field + 1;
            let header_end = pos + 2 + size_bytes;
            if header_end > packed.len() {
                return Err(RarError::Truncated("block header"));
            }
            let mut block_size: u64 = 0;
            let mut checksum_calc = 0x5Au8 ^ flags;
            for (i, &b) in packed[pos + 2..header_end].iter().enumerate() {
                checksum_calc ^= b;
                block_size |= (b as u64) << (8 * i);
            }
            if checksum_calc != checksum {
                return Err(RarError::InvalidStream("block checksum mismatch"));
            }
            let data_start = header_end;
            let block_size_usize =
                usize::try_from(block_size).map_err(|_| RarError::LimitExceeded("block size"))?;
            let data_end = data_start
                .checked_add(block_size_usize)
                .ok_or(RarError::LimitExceeded("block size"))?;
            if data_end > packed.len() {
                return Err(RarError::Truncated("block data"));
            }
            let block = &packed[data_start..data_end];
            pos = data_end;
            stats.blocks += 1;

            let used_bits = (flags & 7) as usize + 1;
            let total_bits = if block_size == 0 {
                0
            } else {
                ((block_size as usize - 1) * 8 + used_bits).min(block.len() * 8)
            };
            let mut br = BitReader::new(block, total_bits);

            if flags & 0x80 != 0 {
                self.tables = Some(read_tables(&mut br, dc_symbols)?);
            }

            if self.tables.is_none() {
                return Err(RarError::InvalidStream("missing Huffman tables"));
            }
            let tables = self.tables.as_ref().unwrap();

            loop {
                if let Some(cb) = progress {
                    let produced = out.produced;
                    if produced >= last_progress.saturating_add(65_536) {
                        last_progress = produced;
                        cb(produced);
                    }
                }
                if let Some(expected) = unpacked_size {
                    if out.produced >= expected {
                        output_done = true;
                        break;
                    }
                }
                if br.remaining_bits() == 0 {
                    break;
                }
                let sym = tables.nc.decode(&mut br)?;
                if sym < 256 {
                    stats.literals += 1;
                    let b = sym as u8;
                    let p = self.pos;
                    self.window[p] = b;
                    self.pos = if p + 1 == dict_size { 0 } else { p + 1 };
                    if self.available < dict_size {
                        self.available += 1;
                    }
                    if expected_allows(out.produced, unpacked_size) {
                        out.push_byte(b)?;
                    }
                    continue;
                }
                match sym {
                    256 => {
                        let rec = read_filter_record(&mut br, out.produced)?;
                        if rec.length > 0 {
                            out.add_filter(rec)?;
                            stats.filters += 1;
                        }
                    }
                    257 => {
                        if self.last_len > 0 {
                            let dist = self.rep[0];
                            if dist == 0 {
                                return Err(RarError::InvalidStream(
                                    "repeat last match without distance",
                                ));
                            }
                            copy_match(
                                &mut self.window,
                                &mut self.pos,
                                &mut self.available,
                                dict_size,
                                dist,
                                self.last_len,
                                &mut out,
                                unpacked_size,
                            )?;
                            stats.matches += 1;
                        }
                    }
                    258..=261 => {
                        let k = (sym - 258) as usize;
                        let dist = self.rep[k];
                        for i in (1..=k).rev() {
                            self.rep[i] = self.rep[i - 1];
                        }
                        self.rep[0] = dist;
                        let slot = tables.rc.decode(&mut br)?;
                        let len = decode_length_slot(slot as u32, &mut br)?;
                        self.last_len = len;
                        if len > 0 {
                            if dist == 0 {
                                return Err(RarError::InvalidStream("repeated distance is zero"));
                            }
                            copy_match(
                                &mut self.window,
                                &mut self.pos,
                                &mut self.available,
                                dict_size,
                                dist,
                                len,
                                &mut out,
                                unpacked_size,
                            )?;
                            stats.matches += 1;
                        }
                    }
                    262..=305 => {
                        let slot = (sym - 262) as u32;
                        let mut len = decode_length_slot(slot, &mut br)?;
                        let d = tables.dc.decode(&mut br)?;
                        let dist = decode_distance(d as u64, &tables.ldc, &mut br)?;
                        if d >= 4 {
                            if dist > 262_144 {
                                len += 3;
                            } else if dist > 8_192 {
                                len += 2;
                            } else if dist > 256 {
                                len += 1;
                            }
                        }
                        self.rep[3] = self.rep[2];
                        self.rep[2] = self.rep[1];
                        self.rep[1] = self.rep[0];
                        self.rep[0] = dist;
                        self.last_len = len;
                        if len > 0 {
                            if dist == 0 {
                                return Err(RarError::InvalidStream("zero match distance"));
                            }
                            copy_match(
                                &mut self.window,
                                &mut self.pos,
                                &mut self.available,
                                dict_size,
                                dist,
                                len,
                                &mut out,
                                unpacked_size,
                            )?;
                            stats.matches += 1;
                        }
                    }
                    _ => return Err(RarError::InvalidStream("main symbol out of range")),
                }
            }

            if output_done {
                break;
            }
            if flags & 0x40 != 0 {
                stats.last_block_seen = true;
                break;
            }
        }

        if let Some(expected) = unpacked_size {
            if out.produced != expected {
                return Err(RarError::InvalidStream(
                    "unpacked size does not match header",
                ));
            }
        } else if !stats.last_block_seen {
            return Err(RarError::InvalidStream("stream ended without last block"));
        }

        if let Some(cb) = progress {
            let produced = out.produced;
            if produced != last_progress {
                cb(produced);
            }
        }
        let applied = out.finish()?;
        if applied != stats.filters {
            return Err(RarError::InvalidStream("filter count mismatch"));
        }

        Ok(stats)
    }}

#[inline(always)]
fn expected_allows(produced: u64, expected: Option<u64>) -> bool {
    match expected {
        Some(limit) => produced < limit,
        None => true,
    }
}

#[inline(always)]
fn decode_length_slot(slot: u32, r: &mut BitReader<'_>) -> Result<u64> {
    if slot < 8 {
        Ok((slot as u64) + 2)
    } else {
        let k = (slot / 4) - 1;
        let base = 2 + (((4 | (slot & 3)) as u64) << k);
        let extra = r.read_bits(k)?;
        Ok(base + extra)
    }
}

#[inline(always)]
fn decode_distance(d: u64, ldc: &huffman::HuffmanCode, r: &mut BitReader<'_>) -> Result<u64> {
    if d < 4 {
        return Ok(1 + d);
    }
    let bits = (d / 2) - 1; // 1..=38
    let base = 1 + ((2 | (d & 1)) << bits);
    if bits <= 3 {
        let extra = r.read_bits(bits as u32)?;
        Ok(base + extra)
    } else {
        let hi = r.read_bits((bits - 4) as u32)?;
        let low = ldc.decode(r)? as u64;
        Ok(base + (hi << 4) + low)
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_match<F: FnMut(&[u8]) -> Result<()>>(
    window: &mut [u8],
    pos: &mut usize,
    available: &mut usize,
    dict_size: usize,
    dist: u64,
    len: u64,
    out: &mut StreamOut<F>,
    expected: Option<u64>,
) -> Result<()> {
    if dist == 0 || dist > dict_size as u64 {
        // Invalid distances: UnRAR emits zeros when the source lies outside the
        // produced history. We match that behaviour only for distances that fit
        // in the dictionary but precede the produced data; larger ones are errors.
        if dist > dict_size as u64 {
            return Err(RarError::InvalidStream("match distance exceeds dictionary"));
        }
    }
    let valid = dist <= *available as u64;
    let emit_limit = match expected {
        Some(e) => e.saturating_sub(out.produced),
        None => u64::MAX,
    };
    let mut to_emit = emit_limit.min(len);
    let mut remaining = len;
    let mut tmp = [0u8; 4096];
    if dict_size.is_power_of_two() {
        let mask = dict_size - 1;
        let mut src = (*pos + dict_size - ((dist as usize) & mask)) & mask;
        while remaining > 0 {
            let chunk = remaining.min(tmp.len() as u64) as usize;
            let n_emit = to_emit.min(chunk as u64) as usize;
            if valid {
                for i in 0..chunk {
                    let b = window[src];
                    let p = *pos;
                    window[p] = b;
                    src = (src + 1) & mask;
                    *pos = (p + 1) & mask;
                    if i < n_emit {
                        tmp[i] = b;
                    }
                }
            } else {
                for i in 0..chunk {
                    let p = *pos;
                    window[p] = 0;
                    src = (src + 1) & mask;
                    *pos = (p + 1) & mask;
                    if i < n_emit {
                        tmp[i] = 0;
                    }
                }
            }
            if n_emit > 0 {
                out.push_bytes(&tmp[..n_emit])?;
                to_emit -= n_emit as u64;
            }
            remaining -= chunk as u64;
        }
    } else {
        let dist_mod = (dist as usize) % dict_size;
        let mut src = (*pos + dict_size - dist_mod) % dict_size;
        while remaining > 0 {
            let chunk = remaining.min(tmp.len() as u64) as usize;
            let n_emit = to_emit.min(chunk as u64) as usize;
            for i in 0..chunk {
                let b = if valid { window[src] } else { 0 };
                let p = *pos;
                window[p] = b;
                src = if src + 1 == dict_size { 0 } else { src + 1 };
                *pos = if p + 1 == dict_size { 0 } else { p + 1 };
                if i < n_emit {
                    tmp[i] = b;
                }
            }
            if n_emit > 0 {
                out.push_bytes(&tmp[..n_emit])?;
                to_emit -= n_emit as u64;
            }
            remaining -= chunk as u64;
        }
    }
    let add = len.min(dict_size as u64) as usize;
    *available = (*available).saturating_add(add).min(dict_size);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_slots() {
        let data = [0u8; 4];
        let mut r = BitReader::new_full(&data);
        // Slots 0..7 have no extra bits.
        for s in 0..8u32 {
            assert_eq!(decode_length_slot(s, &mut r).unwrap(), 2 + s as u64);
        }
        // Slot 8: k=1, base = 10, one extra bit.
        let data = [0b0_0000000, 0b0_0000000];
        let mut r = BitReader::new_full(&data);
        assert_eq!(decode_length_slot(8, &mut r).unwrap(), 10);
        let data = [0xFF, 0xFF];
        let mut r = BitReader::new_full(&data);
        assert_eq!(decode_length_slot(8, &mut r).unwrap(), 11);
        assert_eq!(decode_length_slot(9, &mut r).unwrap(), 13);
        // Slot 43: k=9, base = 2 + 7<<9 = 3586, + up to 511 = 4097.
        let data = [0xFF; 4];
        let mut r = BitReader::new_full(&data);
        assert_eq!(decode_length_slot(43, &mut r).unwrap(), 4097);
    }

    #[test]
    fn distance_slots_small() {
        let ldc =
            huffman::HuffmanCode::from_lengths(&[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .unwrap();
        // Build a bit reader of zeros.
        let zero = [0u8; 16];
        for d in 0..4u64 {
            let mut r = BitReader::new_full(&zero);
            assert_eq!(decode_distance(d, &ldc, &mut r).unwrap(), d + 1);
        }
        // d=4: bits=1, base=5, extra bit 0 -> 5; extra bit 1 -> 6.
        let mut r = BitReader::new_full(&[0x00]);
        assert_eq!(decode_distance(4, &ldc, &mut r).unwrap(), 5);
        let mut r = BitReader::new_full(&[0x80]);
        assert_eq!(decode_distance(4, &ldc, &mut r).unwrap(), 6);
        // d=5: base=7.
        let mut r = BitReader::new_full(&[0x80]);
        assert_eq!(decode_distance(5, &ldc, &mut r).unwrap(), 8);
        // d=6: bits=2, base=9; extra 0b11 -> 12.
        let mut r = BitReader::new_full(&[0b11_000000]);
        assert_eq!(decode_distance(6, &ldc, &mut r).unwrap(), 12);
        // d=10: bits=4, base=33; hi bits=0, ldc=0 ->33.
        let mut r = BitReader::new_full(&[0x00]);
        assert_eq!(decode_distance(10, &ldc, &mut r).unwrap(), 33);
        // d=79: bits=38, base = 1 + 3<<38 = 0xC0000000001, hi=34 bits 0, ldc=0.
        let mut r = BitReader::new_full(&[0u8; 8]);
        assert_eq!(decode_distance(79, &ldc, &mut r).unwrap(), 1 + (3u64 << 38));
    }

    #[test]
    fn copy_match_overlap_and_zero_history() {
        // window size 8, write "ab", then match dist=2 len=5 -> "ababab"
        let mut window = vec![0u8; 8];
        let mut pos = 0usize;
        let mut available = 0usize;
        for &b in b"ab" {
            window[pos] = b;
            pos = (pos + 1) % 8;
            available += 1;
        }
        let mut collected = Vec::new();
        {
            let mut out = StreamOut::new(|chunk| {
                collected.extend_from_slice(chunk);
                Ok(())
            });
            out.push_byte(b'a').unwrap();
            out.push_byte(b'b').unwrap();
            copy_match(
                &mut window,
                &mut pos,
                &mut available,
                8,
                2,
                5,
                &mut out,
                None,
            )
            .unwrap();
            out.finish().unwrap();
        }
        assert_eq!(&collected, b"abababa");
        // Match beyond history (distance 8, only 7 bytes available) emits zeros.
        let mut out2 = Vec::new();
        {
            let mut out = StreamOut::new(|chunk| {
                out2.extend_from_slice(chunk);
                Ok(())
            });
            copy_match(
                &mut window,
                &mut pos,
                &mut available,
                8,
                8,
                3,
                &mut out,
                None,
            )
            .unwrap();
            out.finish().unwrap();
        }
        assert_eq!(out2, [0u8, 0, 0]);
    }

    struct BitWriter {
        bits: Vec<u8>,
    }

    impl BitWriter {
        fn new() -> Self {
            Self { bits: Vec::new() }
        }
        fn write(&mut self, value: u64, n: u32) {
            for i in (0..n).rev() {
                self.bits.push(((value >> i) & 1) as u8);
            }
        }
        fn finish(&self) -> (Vec<u8>, u32) {
            assert!(!self.bits.is_empty());
            let used = if self.bits.len().is_multiple_of(8) {
                8
            } else {
                (self.bits.len() % 8) as u32
            };
            let mut bytes = vec![0u8; self.bits.len().div_ceil(8)];
            for (i, bit) in self.bits.iter().enumerate() {
                if *bit != 0 {
                    bytes[i / 8] |= 0x80 >> (i % 8);
                }
            }
            (bytes, used)
        }
    }

    /// Write synthetic Huffman tables used by crafted-stream tests:
    /// NC: 306 symbols of 9 bits, DC: 64 (v0) or 80 (v1) symbols of 7 bits,
    /// LDC: 16 symbols of 4 bits, RC: 44 symbols of 7 bits.
    fn write_test_tables(bw: &mut BitWriter, dc_count: usize) {
        // BC lengths: symbols 0,4,7,9 get length 2 (codes 00,01,10,11).
        let bc_lengths: [u32; 20] = [2, 0, 0, 0, 2, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for v in bc_lengths {
            bw.write(v as u64, 4);
        }
        // Value -> BC code: 0->00, 4->01, 7->10, 9->11.
        let put = |bw: &mut BitWriter, value: u32, count: usize| {
            let code = match value {
                0 => 0,
                4 => 1,
                7 => 2,
                9 => 3,
                _ => unreachable!(),
            };
            for _ in 0..count {
                bw.write(code, 2);
            }
        };
        put(bw, 9, 306); // NC
        put(bw, 7, dc_count); // DC
        put(bw, 4, 16); // LDC
        put(bw, 7, 44); // RC
    }

    fn build_test_block(
        new_tables: bool,
        dc_count: usize,
        last: bool,
        body: impl FnOnce(&mut BitWriter),
    ) -> Vec<u8> {
        let mut bw = BitWriter::new();
        if new_tables {
            write_test_tables(&mut bw, dc_count);
        }
        body(&mut bw);
        let (data, used) = bw.finish();
        assert!(data.len() <= 255);
        let mut flags = (used as u8 - 1) & 7;
        if last {
            flags |= 0x40;
        }
        if new_tables {
            flags |= 0x80;
        }
        let size = data.len() as u8;
        let checksum = 0x5Au8 ^ flags ^ size;
        let mut out = vec![flags, checksum, size];
        out.extend_from_slice(&data);
        out
    }

    #[test]
    fn crafted_solid_reuses_tables_and_window() {
        let b1 = build_test_block(true, 64, true, |bw| {
            for &ch in b"hello" {
                bw.write(ch as u64, 9);
            }
        });
        let b2 = build_test_block(false, 64, true, |bw| {
            // Symbol 265 = new distance, length slot 3 -> length 5.
            bw.write(265, 9);
            // DC symbol 4 (7-bit code) -> bits=1, base distance 5, extra bit 0.
            bw.write(4, 7);
            bw.write(0, 1);
        });
        let mut unpacker = Rar5Unpacker::new();
        let out1 = unpacker
            .decode_file(&b1, Some(5), false, AlgorithmVersion::Unpack50, 131072)
            .unwrap();
        assert_eq!(out1, b"hello");
        let out2 = unpacker
            .decode_file(&b2, Some(5), true, AlgorithmVersion::Unpack50, 131072)
            .unwrap();
        assert_eq!(out2, b"hello");
    }

    #[test]
    fn crafted_unpack70_uses_80_distance_symbols() {
        // v1 tables (80 DC symbols) with a literal followed by a match at
        // distance 1 (DC symbol 0) of length 2 (length slot 0).
        let block = build_test_block(true, 80, true, |bw| {
            bw.write(b'A' as u64, 9);
            bw.write(262, 9);
            bw.write(0, 7);
        });
        let mut unpacker = Rar5Unpacker::new();
        let out = unpacker
            .decode_file(&block, Some(3), false, AlgorithmVersion::Unpack70, 131072)
            .unwrap();
        assert_eq!(out, b"AAA");
    }

    #[test]
    fn crafted_arm_filter_record() {
        let raw = [0x10u8, 0x00, 0x00, 0xEB, 0x00, 0x00, 0x00, 0xEB];
        let block = build_test_block(true, 64, true, |bw| {
            // Symbol 256 = filter record.
            bw.write(256, 9);
            // block_start compact uint: 1 byte, value 0.
            bw.write(0, 2);
            bw.write(0, 8);
            // block_length compact uint: 1 byte, value 8.
            bw.write(0, 2);
            bw.write(8, 8);
            // Filter type 3 = ARM.
            bw.write(3, 3);
            for &b in &raw {
                bw.write(b as u64, 9);
            }
        });
        let mut unpacker = Rar5Unpacker::new();
        let (out, stats) = unpacker
            .decode_file_with_stats(&block, Some(8), false, AlgorithmVersion::Unpack50, 131072)
            .unwrap();
        assert_eq!(stats.filters, 1);
        // ARM filter subtracts (offset + p) >> 2 from 24-bit words ending in 0xEB.
        assert_eq!(out, [0x10, 0x00, 0x00, 0xEB, 0xFF, 0xFF, 0xFF, 0xEB]);
    }
}
