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
use filter::{apply_filter_with_scratch, read_filter_record, FilterKind, FilterRecord};
use huffman::{read_tables, read_tables_into, Rar5Tables};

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
    scratch: Vec<u8>,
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
            scratch: Vec::new(),
        }
    }

    #[inline(always)]
    fn push_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.filters.is_empty() && self.buf.is_empty() && self.buf_start == self.produced {
            (self.emit)(bytes)?;
            self.produced += bytes.len() as u64;
            self.buf_start = self.produced;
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
            return Err(RarError::InvalidStream(
                "filter starts before buffered output",
            ));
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
                        apply_filter_with_scratch(
                            &mut self.buf[..len],
                            rec.start,
                            rec.kind,
                            rec.channels,
                            &mut self.scratch,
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
    tables_valid: bool,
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
            tables_valid: false,
        }
    }

    /// Forget all shared state (window content, repeated distances, tables).
    pub fn reset(&mut self) {
        self.pos = 0;
        self.available = 0;
        self.rep = [0; 4];
        self.last_len = 0;
        // Keep the table allocations for the next file; validity is tracked
        // separately so a missing TablePresent record is still rejected.
        self.tables_valid = false;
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
            1,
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
        threads: usize,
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
        let file_window_start = self.pos;
        let mut produced: u64 = 0;
        let mut flushed: u64 = 0;
        let max_flush = if threads > 1 {
            2 * 1024 * 1024
        } else {
            256 * 1024
        };
        let flush_threshold = dict_size.saturating_sub(4100).min(max_flush).max(1) as u64;

        if threads > 1 && packed.len() >= 1024 * 1024 {
            if let Some(stats) = self.decode_mt_blocks(
                packed,
                unpacked_size,
                dc_symbols,
                progress,
                threads,
                &mut out,
                &mut produced,
                &mut flushed,
                file_window_start,
                flush_threshold,
            )? {
                let applied = out.finish()?;
                if applied != stats.filters {
                    return Err(RarError::InvalidStream("filter count mismatch"));
                }
                return Ok(stats);
            }
        }

        let mut pos = 0usize;
        let mut output_done = false;
        let mut last_progress = 0u64;

        while pos < packed.len() && !output_done {
            if let Some(expected) = unpacked_size {
                if produced >= expected {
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
            self.decode_block_direct(
                block,
                total_bits,
                flags,
                dc_symbols,
                unpacked_size,
                progress,
                &mut out,
                &mut produced,
                &mut flushed,
                &mut last_progress,
                &mut stats,
                file_window_start,
                flush_threshold,
                &mut output_done,
            )?;

            if output_done {
                break;
            }
            if flags & 0x40 != 0 {
                stats.last_block_seen = true;
                break;
            }
        }

        if let Some(expected) = unpacked_size {
            if produced != expected {
                return Err(RarError::InvalidStream(
                    "unpacked size does not match header",
                ));
            }
        } else if !stats.last_block_seen {
            return Err(RarError::InvalidStream("stream ended without last block"));
        }

        if let Some(cb) = progress {
            if produced != last_progress {
                cb(produced);
            }
        }
        flush_window_to_out(
            &self.window,
            dict_size,
            file_window_start,
            &mut flushed,
            produced,
            &mut out,
        )?;
        let applied = out.finish()?;
        if applied != stats.filters {
            return Err(RarError::InvalidStream("filter count mismatch"));
        }

        Ok(stats)
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_block_direct<F>(
        &mut self,
        block: &[u8],
        total_bits: usize,
        flags: u8,
        dc_symbols: usize,
        unpacked_size: Option<u64>,
        progress: Option<&dyn Fn(u64)>,
        out: &mut StreamOut<F>,
        produced: &mut u64,
        flushed: &mut u64,
        last_progress: &mut u64,
        stats: &mut DecodeStats,
        file_window_start: usize,
        flush_threshold: u64,
        output_done: &mut bool,
    ) -> Result<()>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        let dict_size = self.window.len();
        let mut br = BitReader::new(block, total_bits);

        if flags & 0x80 != 0 {
            if let Some(tables) = self.tables.as_mut() {
                read_tables_into(&mut br, dc_symbols, tables)?;
            } else {
                self.tables = Some(read_tables(&mut br, dc_symbols)?);
            }
            self.tables_valid = true;
        }

        if !self.tables_valid {
            return Err(RarError::InvalidStream("missing Huffman tables"));
        }
        let tables = self.tables.as_ref().unwrap();

        loop {
            if let Some(cb) = progress {
                if *produced >= (*last_progress).saturating_add(65_536) {
                    *last_progress = *produced;
                    cb(*produced);
                }
            }
            if let Some(expected) = unpacked_size {
                if *produced >= expected {
                    *output_done = true;
                    break;
                }
            }
            if br.remaining_bits() == 0 {
                break;
            }
            if *produced - *flushed >= flush_threshold {
                flush_window_to_out(
                    &self.window,
                    dict_size,
                    file_window_start,
                    &mut *flushed,
                    *produced,
                    out,
                )?;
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
                if expected_allows(*produced, unpacked_size) {
                    *produced += 1;
                }
                continue;
            }
            match sym {
                256 => {
                    flush_window_to_out(
                        &self.window,
                        dict_size,
                        file_window_start,
                        &mut *flushed,
                        *produced,
                        out,
                    )?;
                    let rec = read_filter_record(&mut br, *produced)?;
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
                            &mut *produced,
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
                            &mut *produced,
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
                            &mut *produced,
                            unpacked_size,
                        )?;
                        stats.matches += 1;
                    }
                }
                _ => return Err(RarError::InvalidStream("main symbol out of range")),
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decode_file_streaming<R, F>(
        &mut self,
        mut read_exact: R,
        unpacked_size: Option<u64>,
        solid: bool,
        algorithm: AlgorithmVersion,
        dictionary_size: u64,
        progress: Option<&dyn Fn(u64)>,
        threads: usize,
        emit: F,
    ) -> Result<DecodeStats>
    where
        R: FnMut(&mut [u8]) -> Result<()>,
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
        let file_window_start = self.pos;
        let mut produced: u64 = 0;
        let mut flushed: u64 = 0;
        let max_flush = if threads > 1 {
            2 * 1024 * 1024
        } else {
            256 * 1024
        };
        let flush_threshold = dict_size.saturating_sub(4100).min(max_flush).max(1) as u64;
        let mut output_done = false;
        let mut file_done = false;
        let mut last_progress = 0u64;
        let mut block_pool: Vec<Vec<u8>> = Vec::new();

        while !output_done && !file_done {
            if let Some(expected) = unpacked_size {
                if produced >= expected {
                    break;
                }
            }
            // Read a bounded batch of independent blocks. With threads > 1
            // these are tokenized in parallel, then applied in stream order.
            let batch_cap = if threads > 1 { threads * 2 } else { 1 };
            let mut batch: Vec<StreamBlock> = Vec::with_capacity(batch_cap);
            let mut batch_bytes = 0usize;
            while batch.len() < batch_cap {
                let buffer = block_pool.pop().unwrap_or_default();
                let block = read_stream_block(&mut read_exact, buffer)?;
                let block_len = block.data.len();
                let last = block.last;
                batch.push(block);
                batch_bytes += block_len;
                if last {
                    break;
                }
                if batch.len() > 0 && batch_bytes >= 4 * 1024 * 1024 {
                    break;
                }
            }
            if batch.is_empty() {
                break;
            }
            let eligible = threads > 1
                && batch.len() >= 2
                && batch
                    .iter()
                    .all(|b| b.flags & 0x80 != 0 && b.data.len() <= 0x80000);
            if !eligible {
                for block in &batch {
                    stats.blocks += 1;
                    self.decode_block_direct(
                        &block.data,
                        block.total_bits,
                        block.flags,
                        dc_symbols,
                        unpacked_size,
                        progress,
                        &mut out,
                        &mut produced,
                        &mut flushed,
                        &mut last_progress,
                        &mut stats,
                        file_window_start,
                        flush_threshold,
                        &mut output_done,
                    )?;
                    if block.last {
                        stats.last_block_seen = true;
                        file_done = true;
                    }
                    if output_done || file_done {
                        break;
                    }
                }
            } else {
                let mt_blocks: Vec<MtBlock<'_>> = batch
                    .iter()
                    .map(|b| MtBlock {
                        data: &b.data,
                        total_bits: b.total_bits,
                        last: b.last,
                    })
                    .collect();
                let workers = mt_blocks.len().min(threads).max(1);
                let mut results: Vec<Option<Result<Vec<Token>>>> =
                    (0..mt_blocks.len()).map(|_| None).collect();
                let per = mt_blocks.len().div_ceil(workers);
                std::thread::scope(|scope| {
                    for (in_chunk, out_chunk) in mt_blocks.chunks(per).zip(results.chunks_mut(per))
                    {
                        scope.spawn(move || {
                            let mut tables = Rar5Tables::empty();
                            for (block, slot) in in_chunk.iter().zip(out_chunk.iter_mut()) {
                                *slot = Some(decode_block_tokens(block, dc_symbols, &mut tables));
                            }
                        });
                    }
                });
                let mut last_applied: Option<usize> = None;
                for (bi, slot) in results.into_iter().enumerate() {
                    let block = &batch[bi];
                    let tokens = slot.ok_or(RarError::InvalidStream("worker result missing"))??;
                    if let Some(expected) = unpacked_size {
                        if produced >= expected {
                            output_done = true;
                            break;
                        }
                    }
                    stats.blocks += 1;
                    last_applied = Some(bi);
                    let done = self.apply_tokens(
                        &tokens,
                        &mut stats,
                        unpacked_size,
                        progress,
                        &mut out,
                        &mut produced,
                        &mut flushed,
                        &mut last_progress,
                        file_window_start,
                        flush_threshold,
                    )?;
                    if done {
                        output_done = true;
                    }
                    if block.last {
                        stats.last_block_seen = true;
                        file_done = true;
                        break;
                    }
                    if output_done {
                        break;
                    }
                }
                if let Some(bi) = last_applied {
                    let last_block = &mt_blocks[bi];
                    let mut br = BitReader::new(last_block.data, last_block.total_bits);
                    if let Some(tables) = self.tables.as_mut() {
                        read_tables_into(&mut br, dc_symbols, tables)?;
                    } else {
                        self.tables = Some(read_tables(&mut br, dc_symbols)?);
                    }
                    self.tables_valid = true;
                }
            }
            for block in batch {
                block_pool.push(block.data);
            }
        }
        if let Some(expected) = unpacked_size {
            if produced != expected {
                return Err(RarError::InvalidStream(
                    "unpacked size does not match header",
                ));
            }
        } else if !stats.last_block_seen {
            return Err(RarError::InvalidStream("stream ended without last block"));
        }
        if let Some(cb) = progress {
            if produced != last_progress {
                cb(produced);
            }
        }
        flush_window_to_out(
            &self.window,
            dict_size,
            file_window_start,
            &mut flushed,
            produced,
            &mut out,
        )?;
        let applied = out.finish()?;
        if applied != stats.filters {
            return Err(RarError::InvalidStream("filter count mismatch"));
        }
        Ok(stats)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_tokens<F>(
        &mut self,
        tokens: &[Token],
        stats: &mut DecodeStats,
        unpacked_size: Option<u64>,
        progress: Option<&dyn Fn(u64)>,
        out: &mut StreamOut<F>,
        produced: &mut u64,
        flushed: &mut u64,
        last_progress: &mut u64,
        file_window_start: usize,
        flush_threshold: u64,
    ) -> Result<bool>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        let dict_size = self.window.len();
        for token in tokens.iter().copied() {
            if let Some(expected) = unpacked_size {
                if *produced >= expected {
                    return Ok(true);
                }
            }
            if let Some(cb) = progress {
                if *produced >= (*last_progress).saturating_add(65_536) {
                    *last_progress = *produced;
                    cb(*produced);
                }
            }
            if *produced - *flushed >= flush_threshold {
                flush_window_to_out(
                    &self.window,
                    dict_size,
                    file_window_start,
                    flushed,
                    *produced,
                    out,
                )?;
            }
            match token {
                Token::Literals { bytes, len } => {
                    for &b in &bytes[..len as usize] {
                        stats.literals += 1;
                        let p = self.pos;
                        self.window[p] = b;
                        self.pos = if p + 1 == dict_size { 0 } else { p + 1 };
                        if self.available < dict_size {
                            self.available += 1;
                        }
                        if expected_allows(*produced, unpacked_size) {
                            *produced += 1;
                        }
                    }
                }
                Token::Match { len, dist } => {
                    let len = len as u64;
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
                            produced,
                            unpacked_size,
                        )?;
                        stats.matches += 1;
                    }
                }
                Token::Rep { k, len } => {
                    let len = len as u64;
                    let k = k as usize;
                    let dist = self.rep[k];
                    for i in (1..=k).rev() {
                        self.rep[i] = self.rep[i - 1];
                    }
                    self.rep[0] = dist;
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
                            produced,
                            unpacked_size,
                        )?;
                        stats.matches += 1;
                    }
                }
                Token::FullRep => {
                    if self.last_len > 0 {
                        let dist = self.rep[0];
                        if dist == 0 {
                            return Err(RarError::InvalidStream(
                                "repeat last match without distance",
                            ));
                        }
                        let len = self.last_len;
                        copy_match(
                            &mut self.window,
                            &mut self.pos,
                            &mut self.available,
                            dict_size,
                            dist,
                            len,
                            produced,
                            unpacked_size,
                        )?;
                        stats.matches += 1;
                    }
                }
                Token::Filter {
                    delta,
                    length,
                    kind,
                    channels,
                } => {
                    flush_window_to_out(
                        &self.window,
                        dict_size,
                        file_window_start,
                        flushed,
                        *produced,
                        out,
                    )?;
                    let rec = FilterRecord {
                        start: (*produced).saturating_add(delta),
                        length,
                        kind,
                        channels,
                    };
                    out.add_filter(rec)?;
                    stats.filters += 1;
                }
            }
        }
        Ok(unpacked_size.is_some_and(|expected| *produced >= expected))
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_mt_blocks<F>(
        &mut self,
        packed: &[u8],
        unpacked_size: Option<u64>,
        dc_symbols: usize,
        progress: Option<&dyn Fn(u64)>,
        threads: usize,
        out: &mut StreamOut<F>,
        produced: &mut u64,
        flushed: &mut u64,
        file_window_start: usize,
        flush_threshold: u64,
    ) -> Result<Option<DecodeStats>>
    where
        F: FnMut(&[u8]) -> Result<()>,
    {
        let Some(blocks) = parse_mt_blocks(packed)? else {
            return Ok(None);
        };
        let dict_size = self.window.len();
        if dict_size == 0 {
            return Err(RarError::InvalidHeader("zero dictionary size"));
        }
        let mut stats = DecodeStats::default();
        let mut last_progress = 0u64;
        let mut output_done = false;
        let mut file_done = false;
        let mut idx = 0usize;
        let mut last_processed: Option<MtBlock<'_>> = None;
        while idx < blocks.len() && !output_done && !file_done {
            let mut batch_end = idx;
            let mut batch_bytes = 0usize;
            while batch_end < blocks.len() && batch_end - idx < threads * 2 {
                let b = &blocks[batch_end];
                if batch_end > idx && batch_bytes + b.data.len() > 4 * 1024 * 1024 {
                    break;
                }
                batch_bytes += b.data.len();
                batch_end += 1;
            }
            let batch = &blocks[idx..batch_end];
            let workers = batch.len().min(threads).max(1);
            let mut results: Vec<Option<Result<Vec<Token>>>> =
                (0..batch.len()).map(|_| None).collect();
            if workers <= 1 {
                let mut tables = Rar5Tables::empty();
                for (i, block) in batch.iter().enumerate() {
                    results[i] = Some(decode_block_tokens(block, dc_symbols, &mut tables));
                }
            } else {
                let per = (batch.len() + workers - 1) / workers;
                std::thread::scope(|scope| {
                    for (in_chunk, out_chunk) in batch.chunks(per).zip(results.chunks_mut(per)) {
                        scope.spawn(move || {
                            let mut tables = Rar5Tables::empty();
                            for (block, slot) in in_chunk.iter().zip(out_chunk.iter_mut()) {
                                *slot = Some(decode_block_tokens(block, dc_symbols, &mut tables));
                            }
                        });
                    }
                });
            }
            for (bi, slot) in results.into_iter().enumerate() {
                let block = batch[bi];
                let tokens = slot.ok_or(RarError::InvalidStream("worker result missing"))??;
                stats.blocks += 1;
                if let Some(cb) = progress {
                    if *produced >= last_progress.saturating_add(65_536) {
                        last_progress = *produced;
                        cb(*produced);
                    }
                }
                if let Some(expected) = unpacked_size {
                    if *produced >= expected {
                        output_done = true;
                        break;
                    }
                }
                last_processed = Some(block);
                let done = self.apply_tokens(
                    &tokens,
                    &mut stats,
                    unpacked_size,
                    progress,
                    out,
                    produced,
                    flushed,
                    &mut last_progress,
                    file_window_start,
                    flush_threshold,
                )?;
                if done {
                    output_done = true;
                }
                if block.last {
                    stats.last_block_seen = true;
                    file_done = true;
                    break;
                }
                if output_done {
                    break;
                }
            }
            idx = batch_end;
        }
        if let Some(expected) = unpacked_size {
            if *produced != expected {
                return Err(RarError::InvalidStream(
                    "unpacked size does not match header",
                ));
            }
        } else if !stats.last_block_seen {
            return Err(RarError::InvalidStream("stream ended without last block"));
        }
        if let Some(cb) = progress {
            if *produced != last_progress {
                cb(*produced);
            }
        }
        flush_window_to_out(
            &self.window,
            dict_size,
            file_window_start,
            flushed,
            *produced,
            out,
        )?;
        if let Some(last_block) = last_processed {
            let mut br = BitReader::new(last_block.data, last_block.total_bits);
            if let Some(tables) = self.tables.as_mut() {
                read_tables_into(&mut br, dc_symbols, tables)?;
            } else {
                self.tables = Some(read_tables(&mut br, dc_symbols)?);
            }
            self.tables_valid = true;
        }
        Ok(Some(stats))
    }
}

struct StreamBlock {
    data: Vec<u8>,
    total_bits: usize,
    flags: u8,
    last: bool,
}

fn read_stream_block<R>(read_exact: &mut R, mut data: Vec<u8>) -> Result<StreamBlock>
where
    R: FnMut(&mut [u8]) -> Result<()>,
{
    let mut header = [0u8; 2];
    read_exact(&mut header)?;
    let flags = header[0];
    let checksum = header[1];
    let size_field = ((flags >> 3) & 3) as usize;
    if size_field == 3 {
        return Err(RarError::InvalidStream("invalid block size field"));
    }
    let size_bytes = size_field + 1;
    let mut size_buf = [0u8; 3];
    read_exact(&mut size_buf[..size_bytes])?;
    let mut block_size: u64 = 0;
    let mut checksum_calc = 0x5Au8 ^ flags;
    for (i, &b) in size_buf[..size_bytes].iter().enumerate() {
        checksum_calc ^= b;
        block_size |= (b as u64) << (8 * i);
    }
    if checksum_calc != checksum {
        return Err(RarError::InvalidStream("block checksum mismatch"));
    }
    let block_size_usize =
        usize::try_from(block_size).map_err(|_| RarError::LimitExceeded("block size"))?;
    data.clear();
    if data.capacity() < block_size_usize {
        data.try_reserve_exact(block_size_usize)
            .map_err(|_| RarError::LimitExceeded("block allocation"))?;
    }
    data.resize(block_size_usize, 0);
    if block_size_usize > 0 {
        read_exact(&mut data)?;
    }
    let used_bits = (flags & 7) as usize + 1;
    let total_bits = if block_size == 0 {
        0
    } else {
        ((block_size_usize - 1) * 8 + used_bits).min(data.len() * 8)
    };
    Ok(StreamBlock {
        data,
        total_bits,
        flags,
        last: flags & 0x40 != 0,
    })
}

#[derive(Clone, Copy)]
struct MtBlock<'a> {
    data: &'a [u8],
    total_bits: usize,
    last: bool,
}

#[derive(Clone, Copy)]
enum Token {
    Literals {
        bytes: [u8; 8],
        len: u8,
    },
    Match {
        len: u16,
        dist: u64,
    },
    Rep {
        k: u8,
        len: u16,
    },
    FullRep,
    Filter {
        delta: u64,
        length: u64,
        kind: FilterKind,
        channels: u8,
    },
}

fn parse_mt_blocks<'a>(packed: &'a [u8]) -> Result<Option<Vec<MtBlock<'a>>>> {
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    let mut saw_last = false;
    while pos < packed.len() {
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
        let used_bits = (flags & 7) as usize + 1;
        let total_bits = if block_size == 0 {
            0
        } else {
            ((block_size as usize - 1) * 8 + used_bits).min(block_size_usize * 8)
        };
        if flags & 0x80 == 0 || block_size_usize > 0x80000 {
            return Ok(None);
        }
        blocks.push(MtBlock {
            data: &packed[data_start..data_end],
            total_bits,
            last: flags & 0x40 != 0,
        });
        pos = data_end;
        if flags & 0x40 != 0 {
            saw_last = true;
            break;
        }
    }
    if blocks.len() < 2 || !saw_last {
        return Ok(None);
    }
    Ok(Some(blocks))
}

fn decode_block_tokens(
    block: &MtBlock<'_>,
    dc_symbols: usize,
    tables: &mut Rar5Tables,
) -> Result<Vec<Token>> {
    let mut br = BitReader::new(block.data, block.total_bits);
    read_tables_into(&mut br, dc_symbols, tables)?;
    let mut tokens = Vec::with_capacity(block.data.len() / 8 + 16);
    let mut lit_buf = [0u8; 8];
    let mut lit_len = 0usize;
    loop {
        if br.remaining_bits() == 0 {
            break;
        }
        let sym = tables.nc.decode(&mut br)?;
        if sym < 256 {
            lit_buf[lit_len] = sym as u8;
            lit_len += 1;
            if lit_len == 8 {
                tokens.push(Token::Literals {
                    bytes: lit_buf,
                    len: 8,
                });
                lit_len = 0;
            }
            continue;
        }
        if lit_len > 0 {
            tokens.push(Token::Literals {
                bytes: lit_buf,
                len: lit_len as u8,
            });
            lit_len = 0;
        }
        match sym {
            256 => {
                let rec = read_filter_record(&mut br, 0)?;
                if rec.length > 0 {
                    tokens.push(Token::Filter {
                        delta: rec.start,
                        length: rec.length,
                        kind: rec.kind,
                        channels: rec.channels,
                    });
                }
            }
            257 => tokens.push(Token::FullRep),
            258..=261 => {
                let k = (sym - 258) as u8;
                let slot = tables.rc.decode(&mut br)?;
                let len = decode_length_slot(slot as u32, &mut br)?;
                tokens.push(Token::Rep { k, len: len as u16 });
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
                tokens.push(Token::Match {
                    len: len as u16,
                    dist,
                });
            }
            _ => return Err(RarError::InvalidStream("main symbol out of range")),
        }
    }
    if lit_len > 0 {
        tokens.push(Token::Literals {
            bytes: lit_buf,
            len: lit_len as u8,
        });
    }
    Ok(tokens)
}

fn flush_window_to_out<F: FnMut(&[u8]) -> Result<()>>(
    window: &[u8],
    dict_size: usize,
    file_window_start: usize,
    flushed: &mut u64,
    produced: u64,
    out: &mut StreamOut<F>,
) -> Result<()> {
    let pow2 = dict_size.is_power_of_two();
    let mask = dict_size - 1;
    while *flushed < produced {
        let rel = (*flushed as usize).wrapping_add(file_window_start);
        let off = if pow2 { rel & mask } else { rel % dict_size };
        let want = (produced - *flushed) as usize;
        let chunk = want.min(dict_size - off);
        out.push_bytes(&window[off..off + chunk])?;
        *flushed += chunk as u64;
    }
    Ok(())
}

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
fn copy_match(
    window: &mut [u8],
    pos: &mut usize,
    available: &mut usize,
    dict_size: usize,
    dist: u64,
    len: u64,
    produced: &mut u64,
    expected: Option<u64>,
) -> Result<()> {
    if dist > dict_size as u64 {
        return Err(RarError::InvalidStream("match distance exceeds dictionary"));
    }
    let valid = dist <= *available as u64;
    let emit_limit = match expected {
        Some(e) => e.saturating_sub(*produced),
        None => u64::MAX,
    };
    *produced += len.min(emit_limit);
    let len_usize = usize::try_from(len).map_err(|_| RarError::LimitExceeded("match length"))?;
    let add = len.min(dict_size as u64) as usize;
    if dict_size.is_power_of_two() {
        let mask = dict_size - 1;
        let dst = *pos;
        let dist_usize = dist as usize;
        let src = (dst + dict_size - (dist_usize & mask)) & mask;
        if valid {
            if dst + len_usize <= dict_size {
                if dist_usize > 0
                    && src + len_usize <= dict_size
                    && (dst + len_usize <= src || src + len_usize <= dst)
                {
                    window.copy_within(src..src + len_usize, dst);
                    *pos = (dst + len_usize) & mask;
                    *available = (*available).saturating_add(add).min(dict_size);
                    return Ok(());
                }
                if dist_usize > 0 && dist_usize < len_usize && dist_usize <= dst {
                    window.copy_within(src..dst, dst);
                    let mut filled = dist_usize;
                    while filled < len_usize {
                        let chunk = (len_usize - filled).min(filled);
                        window.copy_within(dst..dst + chunk, dst + filled);
                        filled += chunk;
                    }
                    *pos = (dst + len_usize) & mask;
                    *available = (*available).saturating_add(add).min(dict_size);
                    return Ok(());
                }
            }
        } else if dst + len_usize <= dict_size {
            window[dst..dst + len_usize].fill(0);
            *pos = (dst + len_usize) & mask;
            *available = (*available).saturating_add(add).min(dict_size);
            return Ok(());
        }
        let mut d = dst;
        let mut s = src;
        if valid {
            let mut remaining = len_usize;
            while remaining > 0 {
                let b = window[s];
                window[d] = b;
                s = (s + 1) & mask;
                d = (d + 1) & mask;
                remaining -= 1;
            }
        } else {
            let mut remaining = len_usize;
            while remaining > 0 {
                window[d] = 0;
                d = (d + 1) & mask;
                remaining -= 1;
            }
        }
        *pos = d;
    } else {
        let dist_mod = (dist as usize) % dict_size;
        let mut src = (*pos + dict_size - dist_mod) % dict_size;
        let mut d = *pos;
        let mut remaining = len_usize;
        while remaining > 0 {
            let b = if valid { window[src] } else { 0 };
            window[d] = b;
            src = if src + 1 == dict_size { 0 } else { src + 1 };
            d = if d + 1 == dict_size { 0 } else { d + 1 };
            remaining -= 1;
        }
        *pos = d;
    }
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
        // window size 8, write "ab", then match dist=2 len=5 -> "abababa"
        let mut window = vec![0u8; 8];
        let mut pos = 0usize;
        let mut available = 0usize;
        let mut produced = 0u64;
        for &b in b"ab" {
            window[pos] = b;
            pos = (pos + 1) % 8;
            available += 1;
            produced += 1;
        }
        copy_match(
            &mut window,
            &mut pos,
            &mut available,
            8,
            2,
            5,
            &mut produced,
            None,
        )
        .unwrap();
        assert_eq!(produced, 7);
        assert_eq!(&window[..7], b"abababa");
        // Match beyond history (distance 8, only 7 bytes available) emits zeros.
        copy_match(
            &mut window,
            &mut pos,
            &mut available,
            8,
            8,
            3,
            &mut produced,
            None,
        )
        .unwrap();
        assert_eq!(produced, 10);
        assert_eq!(window[7], 0);
        assert_eq!(window[0], 0);
        assert_eq!(window[1], 0);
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
