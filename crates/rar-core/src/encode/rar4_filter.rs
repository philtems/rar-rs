//! RAR 4.x encoder-side standard VM filters (E8/E8E9, Itanium, Delta, RGB, Audio).
//!
//! Each standard filter is represented by the exact VM program recognized by
//! UnRAR / our decoder (`StandardFilter` table in `codec::rar4vm`). The
//! transforms below are the forward inverses of the decoder filters.

use crate::codec::bitwriter::BitWriter;
use crate::error::{RarError, Result};

use super::filter::{
    best_generic_delta, count_x86_opcodes, detect_delta_range, detect_x86, elf_machine,
    EncoderFilterOptions, FilterMode,
};

/// Maximum filter block length used by our encoder. It stays well below the
/// decoder's 122880-byte Delta limit and the 128 KiB RAR4 window.
pub(crate) const FILTER_BLOCK_SIZE: usize = 64 * 1024;

const E8_HEX: &str = "971b012807069808000000d13a101592ec50cb9920b925f0291915530312ae511035592b6004156d4066ab023449043602523e9700";
const E8E9_HEX: &str = "841b0128111069808000000d13a101c689d280ac9762855cc905c92f8148c8aa981895728881aac95b0020ab6a03355811a24821b01291f4b8";
const DELTA_HEX: &str = "2f019a4180ec27482f09766dd3ea415b5944e8175ce16c914c4e3f7700";
const ITANIUM_HEX: &str = "469e08080c0c00000e0e08080000080800006c115a04ac0cc4cc5c0818462408f9a0442512124585990c1400262558999003381a08dc02300c4ed11d89a1e2d0551133608c5a2306de0618007ffffc4dcc1917b306c444b2325a44c4a601f424888338ccc4110987a6e04602b22403e2a032548352c5b170";
const RGB_HEX: &str = "c5019a4195c9a64dba4b140af49b804c0015a6a807262ac9c48b8662320f8664240666711998cc433331990066883330ccd10e980b3334400cd14666199a28cc4980b3334500cd18666199a30cc8980b3334604cd10668a520626688334628050f320c4cd14668c50041e48fc8855e027cc9268183b09dc2de9c78acd668b40e71dbb249386e022a2c412b109882490314f4e19700";
const AUDIO_HEX: &str = "47019a4195e5720dc26482749324b14006d8384400a8013411dca1ba01990cc4033119a4066622604d9a400d668e60d030401826c1c8f6e62613789208e850bc5a07c6e9f520a9a0ed3733473966907019a39bcf258380c1bd30166e233493811609b050183b4dc84c059b88c528e0769390980b37118a59c480424843a947ee43346047d44a0dbbd359a486ee05094026c9342476a0306a20ea022004a041509e503fe6e128944601bd8b40f0681136c9a1923811419ca89510ee50662b00209511040262ac668c6aca2640b2671b4b26cc648a6271a2b8";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rar4FilterKind {
    E8,
    E8E9,
    Itanium,
    Delta,
    Rgb,
    Audio,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Rar4FilterRecord {
    pub start: usize,
    pub length: usize,
    pub kind: Rar4FilterKind,
    /// Optional initial R0 / R1 registers for the VM filter definition.
    pub init_r0: Option<u32>,
    pub init_r1: Option<u32>,
}

fn hex_bytes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).unwrap();
        let lo = (pair[1] as char).to_digit(16).unwrap();
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

pub(crate) fn standard_program(kind: Rar4FilterKind) -> Vec<u8> {
    match kind {
        Rar4FilterKind::E8 => hex_bytes(E8_HEX),
        Rar4FilterKind::E8E9 => hex_bytes(E8E9_HEX),
        Rar4FilterKind::Itanium => hex_bytes(ITANIUM_HEX),
        Rar4FilterKind::Delta => hex_bytes(DELTA_HEX),
        Rar4FilterKind::Rgb => hex_bytes(RGB_HEX),
        Rar4FilterKind::Audio => hex_bytes(AUDIO_HEX),
    }
}

fn itanium_get_bits(data: &[u8], base: usize, bit_pos: usize, count: u32) -> u32 {
    let addr = base + bit_pos / 8;
    let shift = (bit_pos & 7) as u32;
    let word = u32::from_le_bytes([data[addr], data[addr + 1], data[addr + 2], data[addr + 3]]);
    (word >> shift) & (u32::MAX >> (32 - count))
}

fn itanium_set_bits(data: &mut [u8], base: usize, bit_pos: usize, count: u32, value: u32) {
    let addr = base + bit_pos / 8;
    let shift = (bit_pos & 7) as u32;
    let mask = (u32::MAX >> (32 - count)) << shift;
    let mut word = u32::from_le_bytes([data[addr], data[addr + 1], data[addr + 2], data[addr + 3]]);
    word = (word & !mask) | ((value << shift) & mask);
    data[addr..addr + 4].copy_from_slice(&word.to_le_bytes());
}

fn encode_e8(block: &mut [u8], file_offset: u32, include_e9: bool) {
    const M: u32 = 0x0100_0000;
    let len = block.len();
    if len < 5 {
        return;
    }
    let mut cur = 0usize;
    while cur + 4 < len {
        let op = block[cur];
        if op == 0xE8 || (include_e9 && op == 0xE9) {
            let pos = file_offset.wrapping_add((cur + 1) as u32);
            let old = u32::from_le_bytes(block[cur + 1..cur + 5].try_into().unwrap());
            // Pick the unique non-identity preimage of the decoder mapping.
            let cand1 = old.wrapping_sub(M);
            let new = if (cand1 & 0x8000_0000) != 0 && (cand1.wrapping_add(pos) & 0x8000_0000) == 0
            {
                cand1
            } else {
                let cand2 = old.wrapping_add(pos);
                if (cand2 & 0x8000_0000) == 0 && (cand2.wrapping_sub(M) & 0x8000_0000) != 0 {
                    cand2
                } else {
                    old
                }
            };
            if new != old {
                block[cur + 1..cur + 5].copy_from_slice(&new.to_le_bytes());
            }
            cur += 5;
        } else {
            cur += 1;
        }
    }
}

fn encode_itanium(block: &mut [u8], file_offset: u32) {
    const MASKS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
    let len = block.len();
    if len < 21 {
        return;
    }
    let mut cur = 0usize;
    let mut offset = file_offset >> 4;
    while cur < len - 21 {
        let b = (block[cur] & 0x1F) as i32 - 0x10;
        if b >= 0 {
            let mask = MASKS[b as usize];
            if mask != 0 {
                for i in 0..=2u32 {
                    if mask & (1 << i) != 0 {
                        let start = i as usize * 41 + 5;
                        let op_type = itanium_get_bits(block, cur, start + 37, 4);
                        if op_type == 5 {
                            let v = itanium_get_bits(block, cur, start + 13, 20);
                            let nv = v.wrapping_add(offset) & 0xF_FFFF;
                            itanium_set_bits(block, cur, start + 13, 20, nv);
                        }
                    }
                }
            }
        }
        cur += 16;
        offset = offset.wrapping_add(1);
    }
}

fn encode_delta(block: &mut [u8], channels: usize) {
    if channels == 0 || block.is_empty() {
        return;
    }
    let input = block.to_vec();
    let mut src = 0usize;
    for c in 0..channels {
        let mut prev = 0u8;
        let mut dest = c;
        while dest < input.len() {
            let current = input[dest];
            block[src] = prev.wrapping_sub(current);
            prev = current;
            src += 1;
            dest += channels;
        }
    }
}

fn encode_rgb(block: &mut [u8], r0: u32, r1: u32) {
    let n = block.len();
    if !(3..0x1E000).contains(&n) || r0 < 3 || r1 > 2 {
        return;
    }
    let width_i = r0 as i64 - 3;
    if width_i < 0 || width_i as usize > n {
        return;
    }
    let width = width_i as usize;
    let pos_r = r1 as usize;
    // Undo the decoder's green-channel restoration to obtain the per-plan
    // prediction targets.
    let mut pre = block.to_vec();
    let mut i = pos_r;
    while i + 2 < n {
        let g = pre[i + 1];
        pre[i] = pre[i].wrapping_sub(g);
        pre[i + 2] = pre[i + 2].wrapping_sub(g);
        i += 3;
    }
    let mut out = vec![0u8; n];
    let mut s = 0usize;
    for ch in 0..3usize {
        let mut prev = 0u32;
        let mut idx = ch;
        while idx < n {
            let predicted = if idx >= width + 3 {
                let upper = pre[idx - width] as u32;
                let upper_left = pre[idx - width - 3] as u32;
                let p = prev.wrapping_add(upper).wrapping_sub(upper_left);
                let pa = (p.wrapping_sub(prev) as i32).wrapping_abs();
                let pb = (p.wrapping_sub(upper) as i32).wrapping_abs();
                let pc = (p.wrapping_sub(upper_left) as i32).wrapping_abs();
                if pa <= pb && pa <= pc {
                    prev
                } else if pb <= pc {
                    upper
                } else {
                    upper_left
                }
            } else {
                prev
            };
            out[s] = (predicted as u8).wrapping_sub(pre[idx]);
            s += 1;
            prev = pre[idx] as u32;
            idx += 3;
        }
    }
    block.copy_from_slice(&out);
}

fn encode_audio(block: &mut [u8], channels: u32) {
    let n = block.len();
    let ch = channels as usize;
    if n >= 0x1E000 || ch == 0 || ch > 128 {
        return;
    }
    let input = block.to_vec();
    let mut out = vec![0u8; n];
    let mut s = 0usize;
    for c in 0..ch {
        let mut prev_byte = 0u32;
        let mut prev_delta = 0i32;
        let mut d1 = 0i32;
        let mut d2 = 0i32;
        let mut k1 = 0i32;
        let mut k2 = 0i32;
        let mut k3 = 0i32;
        let mut dif = [0u32; 7];
        let mut byte_count = 0usize;
        let mut i = c;
        while i < n {
            let d3 = d2;
            d2 = prev_delta.wrapping_sub(d1);
            d1 = prev_delta;
            let pred = prev_byte
                .wrapping_mul(8)
                .wrapping_add((k1 as u32).wrapping_mul(d1 as u32))
                .wrapping_add((k2 as u32).wrapping_mul(d2 as u32))
                .wrapping_add((k3 as u32).wrapping_mul(d3 as u32));
            let pred = (pred >> 3) & 0xFF;
            let orig = input[i] as u32;
            let cur = pred.wrapping_sub(orig) & 0xFF;
            out[s] = cur as u8;
            s += 1;
            prev_delta = (orig.wrapping_sub(prev_byte) as u8 as i8) as i32;
            prev_byte = orig;
            let d = (cur as i8 as i32).wrapping_shl(3);
            dif[0] = dif[0].wrapping_add(d.wrapping_abs() as u32);
            dif[1] = dif[1].wrapping_add(d.wrapping_sub(d1).wrapping_abs() as u32);
            dif[2] = dif[2].wrapping_add(d.wrapping_add(d1).wrapping_abs() as u32);
            dif[3] = dif[3].wrapping_add(d.wrapping_sub(d2).wrapping_abs() as u32);
            dif[4] = dif[4].wrapping_add(d.wrapping_add(d2).wrapping_abs() as u32);
            dif[5] = dif[5].wrapping_add(d.wrapping_sub(d3).wrapping_abs() as u32);
            dif[6] = dif[6].wrapping_add(d.wrapping_add(d3).wrapping_abs() as u32);
            if (byte_count & 0x1F) == 0 {
                let mut min_dif = dif[0];
                let mut num_min = 0usize;
                for (j, &val) in dif.iter().enumerate().skip(1) {
                    if val < min_dif {
                        min_dif = val;
                        num_min = j;
                    }
                }
                dif = [0; 7];
                match num_min {
                    1 if k1 >= -16 => k1 -= 1,
                    2 if k1 < 16 => k1 += 1,
                    3 if k2 >= -16 => k2 -= 1,
                    4 if k2 < 16 => k2 += 1,
                    5 if k3 >= -16 => k3 -= 1,
                    6 if k3 < 16 => k3 += 1,
                    _ => {}
                }
            }
            i += ch;
            byte_count += 1;
        }
    }
    block.copy_from_slice(&out);
}

fn apply_block(block: &mut [u8], start: usize, kind: Rar4FilterKind, init_r0: u32, init_r1: u32) {
    match kind {
        Rar4FilterKind::E8 => encode_e8(block, start as u32, false),
        Rar4FilterKind::E8E9 => encode_e8(block, start as u32, true),
        Rar4FilterKind::Itanium => encode_itanium(block, start as u32),
        Rar4FilterKind::Delta => encode_delta(block, init_r0.max(1) as usize),
        Rar4FilterKind::Rgb => encode_rgb(block, init_r0, init_r1),
        Rar4FilterKind::Audio => encode_audio(block, init_r0),
    }
}

fn push_range(
    data: &mut [u8],
    records: &mut Vec<Rar4FilterRecord>,
    start: usize,
    len: usize,
    kind: Rar4FilterKind,
    init_r0: u32,
    init_r1: u32,
) {
    if len == 0 {
        return;
    }
    let end = start + len;
    let mut pos = start;
    while pos < end {
        let mut block_len = (end - pos).min(FILTER_BLOCK_SIZE);
        let align = match kind {
            Rar4FilterKind::Delta | Rar4FilterKind::Audio => init_r0.max(1) as usize,
            Rar4FilterKind::Rgb => 3,
            _ => 1,
        };
        if pos + block_len < end && block_len >= align {
            block_len -= block_len % align;
        }
        let min_len = match kind {
            Rar4FilterKind::E8 | Rar4FilterKind::E8E9 => 4,
            Rar4FilterKind::Itanium => 21,
            Rar4FilterKind::Delta | Rar4FilterKind::Rgb | Rar4FilterKind::Audio => 1,
        };
        if block_len < min_len {
            break;
        }
        apply_block(&mut data[pos..pos + block_len], pos, kind, init_r0, init_r1);
        records.push(Rar4FilterRecord {
            start: pos,
            length: block_len,
            kind,
            init_r0: if kind == Rar4FilterKind::Delta
                || kind == Rar4FilterKind::Rgb
                || kind == Rar4FilterKind::Audio
            {
                Some(init_r0)
            } else {
                None
            },
            init_r1: if kind == Rar4FilterKind::Rgb {
                Some(init_r1)
            } else {
                None
            },
        });
        pos += block_len;
    }
}

fn bmp_rgb_regs(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 54 || &data[..2] != b"BM" {
        return None;
    }
    let pixel_offset = u32::from_le_bytes([data[10], data[11], data[12], data[13]]) as usize;
    let dib_size = u32::from_le_bytes([data[14], data[15], data[16], data[17]]) as usize;
    if dib_size < 40 || pixel_offset >= data.len() {
        return None;
    }
    let width = i32::from_le_bytes([data[18], data[19], data[20], data[21]]);
    let height = i32::from_le_bytes([data[22], data[23], data[24], data[25]]);
    let bpp = u16::from_le_bytes([data[28], data[29]]);
    let compression = u32::from_le_bytes([data[30], data[31], data[32], data[33]]);
    if width <= 0 || height == 0 || bpp != 24 || compression != 0 {
        return None;
    }
    let row = width as usize * 3;
    let stride = (row + 3) & !3;
    let rows = height.unsigned_abs() as usize;
    let available = data.len() - pixel_offset;
    if stride == 0 || stride.saturating_mul(rows) > available {
        return None;
    }
    // The RGB VM filter uses Width = R0 - 3; R1 selects the triplet offset in
    // the decoder's green-restoration loop (0 for BGR byte order).
    Some(((stride + 3) as u32, 0))
}

/// Detect and apply RAR4 encoder filters. Returns the transformed bytes and
/// filter records (absolute ranges in the original data).
pub(crate) fn apply_encoder_filters4(
    data: &[u8],
    opts: &EncoderFilterOptions,
) -> Result<(Vec<u8>, Vec<Rar4FilterRecord>)> {
    opts.validate()?;
    let mut encoded = data.to_vec();
    let mut records = Vec::new();
    if data.is_empty() {
        return Ok((encoded, records));
    }

    let delta_force = opts.delta == FilterMode::Force;
    let exec_force = opts.executable == FilterMode::Force;
    if delta_force && !exec_force {
        let channels = opts
            .delta_channels
            .map(u32::from)
            .unwrap_or_else(|| best_generic_delta(data, None).unwrap_or(4) as u32);
        push_range(
            &mut encoded,
            &mut records,
            0,
            data.len(),
            Rar4FilterKind::Delta,
            channels,
            0,
        );
        return Ok((encoded, records));
    }

    let known_delta = detect_delta_range(data);
    let mut exec_kind = None;
    if exec_force {
        if elf_machine(data) == Some(50) {
            exec_kind = Some(Rar4FilterKind::Itanium);
        } else {
            let (_, e9) = count_x86_opcodes(data);
            exec_kind = Some(if e9 > 0 {
                Rar4FilterKind::E8E9
            } else {
                Rar4FilterKind::E8
            });
        }
    } else if opts.executable == FilterMode::Auto && known_delta.is_none() {
        if elf_machine(data) == Some(50) {
            exec_kind = Some(Rar4FilterKind::Itanium);
        } else if detect_x86(data) {
            let (_, e9) = count_x86_opcodes(data);
            exec_kind = Some(if e9 > 0 {
                Rar4FilterKind::E8E9
            } else {
                Rar4FilterKind::E8
            });
        }
    }
    if let Some(kind) = exec_kind {
        push_range(&mut encoded, &mut records, 0, data.len(), kind, 0, 0);
        return Ok((encoded, records));
    }

    if opts.delta == FilterMode::Disabled {
        return Ok((encoded, records));
    }
    if let Some((start, len, detected_ch)) = known_delta {
        let is_wav = data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WAVE";
        if let Some(forced) = opts.delta_channels {
            push_range(
                &mut encoded,
                &mut records,
                start,
                len,
                Rar4FilterKind::Delta,
                forced as u32,
                0,
            );
        } else if is_wav {
            // WAV: the standard RAR4 audio predictor works per byte lane.
            push_range(
                &mut encoded,
                &mut records,
                start,
                len,
                Rar4FilterKind::Audio,
                detected_ch as u32,
                0,
            );
        } else if let Some((r0, r1)) = bmp_rgb_regs(data) {
            push_range(
                &mut encoded,
                &mut records,
                start,
                len,
                Rar4FilterKind::Rgb,
                r0,
                r1,
            );
        } else {
            push_range(
                &mut encoded,
                &mut records,
                start,
                len,
                Rar4FilterKind::Delta,
                detected_ch as u32,
                0,
            );
        }
        return Ok((encoded, records));
    }
    if opts.delta == FilterMode::Auto {
        if let Some(ch) = best_generic_delta(data, opts.delta_channels) {
            push_range(
                &mut encoded,
                &mut records,
                0,
                data.len(),
                Rar4FilterKind::Delta,
                ch as u32,
                0,
            );
        }
    }
    Ok((encoded, records))
}

/// Encode a RAR VM number (`RarVM::ReadData` format).
fn write_vm_uint(bw: &mut BitWriter, v: u32) {
    if v <= 15 {
        bw.write_bits(0, 2);
        bw.write_bits(v as u64, 4);
    } else if v <= 255 {
        bw.write_bits(1, 2);
        bw.write_bits(v as u64, 8);
    } else if v <= 0xFFFF {
        bw.write_bits(2, 2);
        bw.write_bits(v as u64, 16);
    } else if v >= 0xFFFF_FF00 {
        bw.write_bits(1, 2);
        bw.write_bits(0, 4);
        bw.write_bits((v & 0xFF) as u64, 8);
    } else {
        bw.write_bits(3, 2);
        bw.write_bits(v as u64, 32);
    }
}

/// Build the `ReadVMCode` byte payload (definition fields) for one filter.
pub(crate) fn build_filter_definition(
    slot_number: u32,
    block_start_rel: u32,
    record: &Rar4FilterRecord,
    include_program: bool,
) -> Result<(u8, Vec<u8>)> {
    let mut def = BitWriter::new();
    // Slot field: 0 resets slots (first definition of a member), n>=1 uses
    // slot n-1 and creates it when n-1 == current slot count.
    write_vm_uint(&mut def, slot_number);
    write_vm_uint(&mut def, block_start_rel);
    write_vm_uint(&mut def, record.length as u32);
    let mut flags = 0x80u8 | 0x20; // slot present, block length present
    let mut init_mask = 0u8;
    if record.init_r0.is_some() {
        init_mask |= 1;
    }
    if record.init_r1.is_some() {
        init_mask |= 2;
    }
    if init_mask != 0 {
        flags |= 0x10;
        def.write_bits(init_mask as u64, 7);
        if let Some(r0) = record.init_r0 {
            write_vm_uint(&mut def, r0);
        }
        if let Some(r1) = record.init_r1 {
            write_vm_uint(&mut def, r1);
        }
    }
    if include_program {
        let prog = standard_program(record.kind);
        write_vm_uint(&mut def, prog.len() as u32);
        for b in &prog {
            def.write_bits(*b as u64, 8);
        }
    }
    let (def_bytes, _used) = def.finish();
    if def_bytes.is_empty() || def_bytes.len() >= 0x10000 {
        return Err(RarError::InvalidStream("RAR4 filter definition size"));
    }
    let len = def_bytes.len();
    if len <= 6 {
        flags |= (len - 1) as u8;
    } else if len <= 262 {
        flags |= 6;
    } else {
        flags |= 7;
    }
    let mut payload = Vec::with_capacity(len + 3);
    payload.push(flags);
    if len > 6 && len <= 262 {
        payload.push((len - 7) as u8);
    } else if len > 262 {
        payload.push((len >> 8) as u8);
        payload.push(len as u8);
    }
    payload.extend_from_slice(&def_bytes);
    Ok((flags, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::crc::crc32;

    #[test]
    fn standard_program_checksums_match_decoder_table() {
        for (kind, len, crc) in [
            (Rar4FilterKind::E8, 53, 0xAD57_6887u32),
            (Rar4FilterKind::E8E9, 57, 0x3CD7_E57E),
            (Rar4FilterKind::Itanium, 120, 0x3769_893F),
            (Rar4FilterKind::Delta, 29, 0x0E06_077D),
            (Rar4FilterKind::Rgb, 149, 0x1C2C_5DC8),
            (Rar4FilterKind::Audio, 216, 0xBC85_E701),
        ] {
            let p = standard_program(kind);
            assert_eq!(p.len(), len);
            assert_eq!(crc32(&p), crc);
        }
    }
}
