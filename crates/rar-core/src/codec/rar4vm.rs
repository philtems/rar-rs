//! RAR 2.9–4.x virtual machine filters and standard RAR filters.
//!
//! Implements UnRAR's filter definition parser, VM bytecode interpreter,
//! seven standard filters and the per-member pending filter queue.

use crate::codec::rar4::Rar4BitReader;
use crate::crypto::crc::crc32;
use crate::error::{RarError, Result};

const VM_MEMSIZE: usize = 0x40000;
const VM_MEMMASK: u32 = 0x3FFFF;
const VM_GLOBALMEMADDR: usize = 0x3C000;
const VM_GLOBALMEMSIZE: usize = 0x2000;
const VM_FIXEDGLOBALSIZE: usize = 64;
const MAX_FILTERS: usize = 8192;
const MAX_OP_COUNT: i32 = 25_000_000;

const VM_FC: u32 = 1;
const VM_FZ: u32 = 2;
const VM_FS: u32 = 0x8000_0000;

const VM_MOV: u8 = 0;
const VM_CMP: u8 = 1;
const VM_ADD: u8 = 2;
const VM_SUB: u8 = 3;
const VM_JZ: u8 = 4;
const VM_JNZ: u8 = 5;
const VM_INC: u8 = 6;
const VM_DEC: u8 = 7;
const VM_JMP: u8 = 8;
const VM_XOR: u8 = 9;
const VM_AND: u8 = 10;
const VM_OR: u8 = 11;
const VM_TEST: u8 = 12;
const VM_JS: u8 = 13;
const VM_JNS: u8 = 14;
const VM_JB: u8 = 15;
const VM_JBE: u8 = 16;
const VM_JA: u8 = 17;
const VM_JAE: u8 = 18;
const VM_PUSH: u8 = 19;
const VM_POP: u8 = 20;
const VM_CALL: u8 = 21;
const VM_RET: u8 = 22;
const VM_NOT: u8 = 23;
const VM_SHL: u8 = 24;
const VM_SHR: u8 = 25;
const VM_SAR: u8 = 26;
const VM_NEG: u8 = 27;
const VM_PUSHA: u8 = 28;
const VM_POPA: u8 = 29;
const VM_PUSHF: u8 = 30;
const VM_POPF: u8 = 31;
const VM_MOVZX: u8 = 32;
const VM_MOVSX: u8 = 33;
const VM_XCHG: u8 = 34;
const VM_MUL: u8 = 35;
const VM_DIV: u8 = 36;
const VM_ADC: u8 = 37;
const VM_SBB: u8 = 38;
const VM_PRINT: u8 = 39;

const VMCF_OPMASK: u8 = 3;
const VMCF_BYTEMODE: u8 = 4;
const VMCF_JUMP: u8 = 8;
const VMCF_PROC: u8 = 16;
const VMCF_USEFLAGS: u8 = 32;
const VMCF_CHFLAGS: u8 = 64;

const CMD_FLAGS: [u8; 40] = [
    VMCF_OPMASK & 2 | VMCF_BYTEMODE,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    1 | VMCF_JUMP | VMCF_USEFLAGS,
    1 | VMCF_JUMP | VMCF_USEFLAGS,
    1 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    1 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    1 | VMCF_JUMP,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    1 | VMCF_JUMP | VMCF_USEFLAGS,
    1 | VMCF_JUMP | VMCF_USEFLAGS,
    1 | VMCF_JUMP | VMCF_USEFLAGS,
    1 | VMCF_JUMP | VMCF_USEFLAGS,
    1 | VMCF_JUMP | VMCF_USEFLAGS,
    1 | VMCF_JUMP | VMCF_USEFLAGS,
    1,
    1,
    1 | VMCF_PROC,
    VMCF_PROC,
    1 | VMCF_BYTEMODE,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    2 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    1 | VMCF_BYTEMODE | VMCF_CHFLAGS,
    0,
    0,
    VMCF_USEFLAGS,
    VMCF_CHFLAGS,
    2,
    2,
    2 | VMCF_BYTEMODE,
    2 | VMCF_BYTEMODE,
    2 | VMCF_BYTEMODE,
    2 | VMCF_BYTEMODE | VMCF_USEFLAGS | VMCF_CHFLAGS,
    2 | VMCF_BYTEMODE | VMCF_USEFLAGS | VMCF_CHFLAGS,
    0,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum StandardFilter {
    None,
    E8,
    E8E9,
    Itanium,
    Delta,
    Rgb,
    Audio,
    Upcase,
}

#[derive(Clone, Debug)]
enum Operand {
    Reg(u8),
    Int(u32),
    Mem { reg: Option<u8>, base: u32 },
}

#[derive(Clone, Debug)]
struct VmCommand {
    op: u8,
    byte_mode: bool,
    op1: Operand,
    op2: Operand,
}

#[derive(Clone)]
struct VmProgram {
    standard: StandardFilter,
    commands: Vec<VmCommand>,
    static_data: Vec<u8>,
}

#[derive(Clone)]
struct FilterSlot {
    program: VmProgram,
    retained: Vec<u8>,
    exec_count: u32,
    old_length: u32,
}

impl Default for FilterSlot {
    fn default() -> Self {
        Self {
            program: VmProgram {
                standard: StandardFilter::None,
                commands: Vec::new(),
                static_data: Vec::new(),
            },
            retained: Vec::new(),
            exec_count: 0,
            old_length: 0,
        }
    }
}

#[derive(Clone)]
struct PendingFilter {
    slot: usize,
    block_start: u32,
    block_length: u32,
    next_window: bool,
    init_r: [u32; 7],
    params: Vec<u8>,
    exec_count: u32,
}

pub(crate) struct Rar4Vm {
    slots: Vec<FilterSlot>,
    pending: Vec<Option<PendingFilter>>,
    last_filter: usize,
    mem: Vec<u8>,
}

impl Default for Rar4Vm {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar4Vm {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            pending: Vec::new(),
            last_filter: 0,
            mem: vec![0u8; VM_MEMSIZE + 8],
        }
    }

    pub fn clear_pending(&mut self) {
        self.pending.clear();
    }

    pub fn reset_slots(&mut self) {
        self.slots.clear();
        self.pending.clear();
        self.last_filter = 0;
    }

    fn read_data(inp: &mut Rar4BitReader<'_>) -> u32 {
        let data = inp.peek_bits(16);
        match data & 0xC000 {
            0 => {
                inp.skip(6);
                (data >> 10) & 0x0F
            }
            0x4000 => {
                if (data & 0x3C00) == 0 {
                    inp.skip(14);
                    0xFFFF_FF00 | ((data >> 2) & 0xFF)
                } else {
                    inp.skip(10);
                    (data >> 6) & 0xFF
                }
            }
            0x8000 => {
                inp.skip(2);
                inp.read_bits(16)
            }
            _ => {
                inp.skip(2);
                let hi = inp.read_bits(16);
                let lo = inp.read_bits(16);
                (hi << 16) | lo
            }
        }
    }

    fn decode_arg(inp: &mut Rar4BitReader<'_>, byte_mode: bool) -> Operand {
        let data = inp.peek_bits(16);
        if (data & 0x8000) != 0 {
            let reg = ((data >> 12) & 7) as u8;
            inp.skip(4);
            Operand::Reg(reg)
        } else if (data & 0xC000) == 0 {
            if byte_mode {
                let val = (data >> 6) & 0xFF;
                inp.skip(10);
                Operand::Int(val)
            } else {
                inp.skip(2);
                let val = Self::read_data(inp);
                Operand::Int(val)
            }
        } else if (data & 0x2000) == 0 {
            let reg = ((data >> 10) & 7) as u8;
            inp.skip(6);
            Operand::Mem {
                reg: Some(reg),
                base: 0,
            }
        } else {
            let reg;
            if (data & 0x1000) == 0 {
                reg = Some(((data >> 9) & 7) as u8);
                inp.skip(7);
            } else {
                reg = None;
                inp.skip(4);
            }
            let base = Self::read_data(inp);
            Operand::Mem { reg, base }
        }
    }

    fn identify_standard(code: &[u8]) -> StandardFilter {
        let crc = crc32(code);
        match (code.len(), crc) {
            (53, 0xAD57_6887) => StandardFilter::E8,
            (57, 0x3CD7_E57E) => StandardFilter::E8E9,
            (120, 0x3769_893F) => StandardFilter::Itanium,
            (29, 0x0E06_077D) => StandardFilter::Delta,
            (149, 0x1C2C_5DC8) => StandardFilter::Rgb,
            (216, 0xBC85_E701) => StandardFilter::Audio,
            (40, 0x46B9_C560) => StandardFilter::Upcase,
            _ => StandardFilter::None,
        }
    }

    fn prepare(code: &[u8]) -> VmProgram {
        let mut prog = VmProgram {
            standard: StandardFilter::None,
            commands: Vec::new(),
            static_data: Vec::new(),
        };
        let mut xor_sum = 0u8;
        for &b in code.iter().skip(1) {
            xor_sum ^= b;
        }
        if !code.is_empty() && xor_sum == code[0] {
            let standard = Self::identify_standard(code);
            if standard != StandardFilter::None {
                prog.standard = standard;
                prog.commands.push(VmCommand {
                    op: VM_RET,
                    byte_mode: false,
                    op1: Operand::Int(0),
                    op2: Operand::Int(0),
                });
                return prog;
            }
            let mut inp = Rar4BitReader::new(code);
            inp.skip(8); // checksum byte
            let data_flag = inp.peek_bits(16);
            inp.skip(1);
            if (data_flag & 0x8000) != 0 {
                let data_size = (Self::read_data(&mut inp) as usize) + 1;
                for _ in 0..data_size {
                    if inp.byte_pos() >= code.len() {
                        break;
                    }
                    let b = inp.read_bits(8) as u8;
                    prog.static_data.push(b);
                }
            }
            let mut guard_iters = 0usize;
            let max_iters = code.len().saturating_mul(4).saturating_add(16);
            while inp.byte_pos() < code.len() && guard_iters < max_iters {
                guard_iters += 1;
                let bits = inp.peek_bits(16);
                let op;
                if (bits & 0x8000) == 0 {
                    op = ((bits >> 12) & 0x0F) as u8;
                    inp.skip(4);
                } else {
                    op = (((bits >> 10) as i32) - 24) as u8;
                    inp.skip(6);
                }
                if op as usize >= CMD_FLAGS.len() {
                    break;
                }
                let flags = CMD_FLAGS[op as usize];
                let byte_mode = if (flags & VMCF_BYTEMODE) != 0 {
                    let bm = (inp.peek_bits(16) & 0x8000) != 0;
                    inp.skip(1);
                    bm
                } else {
                    false
                };
                let cmd_index = prog.commands.len();
                let op_num = flags & VMCF_OPMASK;
                let mut op1 = Operand::Int(0);
                let mut op2 = Operand::Int(0);
                if op_num > 0 {
                    op1 = Self::decode_arg(&mut inp, byte_mode);
                    if op_num == 2 {
                        op2 = Self::decode_arg(&mut inp, byte_mode);
                    } else if (flags & (VMCF_JUMP | VMCF_PROC)) != 0 {
                        if let Operand::Int(c) = op1 {
                            let mut dist = c as i32;
                            if dist >= 256 {
                                dist -= 256;
                            } else {
                                if dist >= 136 {
                                    dist -= 264;
                                } else if dist >= 16 {
                                    dist -= 8;
                                } else if dist >= 8 {
                                    dist -= 16;
                                }
                                dist += cmd_index as i32;
                            }
                            op1 = Operand::Int(dist as u32);
                        }
                    }
                }
                prog.commands.push(VmCommand {
                    op,
                    byte_mode,
                    op1,
                    op2,
                });
            }
        }
        prog.commands.push(VmCommand {
            op: VM_RET,
            byte_mode: false,
            op1: Operand::Int(0),
            op2: Operand::Int(0),
        });
        prog
    }

    pub fn add_code(
        &mut self,
        first_byte: u8,
        code: &[u8],
        unp_ptr: u32,
        wr_ptr: u32,
        win_mask: u32,
    ) -> Result<()> {
        let mut inp = Rar4BitReader::new(code);
        let filt_pos: usize;
        if (first_byte & 0x80) != 0 {
            let fp = Self::read_data(&mut inp);
            if fp == 0 {
                self.reset_slots();
                filt_pos = 0;
            } else {
                filt_pos = (fp - 1) as usize;
            }
        } else {
            filt_pos = self.last_filter;
        }
        if filt_pos > self.slots.len() {
            return Err(RarError::InvalidStream("RAR VM filter slot out of range"));
        }
        self.last_filter = filt_pos;
        let new_filter = filt_pos == self.slots.len();
        if new_filter {
            if filt_pos > MAX_FILTERS {
                return Err(RarError::LimitExceeded("too many RAR VM filters"));
            }
            self.slots.push(FilterSlot::default());
            self.slots[filt_pos].exec_count = 0;
        } else {
            let ec = self.slots[filt_pos].exec_count;
            self.slots[filt_pos].exec_count = ec.wrapping_add(1);
        }
        let exec_count = self.slots[filt_pos].exec_count;

        self.pending.retain(|x| x.is_some());
        if self.pending.len() >= MAX_FILTERS {
            return Err(RarError::LimitExceeded("too many pending RAR VM filters"));
        }

        let mut block_start = Self::read_data(&mut inp);
        if (first_byte & 0x40) != 0 {
            block_start = block_start.wrapping_add(258);
        }
        let block_start_abs = block_start.wrapping_add(unp_ptr) & win_mask;
        let block_length;
        if (first_byte & 0x20) != 0 {
            block_length = Self::read_data(&mut inp);
            self.slots[filt_pos].old_length = block_length;
        } else {
            block_length = self.slots[filt_pos].old_length;
        }
        let next_window =
            wr_ptr != unp_ptr && ((wr_ptr.wrapping_sub(unp_ptr)) & win_mask) <= block_start;
        let mut init_r = [0u32; 7];
        init_r[3] = VM_GLOBALMEMADDR as u32;
        init_r[4] = block_length;
        init_r[5] = exec_count;
        if (first_byte & 0x10) != 0 {
            let init_mask = inp.peek_bits(16) >> 9;
            inp.skip(7);
            for (i, slot) in init_r.iter_mut().enumerate() {
                if (init_mask & (1 << i)) != 0 {
                    *slot = Self::read_data(&mut inp);
                }
            }
        }
        if new_filter {
            let vm_code_size = Self::read_data(&mut inp) as usize;
            if vm_code_size == 0 || vm_code_size >= 0x10000 {
                return Err(RarError::InvalidStream("invalid RAR VM code size"));
            }
            if inp.byte_pos().saturating_add(vm_code_size) > code.len() {
                return Err(RarError::InvalidStream("RAR VM code exceeds block"));
            }
            let mut vm_code = Vec::with_capacity(vm_code_size);
            for _ in 0..vm_code_size {
                vm_code.push(inp.read_bits(8) as u8);
            }
            self.slots[filt_pos].program = Self::prepare(&vm_code);
        }
        let mut params = Vec::new();
        if (first_byte & 0x08) != 0 {
            let data_size = Self::read_data(&mut inp) as usize;
            if data_size > VM_GLOBALMEMSIZE - VM_FIXEDGLOBALSIZE {
                return Err(RarError::InvalidStream("RAR VM params too large"));
            }
            params.reserve(data_size);
            for _ in 0..data_size {
                params.push(inp.read_bits(8) as u8);
            }
        }
        self.pending.push(Some(PendingFilter {
            slot: filt_pos,
            block_start: block_start_abs,
            block_length,
            next_window,
            init_r,
            params,
            exec_count,
        }));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_slot(
        &mut self,
        slot_idx: usize,
        input: &[u8],
        init_r: &[u32; 7],
        params: &[u8],
        _exec_count: u32,
        block_length: u32,
        written_file_size: u64,
    ) -> Result<Vec<u8>> {
        if input.len() > VM_MEMSIZE {
            return Err(RarError::LimitExceeded("RAR VM block too large"));
        }
        let len = input.len();
        self.mem[..len].copy_from_slice(input);
        let slot = self
            .slots
            .get_mut(slot_idx)
            .ok_or(RarError::InvalidStream("missing RAR VM filter slot"))?;
        let standard = slot.program.standard;
        if standard != StandardFilter::None {
            let r6 = written_file_size as u32;
            let (pos, size) =
                run_standard_filter(standard, &mut self.mem, len, init_r[0], init_r[1], r6);
            slot.retained.clear();
            return Ok(self.mem[pos..pos + size].to_vec());
        }

        // Build global memory at 0x3C000 from fixed header + params/retained.
        let global = VM_GLOBALMEMADDR;
        let data_slice: &[u8] = if !slot.retained.is_empty() {
            &slot.retained
        } else {
            params
        };
        for i in 0..7 {
            let v = init_r[i].to_le_bytes();
            self.mem[global + i * 4..global + i * 4 + 4].copy_from_slice(&v);
        }
        // Offset 0x1c stores BlockLength, not an overridden R4.
        self.mem[global + 0x1c..global + 0x20].copy_from_slice(&block_length.to_le_bytes());
        self.mem[global + 0x20..global + 0x24].copy_from_slice(&0u32.to_le_bytes());
        self.mem[global + 0x24..global + 0x2c]
            .copy_from_slice(&written_file_size.to_le_bytes()[..8]);
        self.mem[global + 0x2c..global + 0x30].copy_from_slice(&_exec_count.to_le_bytes());
        for b in &mut self.mem[global + 0x30..global + 0x40] {
            *b = 0;
        }
        let data_off = global + VM_FIXEDGLOBALSIZE;
        if data_off + data_slice.len() <= VM_MEMSIZE + 8 {
            self.mem[data_off..data_off + data_slice.len()].copy_from_slice(data_slice);
        }
        let static_off = data_off + data_slice.len();
        let max_global = VM_GLOBALMEMSIZE.saturating_sub(VM_FIXEDGLOBALSIZE + data_slice.len());
        let static_len = slot.program.static_data.len().min(max_global);
        if static_off + static_len <= VM_MEMSIZE + 8 {
            self.mem[static_off..static_off + static_len]
                .copy_from_slice(&slot.program.static_data[..static_len]);
        }

        let mut r = [0u32; 8];
        r[..7].copy_from_slice(init_r);
        r[6] = written_file_size as u32;
        r[7] = VM_MEMSIZE as u32;
        let mut flags = 0u32;
        let commands = slot.program.commands.clone();
        if !execute_commands(&commands, &mut self.mem, &mut r, &mut flags) {
            // Invalid program: behaves as if the first command were RET.
            // The VM memory already contains whatever was written so far.
        }
        let new_pos = read_mem32(&self.mem, VM_GLOBALMEMADDR as u32 + 0x20) & VM_MEMMASK;
        let new_size = read_mem32(&self.mem, VM_GLOBALMEMADDR as u32 + 0x1c) & VM_MEMMASK;
        let (pos, size) = if (new_pos as usize) + (new_size as usize) >= VM_MEMSIZE {
            (0usize, 0usize)
        } else {
            (new_pos as usize, new_size as usize)
        };
        let k = read_mem32(&self.mem, VM_GLOBALMEMADDR as u32 + 0x30)
            .min((VM_GLOBALMEMSIZE - VM_FIXEDGLOBALSIZE) as u32) as usize;
        if k != 0 {
            slot.retained = self.mem
                [VM_GLOBALMEMADDR + VM_FIXEDGLOBALSIZE..VM_GLOBALMEMADDR + VM_FIXEDGLOBALSIZE + k]
                .to_vec();
        } else {
            slot.retained.clear();
        }
        Ok(self.mem[pos..pos + size].to_vec())
    }

    /// Apply pending filters and append the ready output range to `out`.
    pub fn write_buf(
        &mut self,
        window: &[u8],
        wr_ptr: &mut u32,
        unp_ptr: u32,
        out: &mut Vec<u8>,
        expected: u64,
        written_file_size: &mut u64,
    ) -> Result<()> {
        let win_size = window.len() as u32;
        let mask = win_size - 1;
        let mut written_border = *wr_ptr;
        let mut write_size = unp_ptr.wrapping_sub(written_border) & mask;
        let mut i = 0usize;
        while i < self.pending.len() {
            let (next_window, block_start, block_length) = match &mut self.pending[i] {
                Some(pf) => {
                    if pf.next_window {
                        pf.next_window = false;
                        i += 1;
                        continue;
                    }
                    (pf.next_window, pf.block_start, pf.block_length)
                }
                None => {
                    i += 1;
                    continue;
                }
            };
            let _ = next_window;
            if ((block_start.wrapping_sub(written_border)) & mask) < write_size {
                if written_border != block_start {
                    write_area(
                        window,
                        written_border,
                        block_start,
                        out,
                        expected,
                        written_file_size,
                    );
                    written_border = block_start;
                    write_size = unp_ptr.wrapping_sub(written_border) & mask;
                }
                if block_length <= write_size {
                    let block_end = block_start.wrapping_add(block_length) & mask;
                    let input = copy_window_range(window, block_start, block_length);
                    let pf = self.pending[i].take().unwrap();
                    let mut filtered = self.execute_slot(
                        pf.slot,
                        &input,
                        &pf.init_r,
                        &pf.params,
                        pf.exec_count,
                        pf.block_length,
                        *written_file_size,
                    )?;
                    while i + 1 < self.pending.len() {
                        let can_chain = match &self.pending[i + 1] {
                            Some(nf) => {
                                nf.block_start == block_start
                                    && nf.block_length == filtered.len() as u32
                                    && !nf.next_window
                            }
                            None => false,
                        };
                        if !can_chain {
                            break;
                        }
                        let nf = self.pending[i + 1].take().unwrap();
                        filtered = self.execute_slot(
                            nf.slot,
                            &filtered,
                            &nf.init_r,
                            &nf.params,
                            nf.exec_count,
                            nf.block_length,
                            *written_file_size,
                        )?;
                        i += 1;
                    }
                    let n = filtered.len();
                    let remaining = expected.saturating_sub(out.len() as u64) as usize;
                    let take = n.min(remaining);
                    out.extend_from_slice(&filtered[..take]);
                    *written_file_size = written_file_size.wrapping_add(n as u64);
                    written_border = block_end;
                    write_size = unp_ptr.wrapping_sub(written_border) & mask;
                } else {
                    for j in i..self.pending.len() {
                        if let Some(pf) = self.pending[j].as_mut() {
                            if pf.next_window {
                                pf.next_window = false;
                            }
                        }
                    }
                    *wr_ptr = written_border;
                    return Ok(());
                }
            }
            i += 1;
        }
        write_area(
            window,
            written_border,
            unp_ptr,
            out,
            expected,
            written_file_size,
        );
        *wr_ptr = unp_ptr;
        Ok(())
    }
}

fn copy_window_range(window: &[u8], block_start: u32, block_length: u32) -> Vec<u8> {
    let win_size = window.len();
    let mask = win_size - 1;
    let mut len = block_length as usize;
    if len > win_size {
        len = win_size;
    }
    let mut out = Vec::with_capacity(len);
    let start = (block_start as usize) & mask;
    let first = len.min(win_size - start);
    out.extend_from_slice(&window[start..start + first]);
    if first < len {
        out.extend_from_slice(&window[..len - first]);
    }
    out
}

fn write_area(
    window: &[u8],
    start: u32,
    end: u32,
    out: &mut Vec<u8>,
    expected: u64,
    written_file_size: &mut u64,
) {
    if start == end {
        return;
    }
    let win_size = window.len();
    let write_piece = |data: &[u8], written: &mut u64, out: &mut Vec<u8>| {
        if *written >= expected {
            return;
        }
        let remaining = expected.saturating_sub(*written) as usize;
        let size = data.len();
        let take = size.min(remaining);
        out.extend_from_slice(&data[..take]);
        *written = written.wrapping_add(size as u64);
    };
    if end < start {
        let first = &window[start as usize..win_size];
        write_piece(first, written_file_size, out);
        let second = &window[..end as usize];
        write_piece(second, written_file_size, out);
    } else {
        let piece = &window[start as usize..end as usize];
        write_piece(piece, written_file_size, out);
    }
}

#[inline]
fn read_mem32(mem: &[u8], addr: u32) -> u32 {
    let a = (addr & VM_MEMMASK) as usize;
    u32::from_le_bytes([mem[a], mem[a + 1], mem[a + 2], mem[a + 3]])
}

#[inline]
fn write_mem32(mem: &mut [u8], addr: u32, val: u32) {
    let a = (addr & VM_MEMMASK) as usize;
    mem[a..a + 4].copy_from_slice(&val.to_le_bytes());
}

fn operand_addr(op: &Operand, r: &[u32; 8]) -> usize {
    match op {
        Operand::Mem { reg, base } => {
            let v = reg.map(|i| r[i as usize]).unwrap_or(0).wrapping_add(*base);
            (v & VM_MEMMASK) as usize
        }
        _ => 0,
    }
}

fn read_operand(op: &Operand, byte_mode: bool, r: &[u32; 8], mem: &[u8]) -> u32 {
    match op {
        Operand::Reg(idx) => {
            let v = r[*idx as usize];
            if byte_mode {
                v & 0xFF
            } else {
                v
            }
        }
        Operand::Int(v) => {
            if byte_mode {
                *v & 0xFF
            } else {
                *v
            }
        }
        Operand::Mem { .. } => {
            let addr = operand_addr(op, r);
            if byte_mode {
                mem[addr] as u32
            } else {
                u32::from_le_bytes([mem[addr], mem[addr + 1], mem[addr + 2], mem[addr + 3]])
            }
        }
    }
}

fn write_operand(op: &Operand, byte_mode: bool, val: u32, r: &mut [u32; 8], mem: &mut [u8]) {
    match op {
        Operand::Reg(idx) => {
            let idx = *idx as usize;
            if byte_mode {
                r[idx] = (r[idx] & !0xFF) | (val & 0xFF);
            } else {
                r[idx] = val;
            }
        }
        Operand::Int(_) => {}
        Operand::Mem { .. } => {
            let addr = operand_addr(op, r);
            if byte_mode {
                mem[addr] = val as u8;
            } else {
                mem[addr..addr + 4].copy_from_slice(&val.to_le_bytes());
            }
        }
    }
}

fn execute_commands(
    commands: &[VmCommand],
    mem: &mut [u8],
    r: &mut [u32; 8],
    flags: &mut u32,
) -> bool {
    let mut ip: usize = 0;
    let mut op_count = MAX_OP_COUNT;
    loop {
        if ip >= commands.len() {
            return true;
        }
        let cmd = &commands[ip];
        let bm = cmd.byte_mode;
        let mut next_ip = ip + 1;
        let mut jump = false;
        match cmd.op {
            VM_MOV => {
                let v = read_operand(&cmd.op2, bm, r, mem);
                write_operand(&cmd.op1, bm, v, r, mem);
            }
            VM_CMP => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = v1.wrapping_sub(v2);
                *flags = if res == 0 {
                    VM_FZ
                } else {
                    (if res > v1 { VM_FC } else { 0 }) | (res & VM_FS)
                };
            }
            VM_ADD => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let mut res = v1.wrapping_add(v2);
                if bm {
                    res &= 0xFF;
                    *flags = (if res < v1 { VM_FC } else { 0 })
                        | if res == 0 {
                            VM_FZ
                        } else if (res & 0x80) != 0 {
                            VM_FS
                        } else {
                            0
                        };
                } else {
                    *flags = (if res < v1 { VM_FC } else { 0 })
                        | if res == 0 { VM_FZ } else { res & VM_FS };
                }
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_SUB => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = v1.wrapping_sub(v2);
                *flags = if res == 0 {
                    VM_FZ
                } else {
                    (if res > v1 { VM_FC } else { 0 }) | (res & VM_FS)
                };
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_JZ | VM_JNZ | VM_JMP | VM_JS | VM_JNS | VM_JB | VM_JBE | VM_JA | VM_JAE => {
                let take = match cmd.op {
                    VM_JZ => (*flags & VM_FZ) != 0,
                    VM_JNZ => (*flags & VM_FZ) == 0,
                    VM_JMP => true,
                    VM_JS => (*flags & VM_FS) != 0,
                    VM_JNS => (*flags & VM_FS) == 0,
                    VM_JB => (*flags & VM_FC) != 0,
                    VM_JBE => (*flags & (VM_FC | VM_FZ)) != 0,
                    VM_JA => (*flags & (VM_FC | VM_FZ)) == 0,
                    VM_JAE => (*flags & VM_FC) == 0,
                    _ => false,
                };
                if take {
                    let target = read_operand(&cmd.op1, false, r, mem);
                    if target as usize >= commands.len() {
                        return true;
                    }
                    op_count -= 1;
                    if op_count <= 0 {
                        return false;
                    }
                    next_ip = target as usize;
                    jump = true;
                }
            }
            VM_INC => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let mut res = v1.wrapping_add(1);
                if bm {
                    res &= 0xFF;
                }
                write_operand(&cmd.op1, bm, res, r, mem);
                *flags = if res == 0 { VM_FZ } else { res & VM_FS };
            }
            VM_DEC => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let res = v1.wrapping_sub(1);
                write_operand(&cmd.op1, bm, res, r, mem);
                *flags = if res == 0 { VM_FZ } else { res & VM_FS };
            }
            VM_XOR => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = v1 ^ v2;
                *flags = if res == 0 { VM_FZ } else { res & VM_FS };
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_AND => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = v1 & v2;
                *flags = if res == 0 { VM_FZ } else { res & VM_FS };
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_OR => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = v1 | v2;
                *flags = if res == 0 { VM_FZ } else { res & VM_FS };
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_TEST => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = v1 & v2;
                *flags = if res == 0 { VM_FZ } else { res & VM_FS };
            }
            VM_PUSH => {
                let v = read_operand(&cmd.op1, false, r, mem);
                r[7] = r[7].wrapping_sub(4);
                write_mem32(mem, r[7] & VM_MEMMASK, v);
            }
            VM_POP => {
                let v = read_mem32(mem, r[7] & VM_MEMMASK);
                write_operand(&cmd.op1, false, v, r, mem);
                r[7] = r[7].wrapping_add(4);
            }
            VM_CALL => {
                r[7] = r[7].wrapping_sub(4);
                write_mem32(mem, r[7] & VM_MEMMASK, (ip + 1) as u32);
                let target = read_operand(&cmd.op1, false, r, mem);
                if target as usize >= commands.len() {
                    return true;
                }
                op_count -= 1;
                if op_count <= 0 {
                    return false;
                }
                next_ip = target as usize;
                jump = true;
            }
            VM_RET => {
                if r[7] >= VM_MEMSIZE as u32 {
                    return true;
                }
                let target = read_mem32(mem, r[7] & VM_MEMMASK);
                if target as usize >= commands.len() {
                    return true;
                }
                op_count -= 1;
                if op_count <= 0 {
                    return false;
                }
                r[7] = r[7].wrapping_add(4);
                next_ip = target as usize;
                jump = true;
            }
            VM_NOT => {
                let v = read_operand(&cmd.op1, bm, r, mem);
                write_operand(&cmd.op1, bm, !v, r, mem);
            }
            VM_SHL => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = v1.wrapping_shl(v2);
                *flags = (if res == 0 { VM_FZ } else { res & VM_FS })
                    | if (v1.wrapping_shl(v2.wrapping_sub(1)) & 0x8000_0000) != 0 {
                        VM_FC
                    } else {
                        0
                    };
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_SHR => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = v1.wrapping_shr(v2);
                *flags = (if res == 0 { VM_FZ } else { res & VM_FS })
                    | (v1.wrapping_shr(v2.wrapping_sub(1)) & VM_FC);
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_SAR => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = (v1 as i32).wrapping_shr(v2) as u32;
                *flags = (if res == 0 { VM_FZ } else { res & VM_FS })
                    | (v1.wrapping_shr(v2.wrapping_sub(1)) & VM_FC);
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_NEG => {
                let v = read_operand(&cmd.op1, bm, r, mem);
                let res = v.wrapping_neg();
                *flags = if res == 0 {
                    VM_FZ
                } else {
                    VM_FC | (res & VM_FS)
                };
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_PUSHA => {
                let base = r[7];
                let mut sp = base.wrapping_sub(4);
                for val in r.iter() {
                    write_mem32(mem, sp & VM_MEMMASK, *val);
                    sp = sp.wrapping_sub(4);
                }
                r[7] = base.wrapping_sub(32);
            }
            VM_POPA => {
                let mut sp = r[7];
                let mut vals = [0u32; 8];
                for val in vals.iter_mut() {
                    *val = read_mem32(mem, sp & VM_MEMMASK);
                    sp = sp.wrapping_add(4);
                }
                for i in 0..8 {
                    r[7 - i] = vals[i];
                }
            }
            VM_PUSHF => {
                r[7] = r[7].wrapping_sub(4);
                write_mem32(mem, r[7] & VM_MEMMASK, *flags);
            }
            VM_POPF => {
                *flags = read_mem32(mem, r[7] & VM_MEMMASK);
                r[7] = r[7].wrapping_add(4);
            }
            VM_MOVZX => {
                let v = read_operand(&cmd.op2, true, r, mem);
                write_operand(&cmd.op1, false, v, r, mem);
            }
            VM_MOVSX => {
                let v = read_operand(&cmd.op2, true, r, mem);
                let sv = (v as u8 as i8 as i32) as u32;
                write_operand(&cmd.op1, false, sv, r, mem);
            }
            VM_XCHG => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                write_operand(&cmd.op1, bm, v2, r, mem);
                write_operand(&cmd.op2, bm, v1, r, mem);
            }
            VM_MUL => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let res = v1.wrapping_mul(v2);
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_DIV => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                if let Some(quot) = v1.checked_div(v2) {
                    write_operand(&cmd.op1, bm, quot, r, mem);
                }
            }
            VM_ADC => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let fc = *flags & VM_FC;
                let mut res = v1.wrapping_add(v2).wrapping_add(fc);
                if bm {
                    res &= 0xFF;
                }
                *flags = (if res < v1 || (res == v1 && fc != 0) {
                    VM_FC
                } else {
                    0
                }) | if res == 0 { VM_FZ } else { res & VM_FS };
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_SBB => {
                let v1 = read_operand(&cmd.op1, bm, r, mem);
                let v2 = read_operand(&cmd.op2, bm, r, mem);
                let fc = *flags & VM_FC;
                let mut res = v1.wrapping_sub(v2).wrapping_sub(fc);
                if bm {
                    res &= 0xFF;
                }
                *flags = (if res > v1 || (res == v1 && fc != 0) {
                    VM_FC
                } else {
                    0
                }) | if res == 0 { VM_FZ } else { res & VM_FS };
                write_operand(&cmd.op1, bm, res, r, mem);
            }
            VM_PRINT => {}
            _ => {}
        }
        if !jump {
            op_count -= 1;
        }
        ip = next_ip;
    }
}

fn std_get_bits(mem: &[u8], base: usize, bit_pos: u32, bit_count: u32) -> u32 {
    let in_addr = (bit_pos / 8) as usize;
    let in_bit = bit_pos & 7;
    let idx = base + in_addr;
    let mut bf = mem[idx] as u32
        | (mem[idx + 1] as u32) << 8
        | (mem[idx + 2] as u32) << 16
        | (mem[idx + 3] as u32) << 24;
    bf >>= in_bit;
    bf & (0xFFFF_FFFFu32 >> (32 - bit_count))
}

fn std_set_bits(mem: &mut [u8], base: usize, bit_field: u32, bit_pos: u32, bit_count: u32) {
    let in_addr = (bit_pos / 8) as usize;
    let in_bit = bit_pos & 7;
    let mut and_mask = 0xFFFF_FFFFu32 >> (32 - bit_count);
    and_mask = !(and_mask << in_bit);
    let mut bf = bit_field << in_bit;
    for i in 0..4 {
        let idx = base + in_addr + i;
        mem[idx] &= and_mask as u8;
        mem[idx] |= bf as u8;
        and_mask = (and_mask >> 8) | 0xFF00_0000;
        bf >>= 8;
    }
}

fn run_standard_filter(
    filter: StandardFilter,
    mem: &mut [u8],
    input_len: usize,
    r0: u32,
    r1: u32,
    file_offset: u32,
) -> (usize, usize) {
    let n = input_len;
    match filter {
        StandardFilter::None => (0, n),
        StandardFilter::E8 | StandardFilter::E8E9 => {
            if !(4..0x3C000).contains(&n) {
                return (0, n);
            }
            let cmp2 = if filter == StandardFilter::E8E9 {
                0xE9u8
            } else {
                0xE8u8
            };
            let mut cur = 0usize;
            while cur < n - 4 {
                let c = mem[cur];
                cur += 1;
                if c == 0xE8 || c == cmp2 {
                    let addr =
                        u32::from_le_bytes([mem[cur], mem[cur + 1], mem[cur + 2], mem[cur + 3]]);
                    let offset = (cur as u32).wrapping_add(file_offset);
                    if (addr & 0x8000_0000) != 0 {
                        if (addr.wrapping_add(offset) & 0x8000_0000) == 0 {
                            let new = addr.wrapping_add(0x0100_0000);
                            mem[cur..cur + 4].copy_from_slice(&new.to_le_bytes());
                        }
                    } else if (addr.wrapping_sub(0x0100_0000) & 0x8000_0000) != 0 {
                        let new = addr.wrapping_sub(offset);
                        mem[cur..cur + 4].copy_from_slice(&new.to_le_bytes());
                    }
                    cur += 4;
                }
            }
            (0, n)
        }
        StandardFilter::Itanium => {
            if !(21..0x3C000).contains(&n) {
                return (0, n);
            }
            const MASKS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
            let mut cur = 0usize;
            let mut offset = file_offset >> 4;
            while cur < n - 21 {
                let b = (mem[cur] & 0x1F) as i32 - 0x10;
                if b >= 0 {
                    let cmd_mask = MASKS[b as usize];
                    if cmd_mask != 0 {
                        for i in 0..=2u32 {
                            if (cmd_mask & (1 << i)) != 0 {
                                let start_pos = i * 41 + 5;
                                let op_type = std_get_bits(mem, cur, start_pos + 37, 4);
                                if op_type == 5 {
                                    let v = std_get_bits(mem, cur, start_pos + 13, 20);
                                    let nv = v.wrapping_sub(offset) & 0xF_FFFF;
                                    std_set_bits(mem, cur, nv, start_pos + 13, 20);
                                }
                            }
                        }
                    }
                }
                cur += 16;
                offset = offset.wrapping_add(1);
            }
            (0, n)
        }
        StandardFilter::Delta => {
            let channels = r0 as usize;
            if n >= 0x1E000 || channels == 0 || channels > 1024 {
                return (0, n);
            }
            let border = n * 2;
            let mut src_pos = 0usize;
            for ch in 0..channels {
                let mut prev = 0u8;
                let mut dest = n + ch;
                while dest < border {
                    let src = mem[src_pos];
                    src_pos += 1;
                    prev = prev.wrapping_sub(src);
                    mem[dest] = prev;
                    dest += channels;
                }
            }
            (n, n)
        }
        StandardFilter::Rgb => {
            let pos_r = r1 as i32;
            if !(3..0x1E000).contains(&n) || pos_r < 0 {
                return (0, n);
            }
            let width_i = r0 as i64 - 3;
            if width_i < 0 || width_i as usize > n {
                return (0, n);
            }
            let width = width_i as usize;
            let mut src_pos = 0usize;
            for ch in 0..3usize {
                let mut prev = 0u32;
                let mut i = ch;
                while i < n {
                    let predicted: u32 = if i >= width + 3 {
                        let upper = mem[n + i - width] as u32;
                        let upper_left = mem[n + i - width - 3] as u32;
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
                    let src = mem[src_pos] as u32;
                    src_pos += 1;
                    prev = predicted.wrapping_sub(src) & 0xFF;
                    mem[n + i] = prev as u8;
                    i += 3;
                }
            }
            let mut i = pos_r as usize;
            while i + 2 < n {
                let g = mem[n + i + 1];
                mem[n + i] = mem[n + i].wrapping_add(g);
                mem[n + i + 2] = mem[n + i + 2].wrapping_add(g);
                i += 3;
            }
            (n, n)
        }
        StandardFilter::Audio => {
            let channels = r0 as usize;
            if n >= 0x1E000 || channels == 0 || channels > 128 {
                return (0, n);
            }
            let mut src_pos = 0usize;
            for ch in 0..channels {
                let mut prev_byte = 0u32;
                let mut prev_delta = 0i32;
                let mut d1 = 0i32;
                let mut d2 = 0i32;
                let mut d3: i32;
                let mut k1 = 0i32;
                let mut k2 = 0i32;
                let mut k3 = 0i32;
                let mut dif = [0u32; 7];
                let mut byte_count = 0usize;
                let mut i = ch;
                while i < n {
                    d3 = d2;
                    d2 = prev_delta.wrapping_sub(d1);
                    d1 = prev_delta;
                    let pred = prev_byte
                        .wrapping_mul(8)
                        .wrapping_add((k1 as u32).wrapping_mul(d1 as u32))
                        .wrapping_add((k2 as u32).wrapping_mul(d2 as u32))
                        .wrapping_add((k3 as u32).wrapping_mul(d3 as u32));
                    let pred = (pred >> 3) & 0xFF;
                    let cur_byte = mem[src_pos];
                    src_pos += 1;
                    let predicted = pred.wrapping_sub(cur_byte as u32);
                    mem[n + i] = predicted as u8;
                    prev_delta = ((predicted.wrapping_sub(prev_byte)) as u8 as i8) as i32;
                    prev_byte = predicted;
                    let d = (cur_byte as i8 as i32).wrapping_shl(3);
                    dif[0] = dif[0].wrapping_add(d.wrapping_abs() as u32);
                    dif[1] = dif[1].wrapping_add(d.wrapping_sub(d1).wrapping_abs() as u32);
                    dif[2] = dif[2].wrapping_add(d.wrapping_add(d1).wrapping_abs() as u32);
                    dif[3] = dif[3].wrapping_add(d.wrapping_sub(d2).wrapping_abs() as u32);
                    dif[4] = dif[4].wrapping_add(d.wrapping_add(d2).wrapping_abs() as u32);
                    dif[5] = dif[5].wrapping_add(d.wrapping_sub(d3).wrapping_abs() as u32);
                    dif[6] = dif[6].wrapping_add(d.wrapping_add(d3).wrapping_abs() as u32);
                    if (byte_count & 0x1f) == 0 {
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
                    i += channels;
                    byte_count += 1;
                }
            }
            (n, n)
        }
        StandardFilter::Upcase => {
            if n >= 0x1E000 {
                return (0, n);
            }
            let mut src = 0usize;
            let mut dest = n;
            while src < n {
                let mut cur = mem[src];
                src += 1;
                if cur == 2 {
                    let next = if src < n { mem[src] } else { 0 };
                    src += 1;
                    cur = next;
                    if cur != 2 {
                        cur = cur.wrapping_sub(32);
                    }
                }
                mem[dest] = cur;
                dest += 1;
            }
            (n, dest - n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(op: u8, byte_mode: bool, op1: Operand, op2: Operand) -> VmCommand {
        VmCommand {
            op,
            byte_mode,
            op1,
            op2,
        }
    }

    struct Bits {
        out: Vec<u8>,
        cur: u8,
        nbits: u8,
    }

    impl Bits {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                cur: 0,
                nbits: 0,
            }
        }
        fn write(&mut self, value: u32, bits: u32) {
            for i in (0..bits).rev() {
                let b = ((value >> i) & 1) as u8;
                self.cur = (self.cur << 1) | b;
                self.nbits += 1;
                if self.nbits == 8 {
                    self.out.push(self.cur);
                    self.cur = 0;
                    self.nbits = 0;
                }
            }
        }
        fn write_read_data_small(&mut self, v: u32) {
            self.write(0, 2);
            self.write(v, 4);
        }
        fn finish(mut self) -> Vec<u8> {
            if self.nbits > 0 {
                self.cur <<= 8 - self.nbits;
                self.out.push(self.cur);
            }
            self.out
        }
    }

    #[test]
    fn vm_interpreter_core_ops() {
        let mut mem = vec![0u8; VM_MEMSIZE + 8];
        let mut r = [0u32; 8];
        r[7] = VM_MEMSIZE as u32;
        let mut flags = 0u32;
        let reg = |i: u8| Operand::Reg(i);
        let int = |v: u32| Operand::Int(v);
        let memop = |base: u32| Operand::Mem { reg: None, base };
        let cmdlist = vec![
            cmd(VM_MOV, false, reg(0), int(0x1234_5678)),
            cmd(VM_MOV, true, memop(0x10), int(0xAB)),
            cmd(VM_MOVZX, false, reg(1), memop(0x10)),
            cmd(VM_MOV, false, memop(0x20), int(0xFFFF_FF80)),
            cmd(VM_MOVSX, false, reg(2), memop(0x20)),
            cmd(VM_ADD, false, reg(2), int(0x80)),
            cmd(VM_CMP, false, reg(0), int(0x1234_5678)),
            cmd(VM_XOR, true, reg(0), int(0xFF)),
            cmd(VM_PUSH, false, reg(0), int(0)),
            cmd(VM_POP, false, reg(3), int(0)),
            cmd(VM_RET, false, int(0), int(0)),
        ];
        assert!(execute_commands(&cmdlist, &mut mem, &mut r, &mut flags));
        assert_eq!(r[0], 0x1234_5678 ^ 0xFF);
        assert_eq!(r[1], 0xAB);
        assert_eq!(mem[0x10], 0xAB);
        assert_eq!(r[2], 0);
        assert_eq!(flags, 0); // XOR overwrote CMP flags; bit 31 clear and nonzero
        assert_eq!(r[3], 0x1234_5678 ^ 0xFF);
        assert_eq!(r[7], VM_MEMSIZE as u32);
    }

    #[test]
    fn vm_interpreter_jumps_call_and_stack() {
        let mut mem = vec![0u8; VM_MEMSIZE + 8];
        let mut r = [0u32; 8];
        r[7] = VM_MEMSIZE as u32;
        let mut flags = 0u32;
        let reg = |i: u8| Operand::Reg(i);
        let int = |v: u32| Operand::Int(v);
        // r0 = 5; call subroutine at index 4 (adds 3 to r0 and returns);
        // then jump over subroutine to RET index 5.
        let cmdlist = vec![
            cmd(VM_MOV, false, reg(0), int(5)),
            cmd(VM_CALL, false, int(4), int(0)), // index 1 calls index 4
            cmd(VM_JMP, false, int(5), int(0)),  // index 2 jumps to index 5
            cmd(VM_PRINT, false, int(0), int(0)), // index 3 (skipped)
            cmd(VM_ADD, false, reg(0), int(3)),  // index 4
            cmd(VM_RET, false, int(0), int(0)),  // index 5
        ];
        assert!(execute_commands(&cmdlist, &mut mem, &mut r, &mut flags));
        assert_eq!(r[0], 8);
        assert_eq!(r[7], VM_MEMSIZE as u32);
    }

    #[test]
    fn vm_filter_prepare_and_queue() {
        // INC byte [0]: dataFlag=0, opcode=INC(6), byteMode=1,
        // operand Mem base=0 (0111 + ReadData(0)).
        // Bitstring after checksum: 0 0110 1 0111 000000 = 0x35 0xC0.
        // XOR checksum = 0x35 ^ 0xC0 = 0xF5.
        let prog = Rar4Vm::prepare(&[0xF5, 0x35, 0xC0]);
        assert_eq!(prog.standard, StandardFilter::None);
        assert_eq!(prog.commands.len(), 2);
        assert_eq!(prog.commands[0].op, VM_INC);
        assert!(prog.commands[0].byte_mode);
        assert_eq!(prog.commands[1].op, VM_RET);

        // Full AddVMCode bitstream: slot=1 (slot 0), block_start=0,
        // block_length=1, VMCodeSize=3, program bytes above.
        let mut bw = Bits::new();
        bw.write_read_data_small(1);
        bw.write_read_data_small(0);
        bw.write_read_data_small(1);
        bw.write_read_data_small(3);
        for b in [0xF5u8, 0x35, 0xC0] {
            bw.write(b as u32, 8);
        }
        let code = bw.finish();
        let mut vm = Rar4Vm::new();
        vm.add_code(0xA0, &code, 0, 0, 0xFF).unwrap();
        assert_eq!(vm.slots.len(), 1);
        assert_eq!(vm.pending.len(), 1);
        let mut window = vec![0u8; 0x100];
        window[0] = 0x41;
        let mut wr = 0u32;
        let mut out = Vec::new();
        let mut written = 0u64;
        vm.write_buf(&window, &mut wr, 1, &mut out, 1, &mut written)
            .unwrap();
        assert_eq!(out, vec![0x42]);
        assert_eq!(wr, 1);
        assert_eq!(written, 1);
    }

    #[test]
    fn standard_filter_upcase_and_e8() {
        let mut mem = vec![0u8; VM_MEMSIZE + 8];
        let input = [2u8, b'a', b'A', 2, 2];
        mem[..input.len()].copy_from_slice(&input);
        let (pos, size) =
            run_standard_filter(StandardFilter::Upcase, &mut mem, input.len(), 0, 0, 0);
        assert_eq!(pos, input.len());
        assert_eq!(size, 3);
        assert_eq!(&mem[pos..pos + size], &[b'A', b'A', 2]);

        let mut mem = vec![0u8; VM_MEMSIZE + 8];
        let call = [0xE8u8, 0, 0, 0, 0, 0x90];
        mem[..call.len()].copy_from_slice(&call);
        let (pos, size) = run_standard_filter(StandardFilter::E8, &mut mem, call.len(), 0, 0, 0);
        assert_eq!((pos, size), (0, call.len()));
        assert_eq!(&mem[1..5], &[0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(mem[0], 0xE8);
    }
}
