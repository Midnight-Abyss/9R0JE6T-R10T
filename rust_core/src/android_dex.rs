//! Bounded Android DEX structural parser and Dalvik control-flow recovery.
//! Reports metadata and CFG facts; it deliberately does not claim source decompilation.
use std::collections::{BTreeMap, BTreeSet};

const MAX_ITEMS: usize = 2_000_000;
const MAX_METHODS: usize = 250_000;
const MAX_CODE_UNITS: usize = 16_000_000;

#[derive(Debug, Clone, Default)]
pub struct DexAnalysis {
    pub valid: bool,
    pub version: String,
    pub file_size: u32,
    pub string_count: u32,
    pub type_count: u32,
    pub method_count: u32,
    pub class_count: u32,
    pub defined_methods: usize,
    pub code_items: usize,
    pub decoded_instructions: usize,
    pub basic_blocks: usize,
    pub cfg_edges: usize,
    pub switch_targets: usize,
    pub exception_edges: usize,
    pub invoke_references: usize,
    pub register_definitions: usize,
    pub register_uses: usize,
    pub resolved_register_uses: usize,
    pub invoked_methods: Vec<String>,
    pub security_api_calls: Vec<String>,
    pub methods: Vec<String>,
    pub errors: Vec<String>,
}

fn u16le(d: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(p)?, *d.get(p + 1)?]))
}
fn u32le(d: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *d.get(p)?,
        *d.get(p + 1)?,
        *d.get(p + 2)?,
        *d.get(p + 3)?,
    ]))
}
fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5_552) {
        for byte in chunk {
            a += *byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}
fn section(d: &[u8], count: u32, off: u32, width: usize) -> Result<(), String> {
    if count as usize > MAX_ITEMS {
        return Err("dex_item_limit".into());
    }
    if count == 0 {
        return Ok(());
    }
    if off == 0 || !(off as usize).is_multiple_of(4) {
        return Err("dex_section_offset_invalid".into());
    }
    let end = (off as usize)
        .checked_add(
            (count as usize)
                .checked_mul(width)
                .ok_or("dex_section_overflow")?,
        )
        .ok_or("dex_section_overflow")?;
    if end > d.len() {
        return Err("dex_section_out_of_bounds".into());
    }
    Ok(())
}
fn uleb(d: &[u8], p: &mut usize) -> Result<u32, String> {
    let mut value = 0u32;
    for shift in (0..35).step_by(7) {
        let b = *d.get(*p).ok_or("dex_uleb_truncated")?;
        *p += 1;
        if shift == 28 && b & 0xf0 != 0 {
            return Err("dex_uleb_overflow".into());
        }
        value |= ((b & 0x7f) as u32) << shift;
        if b & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err("dex_uleb_overflow".into())
}
fn read_string(d: &[u8], off: u32) -> Result<String, String> {
    let mut p = off as usize;
    let expected_utf16 = uleb(d, &mut p)? as usize;
    let mut units = Vec::<u16>::with_capacity(expected_utf16.min(1_000_000));
    loop {
        let b = *d.get(p).ok_or("dex_string_unterminated")?;
        p += 1;
        if b == 0 {
            break;
        }
        let unit = if b & 0x80 == 0 {
            b as u16
        } else if b & 0xe0 == 0xc0 {
            let b2 = *d.get(p).ok_or("dex_mutf8_truncated")?;
            p += 1;
            if b2 & 0xc0 != 0x80 || (b == 0xc0 && b2 != 0x80) || b == 0xc1 {
                return Err("dex_mutf8_invalid_continuation".into());
            }
            (((b & 0x1f) as u16) << 6) | (b2 & 0x3f) as u16
        } else if b & 0xf0 == 0xe0 {
            let b2 = *d.get(p).ok_or("dex_mutf8_truncated")?;
            let b3 = *d.get(p + 1).ok_or("dex_mutf8_truncated")?;
            p += 2;
            if b2 & 0xc0 != 0x80 || b3 & 0xc0 != 0x80 || (b == 0xe0 && b2 < 0xa0) {
                return Err("dex_mutf8_invalid_continuation".into());
            }
            (((b & 0x0f) as u16) << 12) | (((b2 & 0x3f) as u16) << 6) | (b3 & 0x3f) as u16
        } else {
            return Err("dex_mutf8_invalid_lead".into());
        };
        units.push(unit);
        if units.len() > expected_utf16.saturating_add(2) {
            return Err("dex_mutf8_length_exceeded".into());
        }
    }
    if units.len() != expected_utf16 {
        return Err("dex_mutf8_utf16_length_mismatch".into());
    }
    Ok(String::from_utf16_lossy(&units))
}

fn insn_width(op: u8) -> usize {
    match op {
        0x00..=0x09 => [1, 1, 2, 3, 1, 2, 3, 1, 2, 3][op as usize],
        0x0a..=0x12 => 1,
        0x13 => 2,
        0x14 => 3,
        0x15 => 2,
        0x16 => 2,
        0x17 => 3,
        0x18 => 5,
        0x19 => 2,
        0x1a => 2,
        0x1b => 3,
        0x1c => 2,
        0x1d..=0x1e => 1,
        0x1f => 2,
        0x20 => 2,
        0x21 => 1,
        0x22..=0x23 => 2,
        0x24..=0x26 => 3,
        0x27 => 1,
        0x28 => 1,
        0x29 => 2,
        0x2a..=0x2c => 3,
        0x2d..=0x3d => 2,
        0x44..=0x6d => 2,
        0x6e..=0x72 => 3,
        0x74..=0x78 => 3,
        0x7b..=0x8f => 1,
        0x90..=0xaf => 2,
        0xb0..=0xcf => 1,
        0xd0..=0xe2 => 2,
        0xfa..=0xfb => 4,
        0xfc..=0xfd => 3,
        0xfe..=0xff => 2,
        _ => 1,
    }
}
fn signed16(v: u16) -> i32 {
    (v as i16) as i32
}
fn signed32(lo: u16, hi: u16) -> i32 {
    ((hi as u32) << 16 | lo as u32) as i32
}

fn instruction_width_at(units: &[u16], pc: usize) -> Option<(usize, bool)> {
    let first = *units.get(pc)?;
    let op = (first & 0xff) as u8;
    let payload_kind = (first >> 8) as u8;
    let width = if op == 0 && payload_kind == 1 {
        4usize.checked_add((units.get(pc + 1).copied()? as usize).checked_mul(2)?)?
    } else if op == 0 && payload_kind == 2 {
        2usize.checked_add((units.get(pc + 1).copied()? as usize).checked_mul(4)?)?
    } else if op == 0 && payload_kind == 3 {
        let elem_width = units.get(pc + 1).copied()? as usize;
        let n =
            units.get(pc + 2).copied()? as usize | ((units.get(pc + 3).copied()? as usize) << 16);
        let bytes = elem_width.checked_mul(n)?;
        4usize.checked_add(bytes.checked_add(1)? / 2)?
    } else {
        insn_width(op)
    };
    if width == 0 || pc.checked_add(width)? > units.len() {
        return None;
    }
    Some((width, op == 0 && (1..=3).contains(&payload_kind)))
}

fn instruction_starts(units: &[u16]) -> BTreeSet<usize> {
    let mut starts = BTreeSet::new();
    let mut pc = 0usize;
    while pc < units.len() {
        let Some((width, is_payload)) = instruction_width_at(units, pc) else {
            break;
        };
        if !is_payload {
            starts.insert(pc);
        }
        pc += width;
    }
    starts
}

fn recover_cfg(units: &[u16]) -> (usize, usize, usize, usize) {
    if units.is_empty() {
        return (0, 0, 0, 0);
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(0usize);
    let mut edges = BTreeSet::new();
    let mut switch_targets = BTreeSet::new();
    let mut instruction_starts = BTreeSet::new();
    let mut decoded = 0usize;
    let mut pc = 0usize;
    while pc < units.len() && decoded < MAX_CODE_UNITS {
        let first = units[pc];
        let op = (first & 0xff) as u8;
        let Some((width, is_payload)) = instruction_width_at(units, pc) else {
            break;
        };
        if !is_payload {
            decoded += 1;
            instruction_starts.insert(pc);
        }
        let next = pc + width;
        let conditional = (0x32..=0x3d).contains(&op);
        let is_goto = (0x28..=0x2a).contains(&op);
        let is_switch = matches!(op, 0x2b | 0x2c);
        let is_terminator = matches!(op, 0x0e..=0x11 | 0x27);
        let mut branch: Option<i64> = None;
        match op {
            0x28 => branch = Some((first >> 8) as i8 as i64),
            0x29 => branch = Some(signed16(units[pc + 1]) as i64),
            0x2a => branch = Some(signed32(units[pc + 1], units[pc + 2]) as i64),
            0x32..=0x3d => branch = Some(signed16(units[pc + 1]) as i64),
            _ => {}
        }
        if let Some(offset) = branch {
            let target = pc as i64 + offset;
            if target >= 0 && (target as usize) < units.len() {
                let target = target as usize;
                leaders.insert(target);
                edges.insert((pc, target));
            }
        }
        if is_switch {
            let payload_signed = pc as i64 + signed32(units[pc + 1], units[pc + 2]) as i64;
            if payload_signed >= 0 {
                let payload = payload_signed as usize;
                if payload < units.len() {
                    let ident = units[payload];
                    let count = units.get(payload + 1).copied().unwrap_or(0) as usize;
                    let target_base = match (op, ident) {
                        (0x2b, 0x0100)
                            if payload
                                .checked_add(4 + count.saturating_mul(2))
                                .is_some_and(|e| e <= units.len()) =>
                        {
                            Some(payload + 4)
                        }
                        (0x2c, 0x0200)
                            if payload
                                .checked_add(2 + count.saturating_mul(4))
                                .is_some_and(|e| e <= units.len()) =>
                        {
                            Some(payload + 2 + count * 2)
                        }
                        _ => None,
                    };
                    if let Some(base) = target_base {
                        for n in 0..count {
                            let lo = units[base + n * 2];
                            let hi = units[base + n * 2 + 1];
                            let target = pc as i64 + signed32(lo, hi) as i64;
                            if target >= 0 && (target as usize) < units.len() {
                                let target = target as usize;
                                leaders.insert(target);
                                edges.insert((pc, target));
                                switch_targets.insert(target);
                            }
                        }
                    }
                }
            }
        }
        if conditional || is_switch || is_terminator {
            if next < units.len() {
                leaders.insert(next);
                if conditional || is_switch {
                    edges.insert((pc, next));
                }
            }
        } else if is_goto {
            // Unconditional branches do not fall through.
        }
        pc = next;
    }
    // Branches into payload data or the middle of an instruction are discarded.
    leaders.retain(|pc| instruction_starts.contains(pc));
    edges.retain(|(_, target)| instruction_starts.contains(target));
    switch_targets.retain(|pc| instruction_starts.contains(pc));
    (decoded, leaders.len(), edges.len(), switch_targets.len())
}

/// Conservative lexical register def-use inventory. This is deliberately not
/// SSA: it does not merge reaching definitions across CFG predecessors.
fn recover_register_flow(
    units: &[u16],
    registers_size: usize,
    ins_size: usize,
) -> (usize, usize, usize) {
    let mut last_def = vec![None::<usize>; registers_size];
    let parameter_start = registers_size.saturating_sub(ins_size);
    for slot in last_def.iter_mut().skip(parameter_start) {
        *slot = Some(usize::MAX);
    }
    let mut defs = 0usize;
    let mut uses = 0usize;
    let mut resolved = 0usize;
    let mut pc = 0usize;
    while pc < units.len() {
        let Some((width, payload)) = instruction_width_at(units, pc) else {
            break;
        };
        if payload {
            pc += width;
            continue;
        }
        let first = units[pc];
        let op = (first & 0xff) as u8;
        let a8 = ((first >> 8) & 0xff) as usize;
        let a4 = ((first >> 8) & 0x0f) as usize;
        let b4 = ((first >> 12) & 0x0f) as usize;
        let mut reads = Vec::<usize>::new();
        let mut writes = Vec::<usize>::new();
        match op {
            // move, move-wide, move-object (12x/22x/32x)
            0x01 | 0x04 | 0x07 => {
                writes.push(a4);
                reads.push(b4);
            }
            0x02 | 0x05 | 0x08 => {
                writes.push(a8);
                reads.push(units[pc + 1] as usize);
            }
            0x03 | 0x06 | 0x09 => {
                writes.push(units[pc + 1] as usize);
                reads.push(units[pc + 2] as usize);
            }
            // move-result*, move-exception
            0x0a..=0x0d => writes.push(a8),
            // const, const-wide, const-string/class/method-handle/type
            0x12..=0x1c | 0x1f | 0x22 => writes.push(if op == 0x12 { a4 } else { a8 }),
            0x21 => {
                writes.push(a4);
                reads.push(b4);
            }
            0x1d | 0x1e | 0x27 => reads.push(a8),
            // array/instance/static gets and puts
            0x44..=0x4a => {
                writes.push(a8);
                reads.push((units[pc + 1] & 0xff) as usize);
                reads.push((units[pc + 1] >> 8) as usize);
            }
            0x4b..=0x51 => {
                reads.push(a8);
                reads.push((units[pc + 1] & 0xff) as usize);
                reads.push((units[pc + 1] >> 8) as usize);
            }
            0x52..=0x58 => {
                writes.push(a4);
                reads.push(b4);
            }
            0x59..=0x5f => {
                reads.push(a4);
                reads.push(b4);
            }
            0x60..=0x66 => writes.push(a8),
            0x67..=0x6d => reads.push(a8),
            // unary conversions (12x)
            0x7b..=0x8f => {
                writes.push(a4);
                reads.push(b4);
            }
            // binary operations (23x)
            0x90..=0xaf => {
                writes.push(a8);
                reads.push((units[pc + 1] & 0xff) as usize);
                reads.push((units[pc + 1] >> 8) as usize);
            }
            // binary /2addr (12x)
            0xb0..=0xcf => {
                writes.push(a4);
                reads.push(a4);
                reads.push(b4);
            }
            // literal arithmetic
            0xd0..=0xe2 => {
                writes.push(a8);
                reads.push((units[pc + 1] & 0xff) as usize);
            }
            // conditional branches
            0x32..=0x37 => {
                reads.push(a4);
                reads.push(b4);
            }
            0x38..=0x3d => reads.push(a8),
            // returns, monitor, throw, switch/fill-array
            0x0f..=0x11 | 0x2b..=0x2c | 0x26 => reads.push(a8),
            // invoke 35c: C,D,E,F,G packed in third code unit
            0x6e..=0x72 | 0xfa => {
                let count = ((first >> 12) & 0x0f) as usize;
                let regs = units[pc + 2];
                let args = [
                    regs & 0x0f,
                    (regs >> 4) & 0x0f,
                    (regs >> 8) & 0x0f,
                    (regs >> 12) & 0x0f,
                    (first >> 8) & 0x0f,
                ];
                for r in args.into_iter().take(count.min(5)) {
                    reads.push(r as usize);
                }
            }
            // invoke/range 3rc
            0x74..=0x78 | 0xfb => {
                let count = ((first >> 8) & 0xff) as usize;
                let start = units[pc + 2] as usize;
                for r in 0..count.min(registers_size.saturating_sub(start)) {
                    reads.push(start + r);
                }
            }
            _ => {}
        }
        for r in reads {
            if r < registers_size {
                uses += 1;
                if last_def[r].is_some() {
                    resolved += 1;
                }
            }
        }
        for r in writes {
            if r < registers_size {
                defs += 1;
                last_def[r] = Some(pc);
            }
        }
        pc += width;
    }
    // The incoming parameter window is tracked as implicit entry definitions.
    (defs, uses, resolved)
}

fn recover_invoke_references(
    units: &[u16],
    method_names: &[String],
) -> (usize, Vec<String>, Vec<String>) {
    const SECURITY_MARKERS: &[&str] = &[
        "Ljavax/net/ssl/SSLContext;->init",
        "Ljavax/net/ssl/TrustManager;",
        "Ljavax/net/ssl/HostnameVerifier;",
        "Ljava/net/HttpURLConnection;->setSSLSocketFactory",
        "Ljava/net/HttpURLConnection;->setHostnameVerifier",
        "Landroid/webkit/WebView;->addJavascriptInterface",
        "Landroid/webkit/WebSettings;->setJavaScriptEnabled",
        "Ljavax/crypto/Cipher;->getInstance",
        "Ljava/security/MessageDigest;->getInstance",
        "Landroid/content/Context;->checkSelfPermission",
        "Landroid/content/Context;->requestPermissions",
        "Landroid/app/PendingIntent;->get",
        "Ljava/lang/Runtime;->exec",
        "Ljava/lang/ProcessBuilder;->start",
    ];
    let mut count = 0usize;
    let mut invoked = BTreeSet::new();
    let mut security = BTreeSet::new();
    let mut pc = 0usize;
    while pc < units.len() {
        let Some((width, is_payload)) = instruction_width_at(units, pc) else {
            break;
        };
        let op = (units[pc] & 0xff) as u8;
        if !is_payload
            && ((0x6e..=0x72).contains(&op)
                || (0x74..=0x78).contains(&op)
                || matches!(op, 0xfa | 0xfb))
        {
            if let Some(method_idx) = units.get(pc + 1).copied() {
                if let Some(name) = method_names.get(method_idx as usize) {
                    count += 1;
                    if invoked.len() < 256 {
                        invoked.insert(name.clone());
                    }
                    if SECURITY_MARKERS.iter().any(|marker| name.contains(marker))
                        && security.len() < 128
                    {
                        security.insert(name.clone());
                    }
                }
            }
        }
        pc += width;
    }
    (
        count,
        invoked.into_iter().collect(),
        security.into_iter().collect(),
    )
}

fn sleb(d: &[u8], p: &mut usize) -> Result<i32, String> {
    let mut result = 0u32;
    let mut shift = 0;
    let mut byte;
    loop {
        byte = *d.get(*p).ok_or("dex_sleb_truncated")?;
        *p += 1;
        result |= ((byte & 0x7f) as u32)
            .checked_shl(shift)
            .ok_or("dex_sleb_overflow")?;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
        if shift >= 35 {
            return Err("dex_sleb_overflow".into());
        }
    }
    if shift < 32 && byte & 0x40 != 0 {
        result |= (!0u32) << shift;
    }
    Ok(result as i32)
}

fn recover_exception_edges(
    d: &[u8],
    code_item: usize,
    insns_size: usize,
    units: &[u16],
    data_end: usize,
) -> Result<usize, String> {
    let tries_size = u16le(d, code_item + 6).ok_or("dex_code_item_tries_truncated")? as usize;
    if tries_size == 0 {
        return Ok(0);
    }
    let insns_end = code_item
        .checked_add(16 + insns_size.checked_mul(2).ok_or("dex_code_size_overflow")?)
        .ok_or("dex_code_size_overflow")?;
    let tries_off = insns_end
        .checked_add(if insns_size % 2 == 1 { 2 } else { 0 })
        .ok_or("dex_try_offset_overflow")?;
    let tries_bytes = tries_size.checked_mul(8).ok_or("dex_try_size_overflow")?;
    let handlers_off = tries_off
        .checked_add(tries_bytes)
        .ok_or("dex_try_offset_overflow")?;
    if handlers_off > data_end || handlers_off > d.len() {
        return Err("dex_try_items_out_of_bounds".into());
    }
    let mut p = handlers_off;
    let handler_count = uleb(d, &mut p)? as usize;
    if handler_count > MAX_METHODS {
        return Err("dex_handler_count_limit".into());
    }
    let mut handlers = BTreeMap::<usize, Vec<usize>>::new();
    for _ in 0..handler_count {
        let relative = p - handlers_off;
        let signed_size = sleb(d, &mut p)?;
        let typed_count = signed_size.unsigned_abs() as usize;
        if typed_count > MAX_ITEMS {
            return Err("dex_handler_type_count_limit".into());
        }
        let mut targets = Vec::with_capacity(typed_count + 1);
        for _ in 0..typed_count {
            let _type_idx = uleb(d, &mut p)?;
            let address = uleb(d, &mut p)? as usize;
            if address >= insns_size {
                return Err("dex_handler_address_invalid".into());
            }
            targets.push(address);
        }
        if signed_size <= 0 {
            let address = uleb(d, &mut p)? as usize;
            if address >= insns_size {
                return Err("dex_catch_all_address_invalid".into());
            }
            targets.push(address);
        }
        handlers.insert(relative, targets);
        if p > data_end {
            return Err("dex_handler_list_out_of_bounds".into());
        }
    }
    let mut edges = BTreeSet::new();
    let starts = instruction_starts(units);
    for i in 0..tries_size {
        let t = tries_off + i * 8;
        let start = u32le(d, t).ok_or("dex_try_item_truncated")? as usize;
        let count = u16le(d, t + 4).ok_or("dex_try_item_truncated")? as usize;
        let handler_off = u16le(d, t + 6).ok_or("dex_try_item_truncated")? as usize;
        let end = start.checked_add(count).ok_or("dex_try_range_overflow")?;
        if count == 0
            || end > insns_size
            || !starts.contains(&start)
            || (end < insns_size && !starts.contains(&end))
        {
            return Err("dex_try_range_invalid".into());
        }
        let targets = handlers
            .get(&handler_off)
            .ok_or("dex_try_handler_offset_invalid")?;
        for target in targets {
            if !starts.contains(target) {
                return Err("dex_handler_target_not_instruction_boundary".into());
            }
            for source in starts.range(start..end) {
                edges.insert((*source, *target));
            }
        }
    }
    Ok(edges.len())
}

pub fn analyze_dex(d: &[u8]) -> DexAnalysis {
    let mut out = DexAnalysis::default();
    let result = (|| -> Result<(), String> {
        if d.len() < 112 || &d[..4] != b"dex\n" || d[7] != 0 {
            return Err("dex_magic_or_header_invalid".into());
        }
        out.version = String::from_utf8_lossy(&d[4..7]).to_string();
        let file_size = u32le(d, 32).ok_or("dex_header_truncated")?;
        let header_size = u32le(d, 36).ok_or("dex_header_truncated")?;
        let endian = u32le(d, 40).ok_or("dex_header_truncated")?;
        if file_size as usize != d.len() || header_size != 112 || endian != 0x12345678 {
            return Err("dex_header_invariants_failed".into());
        }
        let expected_checksum = u32le(d, 8).ok_or("dex_checksum_missing")?;
        if adler32(&d[12..]) != expected_checksum {
            return Err("dex_adler32_mismatch".into());
        }
        out.file_size = file_size;
        let string_count = u32le(d, 56).ok_or("dex_header_truncated")?;
        let string_off = u32le(d, 60).ok_or("dex_header_truncated")?;
        let type_count = u32le(d, 64).ok_or("dex_header_truncated")?;
        let type_off = u32le(d, 68).ok_or("dex_header_truncated")?;
        let proto_count = u32le(d, 72).ok_or("dex_header_truncated")?;
        let proto_off = u32le(d, 76).ok_or("dex_header_truncated")?;
        let field_count = u32le(d, 80).ok_or("dex_header_truncated")?;
        let field_off = u32le(d, 84).ok_or("dex_header_truncated")?;
        let method_count = u32le(d, 88).ok_or("dex_header_truncated")?;
        let method_off = u32le(d, 92).ok_or("dex_header_truncated")?;
        let class_count = u32le(d, 96).ok_or("dex_header_truncated")?;
        let class_off = u32le(d, 100).ok_or("dex_header_truncated")?;
        let data_size = u32le(d, 104).ok_or("dex_header_truncated")?;
        let data_off = u32le(d, 108).ok_or("dex_header_truncated")?;
        section(d, string_count, string_off, 4)?;
        section(d, type_count, type_off, 4)?;
        section(d, proto_count, proto_off, 12)?;
        section(d, field_count, field_off, 8)?;
        section(d, method_count, method_off, 8)?;
        section(d, class_count, class_off, 32)?;
        let data_section_end = (data_off as usize)
            .checked_add(data_size as usize)
            .filter(|x| *x <= d.len())
            .ok_or("dex_data_section_out_of_bounds")?;
        if data_size == 0 && data_off != 0 {
            return Err("dex_empty_data_section_has_offset".into());
        }
        if data_size > 0 && (data_off as usize) < 112 {
            return Err("dex_data_section_overlaps_header".into());
        }
        out.string_count = string_count;
        out.type_count = type_count;
        out.method_count = method_count;
        out.class_count = class_count;
        let mut strings = Vec::with_capacity(string_count as usize);
        for i in 0..string_count as usize {
            let off = u32le(d, string_off as usize + i * 4).ok_or("dex_string_id_truncated")?;
            if off < data_off || off as usize >= data_section_end {
                return Err("dex_string_data_outside_data_section".into());
            }
            strings.push(read_string(d, off)?);
        }
        let mut types = Vec::with_capacity(type_count as usize);
        for i in 0..type_count as usize {
            let idx = u32le(d, type_off as usize + i * 4).ok_or("dex_type_id_truncated")? as usize;
            types.push(
                strings
                    .get(idx)
                    .cloned()
                    .ok_or("dex_type_descriptor_index_invalid")?,
            );
        }
        let mut method_names = Vec::with_capacity(method_count as usize);
        for i in 0..method_count as usize {
            let p = method_off as usize + i * 8;
            let class_idx = u16le(d, p).ok_or("dex_method_id_truncated")? as usize;
            let proto_idx = u16le(d, p + 2).ok_or("dex_method_id_truncated")?;
            let name_idx = u32le(d, p + 4).ok_or("dex_method_id_truncated")? as usize;
            let class = types
                .get(class_idx)
                .ok_or("dex_method_class_index_invalid")?;
            let name = strings
                .get(name_idx)
                .ok_or("dex_method_name_index_invalid")?;
            method_names.push(format!("{class}->{name}() [proto#{proto_idx}]"));
        }
        let mut method_to_code = BTreeMap::new();
        for i in 0..class_count as usize {
            let p = class_off as usize + i * 32;
            let class_idx = u32le(d, p).ok_or("dex_class_def_truncated")? as usize;
            let class_data_off = u32le(d, p + 24).ok_or("dex_class_data_offset_truncated")?;
            if class_idx >= types.len() {
                return Err("dex_class_type_index_invalid".into());
            }
            if class_data_off == 0 {
                continue;
            }
            if class_data_off < data_off || class_data_off as usize >= data_section_end {
                return Err("dex_class_data_outside_data_section".into());
            }
            let mut cur = class_data_off as usize;
            let static_fields = uleb(d, &mut cur)?;
            let instance_fields = uleb(d, &mut cur)?;
            let direct_methods = uleb(d, &mut cur)?;
            let virtual_methods = uleb(d, &mut cur)?;
            let field_total = static_fields
                .checked_add(instance_fields)
                .ok_or("dex_field_count_overflow")?;
            let method_total = direct_methods
                .checked_add(virtual_methods)
                .ok_or("dex_method_count_overflow")?;
            if field_total as usize > MAX_ITEMS || method_total as usize > MAX_METHODS {
                return Err("dex_class_data_item_limit".into());
            }
            for _ in 0..field_total {
                let _ = uleb(d, &mut cur)?;
                let _ = uleb(d, &mut cur)?;
            }
            for method_group in [direct_methods, virtual_methods] {
                let mut method_idx = 0u32;
                for _ in 0..method_group.min(MAX_METHODS as u32) {
                    method_idx = method_idx
                        .checked_add(uleb(d, &mut cur)?)
                        .ok_or("dex_method_index_overflow")?;
                    let _access = uleb(d, &mut cur)?;
                    let code_off = uleb(d, &mut cur)?;
                    if method_idx >= method_count {
                        return Err("dex_class_method_index_invalid".into());
                    }
                    out.defined_methods += 1;
                    if code_off != 0 {
                        method_to_code.insert(method_idx as usize, code_off);
                    }
                }
            }
        }
        let mut invoked_method_names = BTreeSet::new();
        let mut security_api_names = BTreeSet::new();
        for (method_idx, code_off) in method_to_code {
            let p = code_off as usize;
            if !p.is_multiple_of(4)
                || p < data_off as usize
                || p.checked_add(16)
                    .filter(|e| *e <= data_section_end)
                    .is_none()
            {
                return Err("dex_code_item_header_invalid".into());
            }
            let registers_size = u16le(d, p).ok_or("dex_code_item_truncated")? as usize;
            let ins_size = u16le(d, p + 2).ok_or("dex_code_item_truncated")? as usize;
            if ins_size > registers_size {
                return Err("dex_code_item_register_window_invalid".into());
            }
            let insns_size = u32le(d, p + 12).ok_or("dex_code_item_truncated")? as usize;
            if insns_size > MAX_CODE_UNITS
                || p.checked_add(16 + insns_size * 2)
                    .filter(|e| *e <= data_section_end)
                    .is_none()
            {
                return Err("dex_code_item_out_of_bounds".into());
            }
            let mut units = Vec::with_capacity(insns_size);
            for n in 0..insns_size {
                units.push(u16le(d, p + 16 + n * 2).ok_or("dex_instruction_truncated")?);
            }
            let (insns, blocks, edges, switch_targets) = recover_cfg(&units);
            let exception_edges =
                recover_exception_edges(d, p, insns_size, &units, data_section_end)?;
            let (invoke_count, invoked, security_apis) =
                recover_invoke_references(&units, &method_names);
            let (reg_defs, reg_uses, reg_resolved) =
                recover_register_flow(&units, registers_size, ins_size);
            out.register_definitions += reg_defs;
            out.register_uses += reg_uses;
            out.resolved_register_uses += reg_resolved;
            out.invoke_references += invoke_count;
            for name in invoked {
                if invoked_method_names.len() < 256 {
                    invoked_method_names.insert(name);
                }
            }
            for name in security_apis {
                if security_api_names.len() < 128 {
                    security_api_names.insert(name);
                }
            }
            out.code_items += 1;
            out.decoded_instructions += insns;
            out.basic_blocks += blocks;
            out.cfg_edges += edges;
            out.switch_targets += switch_targets;
            out.exception_edges += exception_edges;
            if out.methods.len() < 100 {
                out.methods.push(
                    method_names
                        .get(method_idx)
                        .cloned()
                        .unwrap_or_else(|| format!("method#{method_idx}")),
                );
            }
        }
        out.invoked_methods = invoked_method_names.into_iter().collect();
        out.security_api_calls = security_api_names.into_iter().collect();
        Ok(())
    })();
    match result {
        Ok(()) => out.valid = true,
        Err(e) => out.errors.push(e),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn minimal_dex() -> Vec<u8> {
        let mut d = vec![0u8; 112];
        d[..8].copy_from_slice(b"dex\n035\0");
        d[32..36].copy_from_slice(&112u32.to_le_bytes());
        d[36..40].copy_from_slice(&112u32.to_le_bytes());
        d[40..44].copy_from_slice(&0x12345678u32.to_le_bytes());
        let checksum = adler32(&d[12..]);
        d[8..12].copy_from_slice(&checksum.to_le_bytes());
        d
    }
    #[test]
    fn accepts_minimal_well_formed_dex_and_checks_checksum() {
        let d = minimal_dex();
        assert!(analyze_dex(&d).valid);
        let mut corrupt = d;
        corrupt[50] ^= 1;
        assert_eq!(analyze_dex(&corrupt).errors, vec!["dex_adler32_mismatch"]);
    }
    #[test]
    fn rejects_truncated_and_bad_magic() {
        assert!(!analyze_dex(b"dex\n035\0").valid);
        let mut d = vec![0u8; 112];
        d[..8].copy_from_slice(b"nope000\0");
        assert!(!analyze_dex(&d).valid);
    }
    #[test]
    fn cfg_recovers_conditional_branch_and_return() {
        // if-eqz v0, +2 ; return-void ; return-void
        let units = [0x0038u16, 0x0003, 0x000e, 0x000e];
        let (insns, blocks, edges, _) = recover_cfg(&units);
        assert_eq!(insns, 3);
        assert!(blocks >= 3);
        assert!(edges >= 2);
    }
    #[test]
    fn cfg_discards_branch_target_inside_payload_data() {
        let units = [0x0428u16, 0x0100, 0x0001, 0x0000, 0x000e, 0x000e];
        let (_, _, edges, _) = recover_cfg(&units);
        assert_eq!(edges, 0);
    }
    #[test]
    fn cfg_resolves_packed_switch_payload_targets() {
        // packed-switch v0, payload at pc 4; two case offsets target return instructions.
        let units = [
            0x002b, 0x0004, 0x0000, 0x000e, 0x0100, 0x0002, 0x0000, 0x0000, 0x000c, 0x0000, 0x000d,
            0x0000, 0x000e, 0x000e,
        ];
        let (_, _, _, targets) = recover_cfg(&units);
        assert_eq!(targets, 2);
    }
    #[test]
    fn cfg_resolves_sparse_switch_payload_targets() {
        let units = [
            0x002c, 0x0004, 0x0000, 0x000e, 0x0200, 0x0001, 0x0005, 0x0000, 0x000a, 0x0000, 0x000e,
        ];
        let (_, _, _, targets) = recover_cfg(&units);
        assert_eq!(targets, 1);
    }
    #[test]
    fn invoke_references_resolve_security_sensitive_method_ids() {
        let methods = vec![
            "Ljavax/net/ssl/SSLContext;->init() [proto#0]".to_string(),
            "Lexample/App;->ordinary() [proto#1]".to_string(),
        ];
        let units = [0x006e, 0x0000, 0x0000, 0x006e, 0x0001, 0x0000, 0x000e];
        let (count, invoked, security) = recover_invoke_references(&units, &methods);
        assert_eq!(count, 2);
        assert_eq!(invoked.len(), 2);
        assert_eq!(security.len(), 1);
        assert!(security[0].contains("SSLContext;->init"));
    }
    #[test]
    fn exception_handler_edges_are_recovered_from_try_items() {
        let mut d = vec![0u8; 31];
        d[6..8].copy_from_slice(&1u16.to_le_bytes()); // tries_size
        d[12..16].copy_from_slice(&2u32.to_le_bytes()); // two code units
        d[20..24].copy_from_slice(&0u32.to_le_bytes()); // try start
        d[24..26].copy_from_slice(&2u16.to_le_bytes()); // try length
        d[26..28].copy_from_slice(&1u16.to_le_bytes()); // handler offset
        d[28] = 1; // handler list size
        d[29] = 0; // catch-all only (zero typed handlers)
        d[30] = 1; // handler address
        let units = [0x0000, 0x000e];
        assert_eq!(
            recover_exception_edges(&d, 0, 2, &units, d.len()).unwrap(),
            2
        );
    }
    #[test]
    fn mutf8_rejects_overlong_non_null_sequence() {
        assert!(read_string(&[1, 0xc0, 0x81, 0], 0).is_err());
    }
    #[test]
    fn mutf8_decodes_nul_and_surrogate_pair() {
        let mut d = vec![0x03, 0xc0, 0x80, 0xed, 0xa0, 0xbd, 0xed, 0xba, 0x80, 0x00];
        assert_eq!(read_string(&d, 0).unwrap(), "\0🚀");
        d[0] = 0x02;
        assert!(read_string(&d, 0).is_err());
    }
    #[test]
    fn sleb_decodes_negative_handler_size() {
        let mut p = 0;
        assert_eq!(sleb(&[0x7f], &mut p).unwrap(), -1);
    }
    #[test]
    fn cfg_stops_on_truncated_instruction() {
        let units = [0x0014u16];
        let (insns, _, _, _) = recover_cfg(&units);
        assert_eq!(insns, 0);
    }
    #[test]
    fn register_flow_tracks_move_definition_and_use() {
        // const/4 v0, #1 ; move v1, v0 ; return v1
        let units = [0x0012u16, 0x0101, 0x010f];
        let (defs, uses, resolved) = recover_register_flow(&units, 2, 0);
        assert_eq!(defs, 2);
        assert_eq!(uses, 2);
        assert_eq!(resolved, 2);
    }
    #[test]
    fn register_flow_ignores_payload_data() {
        let units = [0x0000u16, 0x000e];
        let (defs, uses, resolved) = recover_register_flow(&units, 1, 0);
        assert_eq!((defs, uses, resolved), (0, 0, 0));
    }
}
