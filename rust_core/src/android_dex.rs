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
    if off == 0 || off as usize % 4 != 0 {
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
    let _utf16_len = uleb(d, &mut p)?;
    let end = d
        .get(p..)
        .ok_or("dex_string_offset_invalid")?
        .iter()
        .position(|b| *b == 0)
        .map(|n| p + n)
        .ok_or("dex_string_unterminated")?;
    // MUTF-8 ASCII and valid UTF-8 are preserved. Non-standard MUTF-8 sequences are replaced,
    // never interpreted as executable content.
    Ok(String::from_utf8_lossy(&d[p..end]).into_owned())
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

fn recover_cfg(units: &[u16]) -> (usize, usize, usize) {
    if units.is_empty() {
        return (0, 0, 0);
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(0usize);
    let mut edges = BTreeSet::new();
    let mut decoded = 0usize;
    let mut pc = 0usize;
    while pc < units.len() && decoded < MAX_CODE_UNITS {
        let first = units[pc];
        let op = (first & 0xff) as u8;
        let width = if op == 0 && first >> 8 == 1 {
            if pc + 4 <= units.len() {
                4 + units[pc + 1] as usize * 2
            } else {
                break;
            }
        } else if op == 0 && first >> 8 == 2 {
            if pc + 2 <= units.len() {
                2 + units[pc + 1] as usize * 4
            } else {
                break;
            }
        } else if op == 0 && first >> 8 == 3 {
            if pc + 4 <= units.len() {
                let elem_width = units[pc + 1] as usize;
                let n = units[pc + 2] as usize | ((units[pc + 3] as usize) << 16);
                let bytes = elem_width.saturating_mul(n);
                4 + bytes.saturating_add(1) / 2
            } else {
                break;
            }
        } else {
            insn_width(op)
        };
        if width == 0
            || pc
                .checked_add(width)
                .filter(|e| *e <= units.len())
                .is_none()
        {
            break;
        }
        decoded += 1;
        let next = pc + width;
        let mut branch: Option<usize> = None;
        let conditional = (0x32..=0x3d).contains(&op);
        let is_goto = (0x28..=0x2a).contains(&op);
        let is_switch = matches!(op, 0x2b | 0x2c);
        let is_terminator = matches!(op, 0x0e..=0x11 | 0x27);
        match op {
            0x28 => branch = Some((pc as i64 + ((first >> 8) as i8 as i64)) as usize),
            0x29 => branch = Some((pc as i64 + signed16(units[pc + 1]) as i64) as usize),
            0x2a => {
                branch = Some((pc as i64 + signed32(units[pc + 1], units[pc + 2]) as i64) as usize)
            }
            0x32..=0x3d => branch = Some((pc as i64 + signed16(units[pc + 1]) as i64) as usize),
            _ => {}
        }
        if let Some(target) = branch {
            if target < units.len() {
                leaders.insert(target);
                edges.insert((pc, target));
            }
        }
        if conditional || is_goto || is_switch || is_terminator {
            if next < units.len() {
                leaders.insert(next);
                if conditional || is_switch {
                    edges.insert((pc, next));
                }
            }
        }
        pc = next;
    }
    // Convert instruction-level branch/fallthrough endpoints into a conservative block graph.
    let blocks = leaders.len();
    (decoded, blocks, edges.len())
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
        for (method_idx, code_off) in method_to_code {
            let p = code_off as usize;
            if p % 4 != 0
                || p < data_off as usize
                || p.checked_add(16)
                    .filter(|e| *e <= data_section_end)
                    .is_none()
            {
                return Err("dex_code_item_header_invalid".into());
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
            let (insns, blocks, edges) = recover_cfg(&units);
            out.code_items += 1;
            out.decoded_instructions += insns;
            out.basic_blocks += blocks;
            out.cfg_edges += edges;
            if out.methods.len() < 100 {
                out.methods.push(
                    method_names
                        .get(method_idx)
                        .cloned()
                        .unwrap_or_else(|| format!("method#{method_idx}")),
                );
            }
        }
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
        let (insns, blocks, edges) = recover_cfg(&units);
        assert_eq!(insns, 3);
        assert!(blocks >= 3);
        assert!(edges >= 2);
    }
    #[test]
    fn cfg_stops_on_truncated_instruction() {
        let units = [0x0014u16];
        let (insns, _, _) = recover_cfg(&units);
        assert_eq!(insns, 0);
    }
}
