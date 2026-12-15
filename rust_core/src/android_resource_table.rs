//! Bounded Android resources.arsc parser for resource-name and value resolution.
//! Supports default-configuration simple values; complex bags and non-default
//! configurations are deliberately reported as unsupported rather than guessed.
use std::collections::BTreeMap;

use crate::open_source_apktool_androguard_axml::{parse_pool, u16at, u32at};

const RES_TABLE_TYPE: u16 = 0x0002;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
const MAX_PACKAGES: usize = 256;
const MAX_ENTRIES_PER_TYPE: usize = 65_536;
const MAX_RESOURCE_ENTRIES: usize = 2_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntry {
    pub resource_id: u32,
    pub package_id: u8,
    pub type_id: u8,
    pub entry_id: u16,
    pub type_name: Option<String>,
    pub key_name: Option<String>,
    pub value: ResourceValue,
    pub configuration: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceValue {
    String(String),
    Reference(u32),
    Attribute(u32),
    Boolean(bool),
    Integer(i32),
    Hex(u32),
    Float(u32),
    Null,
    Unsupported { data_type: u8, data: u32 },
}

#[derive(Debug, Clone)]
pub struct AndroidResourceTable {
    pub valid: bool,
    pub declared_size: u32,
    pub package_count: usize,
    pub global_string_count: usize,
    pub entries: BTreeMap<u32, ResourceEntry>,
    pub errors: Vec<String>,
    pub skipped_non_default_configs: usize,
    pub skipped_complex_entries: usize,
}

fn chunk(d: &[u8], p: usize, limit: usize) -> Option<(u16, usize, usize)> {
    let kind = u16at(d, p)?;
    let header = u16at(d, p + 2)? as usize;
    let size = u32at(d, p + 4)? as usize;
    if header < 8 || size < header || p.checked_add(size)? > limit {
        return None;
    }
    Some((kind, header, size))
}

fn parse_string_pool_chunk(d: &[u8], p: usize, limit: usize) -> Result<Vec<String>, String> {
    let (kind, _, size) = chunk(d, p, limit).ok_or("invalid_string_pool_chunk")?;
    if kind != RES_STRING_POOL_TYPE {
        return Err("expected_string_pool_chunk".into());
    }
    parse_pool(d, p, size)
}

fn decode_value(data_type: u8, data: u32, global: &[String]) -> ResourceValue {
    match data_type {
        0x00 => ResourceValue::Null,
        0x01 => ResourceValue::Reference(data),
        0x02 => ResourceValue::Attribute(data),
        0x03 => global
            .get(data as usize)
            .cloned()
            .map(ResourceValue::String)
            .unwrap_or(ResourceValue::Unsupported { data_type, data }),
        0x04 => ResourceValue::Float(data),
        0x10 => ResourceValue::Integer(data as i32),
        0x11 => ResourceValue::Hex(data),
        0x12 => ResourceValue::Boolean(data != 0),
        _ => ResourceValue::Unsupported { data_type, data },
    }
}

#[derive(Default)]
struct PackageParseStats {
    skipped_non_default_configs: usize,
    skipped_complex_entries: usize,
}

fn parse_package(
    d: &[u8],
    p: usize,
    header: usize,
    size: usize,
    global: &[String],
    entries: &mut BTreeMap<u32, ResourceEntry>,
    stats: &mut PackageParseStats,
) -> Result<(), String> {
    if header < 284 {
        return Err("package_header_too_small".into());
    }
    let end = p.checked_add(size).ok_or("package_size_overflow")?;
    let package_id = u32at(d, p + 8).ok_or("package_header_truncated")?;
    if package_id == 0 || package_id > 255 {
        return Err("invalid_package_id".into());
    }
    let type_strings_offset = u32at(d, p + 268).ok_or("package_header_truncated")? as usize;
    let key_strings_offset = u32at(d, p + 276).ok_or("package_header_truncated")? as usize;
    let type_id_offset = if header >= 288 {
        u32at(d, p + 284).unwrap_or(0)
    } else {
        0
    };
    let type_strings_pos = p
        .checked_add(type_strings_offset)
        .ok_or("type_pool_offset_overflow")?;
    let key_strings_pos = p
        .checked_add(key_strings_offset)
        .ok_or("key_pool_offset_overflow")?;
    let type_names = parse_string_pool_chunk(d, type_strings_pos, end)?;
    let key_names = parse_string_pool_chunk(d, key_strings_pos, end)?;

    let mut q = p + header;
    while q < end {
        let (kind, child_header, child_size) =
            chunk(d, q, end).ok_or("invalid_package_child_chunk")?;
        if kind == RES_TABLE_TYPE_TYPE {
            if child_header < 24 {
                return Err("type_chunk_header_too_small".into());
            }
            let raw_type_id = *d.get(q + 8).ok_or("type_chunk_truncated")? as u32;
            let flags = *d.get(q + 9).ok_or("type_chunk_truncated")?;
            let count = u32at(d, q + 12).ok_or("type_chunk_truncated")? as usize;
            let entries_start = u32at(d, q + 16).ok_or("type_chunk_truncated")? as usize;
            let config_size = u32at(d, q + 20).ok_or("type_config_truncated")? as usize;
            if raw_type_id == 0
                || raw_type_id + type_id_offset > 255
                || count > MAX_ENTRIES_PER_TYPE
            {
                return Err("invalid_type_id_or_entry_count".into());
            }
            if config_size < 4
                || 20usize
                    .checked_add(config_size)
                    .filter(|x| *x <= child_header)
                    .is_none()
            {
                return Err("invalid_type_config_size".into());
            }
            let config = &d[q + 24..q + 20 + config_size];
            if config.iter().any(|b| *b != 0) {
                stats.skipped_non_default_configs += 1;
                q += child_size;
                continue;
            }
            let offset_start = q + child_header;
            let data_start = q
                .checked_add(entries_start)
                .ok_or("entries_start_overflow")?;
            if entries_start < child_header || data_start > q + child_size {
                return Err("entries_start_out_of_bounds".into());
            }
            let sparse = flags & 0x01 != 0;
            let offset16 = flags & 0x02 != 0;
            let mut offsets: Vec<(usize, usize)> = Vec::new();
            if sparse {
                let pair_count = u32at(d, q + 12).ok_or("sparse_count_truncated")? as usize;
                if pair_count > count
                    || offset_start
                        .checked_add(pair_count.checked_mul(4).ok_or("sparse_offset_overflow")?)
                        .filter(|x| *x <= data_start)
                        .is_none()
                {
                    return Err("sparse_offsets_out_of_bounds".into());
                }
                for i in 0..pair_count {
                    let at = offset_start + i * 4;
                    let index = u16at(d, at).ok_or("sparse_index_truncated")? as usize;
                    let off = u16at(d, at + 2).ok_or("sparse_offset_truncated")? as usize;
                    if index >= count {
                        return Err("sparse_index_out_of_bounds".into());
                    }
                    offsets.push((index, off * 4));
                }
            } else if offset16 {
                if offset_start
                    .checked_add(count.checked_mul(2).ok_or("offset16_overflow")?)
                    .filter(|x| *x <= data_start)
                    .is_none()
                {
                    return Err("offset16_table_out_of_bounds".into());
                }
                for i in 0..count {
                    let off = u16at(d, offset_start + i * 2).ok_or("offset16_truncated")?;
                    if off != 0xffff {
                        offsets.push((i, off as usize * 4));
                    }
                }
            } else {
                if offset_start
                    .checked_add(count.checked_mul(4).ok_or("offset_table_overflow")?)
                    .filter(|x| *x <= data_start)
                    .is_none()
                {
                    return Err("offset_table_out_of_bounds".into());
                }
                for i in 0..count {
                    let off = u32at(d, offset_start + i * 4).ok_or("offset_table_truncated")?;
                    if off != u32::MAX {
                        offsets.push((i, off as usize));
                    }
                }
            }
            let type_id = (raw_type_id + type_id_offset) as u8;
            let type_name = type_names
                .get(raw_type_id.saturating_sub(1) as usize)
                .cloned();
            for (entry_id, relative) in offsets {
                if entries.len() >= MAX_RESOURCE_ENTRIES {
                    return Err("resource_entry_limit".into());
                }
                let ep = data_start
                    .checked_add(relative)
                    .ok_or("entry_offset_overflow")?;
                if ep.checked_add(8).filter(|x| *x <= q + child_size).is_none() {
                    return Err("resource_entry_out_of_bounds".into());
                }
                let entry_size = u16at(d, ep).ok_or("entry_header_truncated")? as usize;
                let entry_flags = u16at(d, ep + 2).ok_or("entry_flags_truncated")?;
                let key_index = u32at(d, ep + 4).ok_or("entry_key_truncated")? as usize;
                if entry_size < 8
                    || ep
                        .checked_add(entry_size)
                        .filter(|x| *x <= q + child_size)
                        .is_none()
                {
                    return Err("invalid_resource_entry_size".into());
                }
                if entry_flags & 0x0001 != 0 {
                    stats.skipped_complex_entries += 1;
                    continue;
                }
                let vp = ep + entry_size;
                if vp.checked_add(8).filter(|x| *x <= q + child_size).is_none() {
                    return Err("resource_value_out_of_bounds".into());
                }
                let value_size = u16at(d, vp).ok_or("resource_value_truncated")?;
                if value_size < 8 {
                    return Err("invalid_resource_value_size".into());
                }
                let data_type = *d.get(vp + 3).ok_or("resource_value_type_truncated")?;
                let value_data = u32at(d, vp + 4).ok_or("resource_value_data_truncated")?;
                let resource_id = (package_id << 24) | ((type_id as u32) << 16) | entry_id as u32;
                entries.insert(
                    resource_id,
                    ResourceEntry {
                        resource_id,
                        package_id: package_id as u8,
                        type_id,
                        entry_id: entry_id as u16,
                        type_name: type_name.clone(),
                        key_name: key_names.get(key_index).cloned(),
                        value: decode_value(data_type, value_data, global),
                        configuration: "default".into(),
                    },
                );
            }
        }
        q += child_size;
    }
    Ok(())
}

pub fn parse_android_resource_table(d: &[u8]) -> AndroidResourceTable {
    let mut result = AndroidResourceTable {
        valid: false,
        declared_size: 0,
        package_count: 0,
        global_string_count: 0,
        entries: BTreeMap::new(),
        errors: Vec::new(),
        skipped_non_default_configs: 0,
        skipped_complex_entries: 0,
    };
    let Some((kind, header, size)) = chunk(d, 0, d.len()) else {
        result.errors.push("invalid_resource_table_header".into());
        return result;
    };
    if kind != RES_TABLE_TYPE || header < 12 || size != d.len() {
        result.errors.push("invalid_resource_table_root".into());
        return result;
    }
    result.declared_size = size as u32;
    let package_count = u32at(d, 8).unwrap_or(u32::MAX) as usize;
    if package_count > MAX_PACKAGES {
        result.errors.push("package_count_limit".into());
        return result;
    }
    let mut global: Vec<String> = Vec::new();
    let mut parse_stats = PackageParseStats::default();
    let mut q = header;
    let mut saw_global_pool = false;
    while q < size {
        let Some((child_kind, child_header, child_size)) = chunk(d, q, size) else {
            result.errors.push("invalid_top_level_chunk".into());
            return result;
        };
        if child_kind == RES_STRING_POOL_TYPE && !saw_global_pool {
            match parse_pool(d, q, child_size) {
                Ok(v) => {
                    global = v;
                    saw_global_pool = true;
                }
                Err(e) => {
                    result.errors.push(e);
                    return result;
                }
            }
        } else if child_kind == RES_TABLE_PACKAGE_TYPE {
            result.package_count += 1;
            let parsed = parse_package(
                d,
                q,
                child_header,
                child_size,
                &global,
                &mut result.entries,
                &mut parse_stats,
            );
            result.skipped_non_default_configs = parse_stats.skipped_non_default_configs;
            result.skipped_complex_entries = parse_stats.skipped_complex_entries;
            if let Err(e) = parsed {
                result.errors.push(e);
            }
        }
        q += child_size;
    }
    result.global_string_count = global.len();
    if result.package_count != package_count {
        result.errors.push("package_count_mismatch".into());
    }
    if !saw_global_pool {
        result.errors.push("missing_global_string_pool".into());
    }
    result.valid =
        result.errors.is_empty() && result.package_count == package_count && saw_global_pool;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_resource_table() {
        let r = parse_android_resource_table(&[2, 0, 12, 0, 12, 0, 0, 0, 0, 0, 0, 0]);
        assert!(!r.valid);
        assert_eq!(r.errors, vec!["missing_global_string_pool"]);
    }

    fn chunk(kind: u16, header_size: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(kind.to_le_bytes());
        out.extend(header_size.to_le_bytes());
        out.extend(((8 + body.len()) as u32).to_le_bytes());
        out.extend(body);
        out
    }

    fn string_pool(values: &[&str]) -> Vec<u8> {
        let mut encoded = Vec::new();
        let mut offsets = Vec::new();
        for value in values {
            offsets.push(encoded.len() as u32);
            encoded.push(value.len() as u8);
            encoded.push(value.len() as u8);
            encoded.extend(value.as_bytes());
            encoded.push(0);
        }
        let strings_start = 28 + offsets.len() * 4;
        let mut body = Vec::new();
        body.extend((values.len() as u32).to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body.extend(0x100u32.to_le_bytes());
        body.extend((strings_start as u32).to_le_bytes());
        body.extend(0u32.to_le_bytes());
        for offset in offsets {
            body.extend(offset.to_le_bytes());
        }
        body.extend(encoded);
        while (8 + body.len()) % 4 != 0 {
            body.push(0);
        }
        chunk(RES_STRING_POOL_TYPE, 8, &body)
    }

    fn resource_table_fixture() -> Vec<u8> {
        let global = string_pool(&["res/xml/netsec.xml"]);
        let types = string_pool(&["xml"]);
        let keys = string_pool(&["network_security_config"]);
        let type_pool_offset = 288usize;
        let key_pool_offset = type_pool_offset + types.len();
        let mut type_body = Vec::new();
        type_body.push(1); // type id
        type_body.push(0); // dense 32-bit offsets
        type_body.extend(0u16.to_le_bytes()); // reserved
        type_body.extend(1u32.to_le_bytes()); // entry count
        type_body.extend(88u32.to_le_bytes()); // entriesStart = header + offset table
        type_body.extend(64u32.to_le_bytes()); // ResTable_config size
        type_body.extend([0u8; 60]); // default configuration
        type_body.extend(0u32.to_le_bytes()); // entry offset
        type_body.extend(8u16.to_le_bytes()); // ResTable_entry size
        type_body.extend(0u16.to_le_bytes()); // flags
        type_body.extend(0u32.to_le_bytes()); // key index
        type_body.extend(8u16.to_le_bytes()); // Res_value size
        type_body.push(0); // res0
        type_body.push(0x03); // TYPE_STRING
        type_body.extend(0u32.to_le_bytes()); // global string index
        let type_chunk = chunk(RES_TABLE_TYPE_TYPE, 84, &type_body);

        let mut package_header = vec![0u8; 280];
        package_header[0..4].copy_from_slice(&0x7fu32.to_le_bytes());
        package_header[260..264].copy_from_slice(&(type_pool_offset as u32).to_le_bytes());
        package_header[268..272].copy_from_slice(&(key_pool_offset as u32).to_le_bytes());
        package_header[276..280].copy_from_slice(&0u32.to_le_bytes());
        let mut package_body = package_header;
        package_body.extend(types);
        package_body.extend(keys);
        package_body.extend(type_chunk);
        let package = chunk(RES_TABLE_PACKAGE_TYPE, 288, &package_body);

        let mut root_body = Vec::new();
        root_body.extend(global);
        root_body.extend(package);
        chunk(
            RES_TABLE_TYPE,
            12,
            &[1u32.to_le_bytes().as_slice(), root_body.as_slice()].concat(),
        )
    }

    #[test]
    fn resolves_default_string_resource_id_and_name() {
        let table = parse_android_resource_table(&resource_table_fixture());
        assert!(table.valid, "{:?}", table.errors);
        assert_eq!(table.package_count, 1);
        let entry = table.entries.get(&0x7f010000).unwrap();
        assert_eq!(entry.type_name.as_deref(), Some("xml"));
        assert_eq!(entry.key_name.as_deref(), Some("network_security_config"));
        assert_eq!(
            entry.value,
            ResourceValue::String("res/xml/netsec.xml".into())
        );
    }

    #[test]
    fn decodes_typed_resource_values() {
        let strings = vec!["res/xml/security.xml".to_string()];
        assert_eq!(
            decode_value(0x03, 0, &strings),
            ResourceValue::String("res/xml/security.xml".into())
        );
        assert_eq!(
            decode_value(0x12, 1, &strings),
            ResourceValue::Boolean(true)
        );
        assert_eq!(
            decode_value(0x01, 0x7f010001, &strings),
            ResourceValue::Reference(0x7f010001)
        );
    }
}
