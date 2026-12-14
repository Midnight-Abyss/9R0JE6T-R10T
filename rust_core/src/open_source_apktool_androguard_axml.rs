//! Bounded Android compiled XML (AXML) decoder.
//! Parses chunk framing, UTF-8/UTF-16 string pools, namespaces, elements and typed attributes.
//! This is structural manifest decoding, not aapt resource-table resolution.
use std::collections::BTreeMap;

pub const RES_STRING_POOL_TYPE: u16 = 0x0001;
pub const RES_XML_TYPE: u16 = 0x0003;
pub const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
pub const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
pub const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
pub const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
pub const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
pub const RES_XML_CDATA_TYPE: u16 = 0x0104;
const MAX_STRINGS: usize = 200_000;
const MAX_ELEMENTS: usize = 100_000;
const MAX_OUTPUT: usize = 8 * 1024 * 1024;
const MAX_SEMANTIC_ITEMS: usize = 512;
const MAX_SEMANTIC_VALUE_BYTES: usize = 1024;
const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxmlAttribute {
    pub name: String,
    pub namespace: Option<String>,
    pub value: String,
    pub raw_value: Option<String>,
    pub data_type: u8,
    pub data: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxmlElement {
    pub name: String,
    pub namespace: Option<String>,
    pub attributes: Vec<AxmlAttribute>,
}
#[derive(Debug, Clone)]
pub struct DecodedAxmlManifest {
    pub valid_axml: bool,
    pub total_size: u32,
    pub string_pool: Vec<String>,
    pub permissions: Vec<String>,
    pub components: Vec<String>,
    pub elements: Vec<AxmlElement>,
    pub application_attributes: BTreeMap<String, String>,
    pub reconstructed_xml: String,
    pub errors: Vec<String>,
    pub min_sdk: Option<String>,
    pub target_sdk: Option<String>,
    pub allow_backup: Option<String>,
    pub uses_cleartext_traffic: Option<String>,
    pub network_security_config: Option<String>,
}
fn u16at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(o)?, *d.get(o + 1)?]))
}
fn u32at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *d.get(o)?,
        *d.get(o + 1)?,
        *d.get(o + 2)?,
        *d.get(o + 3)?,
    ]))
}
fn empty(err: &str) -> DecodedAxmlManifest {
    DecodedAxmlManifest {
        valid_axml: false,
        total_size: 0,
        string_pool: vec![],
        permissions: vec![],
        components: vec![],
        elements: vec![],
        application_attributes: BTreeMap::new(),
        reconstructed_xml: String::new(),
        errors: vec![err.into()],
        min_sdk: None,
        target_sdk: None,
        allow_backup: None,
        uses_cleartext_traffic: None,
        network_security_config: None,
    }
}
fn utf8_len(d: &[u8], p: &mut usize) -> Option<usize> {
    let b = *d.get(*p)? as usize;
    *p += 1;
    if b & 0x80 != 0 {
        let n = ((*d.get(*p)? as usize) & 0x7f) | ((b & 0x7f) << 7);
        *p += 1;
        Some(n)
    } else {
        Some(b)
    }
}
fn utf16_len(d: &[u8], p: &mut usize) -> Option<usize> {
    let a = u16at(d, *p)? as usize;
    *p += 2;
    if a & 0x8000 != 0 {
        let b = u16at(d, *p)? as usize;
        *p += 2;
        Some(((a & 0x7fff) << 15) | b)
    } else {
        Some(a)
    }
}
fn parse_pool(d: &[u8], base: usize, size: usize) -> Result<Vec<String>, String> {
    if size < 28 {
        return Err("string_pool_header_too_small".into());
    }
    let count = u32at(d, base + 8).ok_or("string_pool_truncated")? as usize;
    let flags = u32at(d, base + 16).ok_or("string_pool_truncated")?;
    let strings_start = u32at(d, base + 20).ok_or("string_pool_truncated")? as usize;
    if count > MAX_STRINGS {
        return Err("string_pool_count_limit".into());
    }
    let offsets_end = base
        .checked_add(28)
        .and_then(|x| x.checked_add(count.checked_mul(4)?))
        .ok_or("string_pool_overflow")?;
    if offsets_end > base + size
        || strings_start >= size
        || strings_start < offsets_end.saturating_sub(base)
    {
        return Err("string_pool_offsets_out_of_bounds".into());
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let rel = u32at(d, base + 28 + i * 4).ok_or("string_offset_truncated")? as usize;
        let mut p = base
            .checked_add(strings_start)
            .and_then(|x| x.checked_add(rel))
            .ok_or("string_offset_overflow")?;
        if p >= base + size {
            return Err("string_offset_out_of_bounds".into());
        }
        let s = if flags & 0x100 != 0 {
            let chars = utf8_len(d, &mut p).ok_or("utf8_length_truncated")?;
            let bytes = utf8_len(d, &mut p).ok_or("utf8_byte_length_truncated")?;
            let end = p.checked_add(bytes).ok_or("utf8_string_overflow")?;
            if end >= base + size || d[end] != 0 {
                return Err("utf8_string_out_of_bounds_or_unterminated".into());
            }
            let decoded =
                String::from_utf8(d[p..end].to_vec()).map_err(|_| "invalid_utf8_string")?;
            if decoded.chars().count() != chars {
                return Err("utf8_character_length_mismatch".into());
            }
            decoded
        } else {
            let units = utf16_len(d, &mut p).ok_or("utf16_length_truncated")?;
            let bytes = units.checked_mul(2).ok_or("utf16_string_overflow")?;
            let end = p.checked_add(bytes).ok_or("utf16_string_overflow")?;
            if end.checked_add(2).filter(|x| *x <= base + size).is_none()
                || u16at(d, end) != Some(0)
            {
                return Err("utf16_string_out_of_bounds_or_unterminated".into());
            }
            let words: Vec<u16> = d[p..end]
                .chunks_exact(2)
                .map(|x| u16::from_le_bytes([x[0], x[1]]))
                .collect();
            String::from_utf16(&words).map_err(|_| "invalid_utf16_string")?
        };
        out.push(s);
    }
    Ok(out)
}
fn getstr(pool: &[String], idx: u32) -> Option<String> {
    if idx == u32::MAX {
        None
    } else {
        pool.get(idx as usize).cloned()
    }
}
fn typed_value(t: u8, v: u32, pool: &[String]) -> String {
    match t {
        0x00 => "".into(),
        0x01 => format!("@0x{v:08x}"),
        0x02 => format!("?0x{v:08x}"),
        0x03 => getstr(pool, v).unwrap_or_else(|| format!("<bad-string:{v}>")),
        0x10 => (v as i32).to_string(),
        0x11 => format!("0x{v:x}"),
        0x12 => {
            if v == 0 {
                "false".into()
            } else {
                "true".into()
            }
        }
        0x04 => f32::from_bits(v).to_string(),
        0x05 => format!("{}dp", v & 0xffffff00),
        0x06 => format!("{}sp", v & 0xffffff00),
        0x1c => format!("#{v:08x}"),
        0x1d => format!("#{:06x}", v & 0xffffff),
        0x1e => format!("#{:04x}", v & 0xffff),
        0x1f => format!("#{:02x}", v & 0xff),
        _ => format!("type_{t:02x}:0x{v:08x}"),
    }
}
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}
pub fn decode_android_axml_manifest(data: &[u8]) -> DecodedAxmlManifest {
    if data.len() < 8 {
        return empty("axml_header_truncated");
    }
    if u16at(data, 0) != Some(RES_XML_TYPE) || u16at(data, 2) != Some(8) {
        return empty("invalid_axml_root_chunk");
    }
    let total = u32at(data, 4).unwrap_or(0) as usize;
    if total < 8 || total > data.len() {
        return empty("axml_declared_size_out_of_bounds");
    }
    let mut pool: Vec<String> = vec![];
    let mut elements = vec![];
    let mut errors = vec![];
    let mut pos = 8usize;
    let mut xml = String::new();
    let mut depth = 0usize;
    while pos < total {
        if total - pos < 8 {
            errors.push("trailing_chunk_header_truncated".into());
            break;
        }
        let ty = u16at(data, pos).unwrap();
        let hs = u16at(data, pos + 2).unwrap() as usize;
        let sz = u32at(data, pos + 4).unwrap() as usize;
        if hs < 8 || sz < hs || pos.checked_add(sz).filter(|e| *e <= total).is_none() {
            errors.push(format!("invalid_chunk_bounds_at_{pos}"));
            break;
        }
        let end = pos + sz;
        match ty {
            RES_STRING_POOL_TYPE => match parse_pool(data, pos, sz) {
                Ok(v) => pool = v,
                Err(e) => errors.push(e),
            },
            RES_XML_RESOURCE_MAP_TYPE => {
                if (sz - hs) % 4 != 0 {
                    errors.push("resource_map_misaligned".into())
                }
            }
            RES_XML_START_NAMESPACE_TYPE | RES_XML_END_NAMESPACE_TYPE => {
                if sz < 24 {
                    errors.push(format!("namespace_chunk_too_small_at_{pos}"));
                } else {
                    let prefix = u32at(data, pos + 16).unwrap_or(u32::MAX);
                    let uri = u32at(data, pos + 20).unwrap_or(u32::MAX);
                    if getstr(&pool, uri).is_none()
                        || (prefix != u32::MAX && getstr(&pool, prefix).is_none())
                    {
                        errors.push(format!("namespace_string_index_invalid_at_{pos}"));
                    }
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if sz < 36 {
                    errors.push("start_element_chunk_too_small".into());
                    pos = end;
                    continue;
                }
                let ns = getstr(&pool, u32at(data, pos + 16).unwrap_or(u32::MAX));
                let name = getstr(&pool, u32at(data, pos + 20).unwrap_or(u32::MAX))
                    .unwrap_or_else(|| "<invalid-name>".into());
                let attr_start = u16at(data, pos + 24).unwrap_or(0) as usize;
                let attr_size = u16at(data, pos + 26).unwrap_or(0) as usize;
                let count = u16at(data, pos + 28).unwrap_or(0) as usize;
                if attr_start < 20 || attr_size < 20 || count > 4096 {
                    errors.push("invalid_attribute_table".into());
                    pos = end;
                    continue;
                }
                let base = pos.checked_add(16).and_then(|x| x.checked_add(attr_start));
                let mut attrs = vec![];
                if let Some(base) = base {
                    let table_end =
                        base.checked_add(count.checked_mul(attr_size).unwrap_or(usize::MAX));
                    if table_end.map_or(true, |x| x > end) {
                        errors.push("attribute_table_out_of_bounds".into());
                    } else {
                        for i in 0..count {
                            let a = base + i * attr_size;
                            let ns_idx = u32at(data, a).unwrap_or(u32::MAX);
                            let name_idx = u32at(data, a + 4).unwrap_or(u32::MAX);
                            let raw_idx = u32at(data, a + 8).unwrap_or(u32::MAX);
                            let ans = getstr(&pool, ns_idx);
                            let Some(aname) = getstr(&pool, name_idx) else {
                                errors.push("attribute_name_index_invalid".into());
                                continue;
                            };
                            if ns_idx != u32::MAX && ans.is_none() {
                                errors.push("attribute_namespace_index_invalid".into());
                                continue;
                            }
                            let raw = getstr(&pool, raw_idx);
                            if raw_idx != u32::MAX && raw.is_none() {
                                errors.push("attribute_raw_value_index_invalid".into());
                                continue;
                            }
                            if u16at(data, a + 12).unwrap_or(0) < 8
                                || *data.get(a + 14).unwrap_or(&1) != 0
                            {
                                errors.push("invalid_typed_value".into());
                                continue;
                            }
                            let vt = *data.get(a + 15).unwrap_or(&0);
                            let val = u32at(data, a + 16).unwrap_or(0);
                            let value = raw.clone().unwrap_or_else(|| typed_value(vt, val, &pool));
                            attrs.push(AxmlAttribute {
                                name: aname,
                                namespace: ans,
                                value,
                                raw_value: raw,
                                data_type: vt,
                                data: val,
                            });
                        }
                    }
                } else {
                    errors.push("attribute_table_overflow".into())
                }
                if elements.len() < MAX_ELEMENTS {
                    elements.push(AxmlElement {
                        name: name.clone(),
                        namespace: ns,
                        attributes: attrs.clone(),
                    })
                } else {
                    errors.push("element_count_limit".into());
                    break;
                }
                if xml.len() < MAX_OUTPUT {
                    xml.push_str(&format!("{}<{}", "  ".repeat(depth.min(128)), name));
                    for a in &attrs {
                        xml.push_str(&format!(" {}=\"{}\"", a.name, xml_escape(&a.value)));
                    }
                    xml.push_str(">\n");
                }
                depth = depth.saturating_add(1);
            }
            RES_XML_END_ELEMENT_TYPE => {
                if sz < 24 {
                    errors.push(format!("end_element_chunk_too_small_at_{pos}"));
                    pos = end;
                    continue;
                }
                depth = depth.saturating_sub(1);
                let name = getstr(&pool, u32at(data, pos + 20).unwrap_or(u32::MAX))
                    .unwrap_or_else(|| "?".into());
                if xml.len() < MAX_OUTPUT {
                    xml.push_str(&format!("{}</{}>\n", "  ".repeat(depth.min(128)), name));
                }
            }
            RES_XML_CDATA_TYPE => {
                if sz < 28 {
                    errors.push(format!("cdata_chunk_too_small_at_{pos}"));
                }
            }
            _ => {}
        }
        pos = end;
    }
    let mut permissions = vec![];
    let mut components = vec![];
    let mut app = BTreeMap::new();
    let mut min_sdk = None;
    let mut target_sdk = None;
    let mut allow_backup = None;
    let mut cleartext = None;
    let mut netsec = None;
    for e in &elements {
        let attr = |n: &str| {
            e.attributes
                .iter()
                .find(|a| a.name == n && a.namespace.as_deref() == Some(ANDROID_NS))
                .map(|a| a.value.clone())
        };
        match e.name.as_str() {
            "uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m" => {
                if let Some(v) = attr("name") {
                    if v.len() > MAX_SEMANTIC_VALUE_BYTES {
                        errors.push("permission_value_size_limit".into());
                    } else if permissions.len() < MAX_SEMANTIC_ITEMS {
                        permissions.push(v);
                    } else if !errors.iter().any(|e| e == "permission_count_limit") {
                        errors.push("permission_count_limit".into());
                    }
                }
            }
            "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                if let Some(v) = attr("name") {
                    let component = format!("{}:{v}", e.name);
                    if component.len() > MAX_SEMANTIC_VALUE_BYTES {
                        errors.push("component_value_size_limit".into());
                    } else if components.len() < MAX_SEMANTIC_ITEMS {
                        components.push(component);
                    } else if !errors.iter().any(|e| e == "component_count_limit") {
                        errors.push("component_count_limit".into());
                    }
                }
            }
            "uses-sdk" => {
                min_sdk = attr("minSdkVersion");
                target_sdk = attr("targetSdkVersion")
            }
            "application" => {
                for a in &e.attributes {
                    if a.namespace.as_deref() == Some(ANDROID_NS) {
                        app.insert(a.name.clone(), a.value.clone());
                    }
                }
                allow_backup = attr("allowBackup");
                cleartext = attr("usesCleartextTraffic");
                netsec = attr("networkSecurityConfig");
            }
            _ => {}
        }
    }
    if errors.len() > 512 {
        errors.truncate(512);
        errors.push("error_list_truncated".into());
    }
    DecodedAxmlManifest {
        valid_axml: errors.is_empty(),
        total_size: total as u32,
        string_pool: pool,
        permissions,
        components,
        elements,
        application_attributes: app,
        reconstructed_xml: xml,
        errors,
        min_sdk,
        target_sdk,
        allow_backup,
        uses_cleartext_traffic: cleartext,
        network_security_config: netsec,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn chunk(t: u16, b: &[u8]) -> Vec<u8> {
        let mut v = vec![];
        v.extend(t.to_le_bytes());
        v.extend(8u16.to_le_bytes());
        v.extend(((8 + b.len()) as u32).to_le_bytes());
        v.extend(b);
        v
    }
    fn fixture() -> Vec<u8> {
        // UTF-8 pool: manifest, uses-permission, name, android.permission.INTERNET
        let ss = [
            "manifest",
            "uses-permission",
            "name",
            "android.permission.INTERNET",
            "http://schemas.android.com/apk/res/android",
        ];
        let mut strings = vec![];
        let mut offs = vec![];
        for s in ss {
            offs.push(strings.len() as u32);
            let n = s.len() as u8;
            strings.push(n);
            strings.push(n);
            strings.extend(s.as_bytes());
            strings.push(0);
        }
        let mut p = vec![];
        p.extend((ss_len()).to_le_bytes());
        p.extend(0u32.to_le_bytes());
        p.extend(0x100u32.to_le_bytes());
        p.extend(48u32.to_le_bytes());
        p.extend(0u32.to_le_bytes());
        for o in offs {
            p.extend(o.to_le_bytes())
        }
        p.extend(strings);
        let pool = chunk(RES_STRING_POOL_TYPE, &p);
        let mut node = vec![];
        node.extend(1u32.to_le_bytes());
        node.extend(u32::MAX.to_le_bytes());
        node.extend(u32::MAX.to_le_bytes());
        node.extend(1u32.to_le_bytes());
        node.extend(20u16.to_le_bytes());
        node.extend(20u16.to_le_bytes());
        node.extend(1u16.to_le_bytes());
        node.extend([0u8; 6]);
        node.extend(4u32.to_le_bytes());
        node.extend(2u32.to_le_bytes());
        node.extend(u32::MAX.to_le_bytes());
        node.extend(8u16.to_le_bytes());
        node.extend([0u8, 3]);
        node.extend(3u32.to_le_bytes());
        let start = chunk(RES_XML_START_ELEMENT_TYPE, &node);
        let mut body = vec![];
        body.extend(pool);
        body.extend(start);
        let mut out = chunk(RES_XML_TYPE, &body);
        let n = out.len() as u32;
        out[4..8].copy_from_slice(&n.to_le_bytes());
        out
    }
    fn ss_len() -> u32 {
        5
    }
    #[test]
    fn parses_pool_and_permission() {
        let r = decode_android_axml_manifest(&fixture());
        assert!(r.valid_axml, "{:?}", r.errors);
        assert_eq!(r.permissions, vec!["android.permission.INTERNET"]);
        assert_eq!(r.elements[0].name, "uses-permission");
    }
    #[test]
    fn decodes_utf16_string_pool() {
        let words: Vec<u16> = "manifest".encode_utf16().collect();
        let mut body = vec![];
        body.extend(1u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body.extend(32u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body.extend((words.len() as u16).to_le_bytes());
        for word in words {
            body.extend(word.to_le_bytes());
        }
        body.extend(0u16.to_le_bytes());
        let bytes = chunk(RES_STRING_POOL_TYPE, &body);
        assert_eq!(
            parse_pool(&bytes, 0, bytes.len()).unwrap(),
            vec!["manifest"]
        );
    }

    #[test]
    fn rejects_utf8_character_length_mismatch() {
        let mut body = vec![];
        body.extend(1u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body.extend(0x100u32.to_le_bytes());
        body.extend(32u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body.extend([2u8, 1u8, b'a', 0u8]);
        let bytes = chunk(RES_STRING_POOL_TYPE, &body);
        assert_eq!(
            parse_pool(&bytes, 0, bytes.len()).unwrap_err(),
            "utf8_character_length_mismatch"
        );
    }

    #[test]
    fn rejects_attribute_table_inside_node_header() {
        let mut bytes = fixture();
        let start = 8 + u32at(&bytes, 12).unwrap() as usize;
        bytes[start + 24..start + 26].copy_from_slice(&0u16.to_le_bytes());
        let result = decode_android_axml_manifest(&bytes);
        assert!(!result.valid_axml);
        assert!(result.errors.iter().any(|e| e == "invalid_attribute_table"));
    }

    #[test]
    fn rejects_invalid_typed_attribute_value_header() {
        let mut bytes = fixture();
        let start = 8 + u32at(&bytes, 12).unwrap() as usize;
        bytes[start + 48..start + 50].copy_from_slice(&0u16.to_le_bytes());
        let result = decode_android_axml_manifest(&bytes);
        assert!(!result.valid_axml);
        assert!(result.errors.iter().any(|e| e == "invalid_typed_value"));
    }

    #[test]
    fn rejects_truncated_and_bad_chunk() {
        assert!(!decode_android_axml_manifest(&[3, 0, 8, 0]).valid_axml);
        let mut d = fixture();
        d[4..8].copy_from_slice(&999999u32.to_le_bytes());
        assert!(!decode_android_axml_manifest(&d).valid_axml);
    }
}
