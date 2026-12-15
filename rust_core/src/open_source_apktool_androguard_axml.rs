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
const MAX_SEMANTIC_ITEMS: usize = 2048;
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
    pub resource_id: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxmlElement {
    pub name: String,
    pub namespace: Option<String>,
    pub attributes: Vec<AxmlAttribute>,
    pub parent: Option<usize>,
    pub text: Option<String>,
    pub component_ancestor: Option<usize>,
    pub in_intent_filter: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentExposure {
    pub component_type: String,
    pub name: String,
    pub attributes: Vec<AxmlAttribute>,
    pub exported: Option<bool>,
    pub enabled: Option<bool>,
    pub effective_enabled: Option<bool>,
    pub intent_filter_count: usize,
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub data_constraints: Vec<BTreeMap<String, String>>,
    pub permission: Option<String>,
    pub authorities: Option<String>,
    pub target_activity: Option<String>,
    pub read_permission: Option<String>,
    pub write_permission: Option<String>,
    pub grant_uri_permissions: Option<bool>,
    pub effective_exported: Option<bool>,
    pub exposure_classification: String,
}
#[derive(Debug, Clone)]
pub struct DecodedAxmlManifest {
    pub valid_axml: bool,
    pub total_size: u32,
    pub string_pool: Vec<String>,
    pub permissions: Vec<String>,
    pub components: Vec<String>,
    pub component_exposure: Vec<ComponentExposure>,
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
pub(crate) fn u16at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(o)?, *d.get(o + 1)?]))
}
pub(crate) fn u32at(d: &[u8], o: usize) -> Option<u32> {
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
        component_exposure: vec![],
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
        let n = ((b & 0x7f) << 8) | (*d.get(*p)? as usize);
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
        Some(((a & 0x7fff) << 16) | b)
    } else {
        Some(a)
    }
}
pub(crate) fn decode_android_utf8(bytes: &[u8]) -> Result<String, &'static str> {
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        // Android's UTF-8 string pools can encode supplementary Unicode as
        // CESU-8 surrogate pairs (two three-byte sequences).
        if i + 6 <= bytes.len()
            && bytes[i] == 0xed
            && (0xa0..=0xaf).contains(&bytes[i + 1])
            && (0x80..=0xbf).contains(&bytes[i + 2])
            && bytes[i + 3] == 0xed
            && (0xb0..=0xbf).contains(&bytes[i + 4])
            && (0x80..=0xbf).contains(&bytes[i + 5])
        {
            let high = (((bytes[i] & 0x0f) as u16) << 12)
                | (((bytes[i + 1] & 0x3f) as u16) << 6)
                | ((bytes[i + 2] & 0x3f) as u16);
            let low = (((bytes[i + 3] & 0x0f) as u16) << 12)
                | (((bytes[i + 4] & 0x3f) as u16) << 6)
                | ((bytes[i + 5] & 0x3f) as u16);
            if (0xd800..=0xdbff).contains(&high) && (0xdc00..=0xdfff).contains(&low) {
                let scalar = 0x10000 + (((high as u32 - 0xd800) << 10) | (low as u32 - 0xdc00));
                out.push(char::from_u32(scalar).ok_or("invalid_cesu8_scalar")?);
                i += 6;
                continue;
            }
            return Err("invalid_cesu8_surrogate_pair");
        }
        let width = match bytes[i] {
            0x00..=0x7f => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return Err("invalid_utf8_lead_byte"),
        };
        let end = i.checked_add(width).ok_or("utf8_width_overflow")?;
        let part = bytes.get(i..end).ok_or("truncated_utf8_sequence")?;
        out.push_str(std::str::from_utf8(part).map_err(|_| "invalid_utf8_sequence")?);
        i = end;
    }
    Ok(out)
}

pub(crate) fn parse_pool(d: &[u8], base: usize, size: usize) -> Result<Vec<String>, String> {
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
            let decoded = decode_android_utf8(&d[p..end])?;
            if decoded.encode_utf16().count() != chars {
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
                .as_chunks::<2>()
                .0
                .iter()
                .map(|x| u16::from_le_bytes(*x))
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
fn android_attribute_name(resource_id: u32) -> Option<&'static str> {
    Some(match resource_id {
        0x01010000 => "theme",
        0x01010001 => "label",
        0x01010002 => "icon",
        0x01010003 => "name",
        0x01010004 => "manageSpaceActivity",
        0x01010006 => "permission",
        0x01010007 => "readPermission",
        0x01010008 => "writePermission",
        0x01010009 => "protectionLevel",
        0x0101000e => "enabled",
        0x0101000f => "debuggable",
        0x01010010 => "exported",
        0x01010011 => "process",
        0x01010012 => "taskAffinity",
        0x01010013 => "multiprocess",
        0x01010014 => "finishOnTaskLaunch",
        0x01010015 => "clearTaskOnLaunch",
        0x01010016 => "stateNotNeeded",
        0x01010017 => "excludeFromRecents",
        0x01010018 => "authorities",
        0x0101001a => "initOrder",
        0x0101001b => "grantUriPermissions",
        0x0101001c => "priority",
        0x0101001d => "launchMode",
        0x0101001e => "screenOrientation",
        0x0101001f => "configChanges",
        0x01010024 => "value",
        0x01010025 => "resource",
        0x01010026 => "mimeType",
        0x01010027 => "scheme",
        0x01010028 => "host",
        0x0101002a => "path",
        0x0101002b => "pathPrefix",
        0x0101002c => "pathPattern",
        0x01010202 => "targetActivity",
        0x0101020c => "minSdkVersion",
        0x01010270 => "targetSdkVersion",
        0x0101027f => "backupAgent",
        0x01010280 => "allowBackup",
        0x010104eb => "fullBackupContent",
        0x010104ec => "usesCleartextTraffic",
        0x01010527 => "networkSecurityConfig",
        0x0101063e => "dataExtractionRules",
        _ => return None,
    })
}
fn is_framework_android_attribute_name(name: &str) -> bool {
    matches!(
        name,
        "theme"
            | "label"
            | "icon"
            | "name"
            | "manageSpaceActivity"
            | "permission"
            | "readPermission"
            | "writePermission"
            | "protectionLevel"
            | "enabled"
            | "debuggable"
            | "exported"
            | "process"
            | "taskAffinity"
            | "authorities"
            | "grantUriPermissions"
            | "priority"
            | "launchMode"
            | "screenOrientation"
            | "configChanges"
            | "value"
            | "resource"
            | "mimeType"
            | "scheme"
            | "host"
            | "path"
            | "pathPrefix"
            | "pathPattern"
            | "targetActivity"
            | "minSdkVersion"
            | "targetSdkVersion"
            | "backupAgent"
            | "allowBackup"
            | "fullBackupContent"
            | "usesCleartextTraffic"
            | "networkSecurityConfig"
            | "dataExtractionRules"
    )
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
    if total < 8 || total != data.len() || !total.is_multiple_of(4) {
        return empty("axml_declared_size_out_of_bounds");
    }
    let mut pool: Vec<String> = vec![];
    let mut resource_map: Vec<u32> = vec![];
    let mut elements: Vec<AxmlElement> = vec![];
    let mut errors = vec![];
    let mut pos = 8usize;
    let mut xml = String::new();
    let mut depth = 0usize;
    let mut element_stack: Vec<usize> = Vec::new();
    while pos < total {
        if total - pos < 8 {
            errors.push("trailing_chunk_header_truncated".into());
            break;
        }
        let ty = u16at(data, pos).unwrap();
        let hs = u16at(data, pos + 2).unwrap() as usize;
        let sz = u32at(data, pos + 4).unwrap() as usize;
        if hs < 8
            || !hs.is_multiple_of(4)
            || sz < hs
            || !sz.is_multiple_of(4)
            || pos.checked_add(sz).filter(|e| *e <= total).is_none()
        {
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
                let payload_size = sz - hs;
                if !payload_size.is_multiple_of(4) || payload_size / 4 > MAX_STRINGS {
                    errors.push("resource_map_misaligned_or_oversized".into());
                } else if !resource_map.is_empty() {
                    errors.push("duplicate_resource_map".into());
                } else {
                    for offset in (pos + hs..end).step_by(4) {
                        if let Some(resource_id) = u32at(data, offset) {
                            resource_map.push(resource_id);
                        }
                    }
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
                        base.checked_add(count.saturating_mul(attr_size));
                    if table_end.is_none_or(|x| x > end) {
                        errors.push("attribute_table_out_of_bounds".into());
                    } else {
                        for i in 0..count {
                            let a = base + i * attr_size;
                            let ns_idx = u32at(data, a).unwrap_or(u32::MAX);
                            let name_idx = u32at(data, a + 4).unwrap_or(u32::MAX);
                            let raw_idx = u32at(data, a + 8).unwrap_or(u32::MAX);
                            let ans = getstr(&pool, ns_idx);
                            let Some(mut aname) = getstr(&pool, name_idx) else {
                                errors.push("attribute_name_index_invalid".into());
                                continue;
                            };
                            let resource_id =
                                resource_map.get(name_idx as usize).copied().unwrap_or(0);
                            if (resource_id >> 24) == 0x01 {
                                if let Some(mapped_name) = android_attribute_name(resource_id) {
                                    aname = mapped_name.to_string();
                                }
                            }
                            if ns_idx != u32::MAX && ans.is_none() {
                                errors.push("attribute_namespace_index_invalid".into());
                                continue;
                            }
                            let namespace_is_missing = ns_idx == u32::MAX
                                || ans.as_deref().map(str::is_empty).unwrap_or(true);
                            let resolved_namespace = if (resource_id >> 24) == 0x01
                                || (namespace_is_missing
                                    && is_framework_android_attribute_name(&aname))
                            {
                                Some(ANDROID_NS.to_string())
                            } else {
                                ans
                            };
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
                                namespace: resolved_namespace,
                                value,
                                raw_value: raw,
                                data_type: vt,
                                data: val,
                                resource_id: if resource_id == 0 {
                                    None
                                } else {
                                    Some(resource_id)
                                },
                            });
                        }
                    }
                } else {
                    errors.push("attribute_table_overflow".into())
                }
                if elements.len() < MAX_ELEMENTS {
                    let element_index = elements.len();
                    let parent_context =
                        element_stack.last().and_then(|index| elements.get(*index));
                    let is_component = matches!(
                        name.as_str(),
                        "activity" | "activity-alias" | "service" | "receiver" | "provider"
                    );
                    let component_ancestor = if is_component {
                        Some(element_index)
                    } else {
                        parent_context.and_then(|parent| parent.component_ancestor)
                    };
                    let in_intent_filter = name == "intent-filter"
                        || parent_context
                            .map(|parent| parent.in_intent_filter)
                            .unwrap_or(false);
                    elements.push(AxmlElement {
                        name: name.clone(),
                        namespace: ns,
                        attributes: attrs.clone(),
                        parent: element_stack.last().copied(),
                        text: None,
                        component_ancestor,
                        in_intent_filter,
                    });
                    element_stack.push(element_index);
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
                match element_stack.pop() {
                    Some(open_index)
                        if elements.get(open_index).map(|e| e.name.as_str())
                            == Some(name.as_str()) => {}
                    Some(_) => errors.push(format!("element_nesting_mismatch_at_{pos}")),
                    None => errors.push(format!("unmatched_end_element_at_{pos}")),
                }
                if xml.len() < MAX_OUTPUT {
                    xml.push_str(&format!("{}</{}>\n", "  ".repeat(depth.min(128)), name));
                }
            }
            RES_XML_CDATA_TYPE => {
                if sz < 28 {
                    errors.push(format!("cdata_chunk_too_small_at_{pos}"));
                } else {
                    let text_index = u32at(data, pos + 16).unwrap_or(u32::MAX);
                    if let Some(value) = getstr(&pool, text_index) {
                        if let Some(open_index) = element_stack.last().copied() {
                            if let Some(element) = elements.get_mut(open_index) {
                                let current_len =
                                    element.text.as_ref().map(String::len).unwrap_or(0);
                                if current_len.saturating_add(value.len()) <= 65_536 {
                                    element
                                        .text
                                        .get_or_insert_with(String::new)
                                        .push_str(&value);
                                } else {
                                    errors.push("element_text_size_limit".into());
                                }
                            }
                        } else {
                            errors.push(format!("cdata_without_open_element_at_{pos}"));
                        }
                    } else {
                        errors.push(format!("cdata_string_index_invalid_at_{pos}"));
                    }
                }
            }
            _ => {}
        }
        pos = end;
    }
    if !element_stack.is_empty() {
        errors.push("unclosed_elements".into());
    }
    let mut permissions = vec![];
    let mut components = vec![];
    let mut component_exposure: Vec<ComponentExposure> = vec![];
    let mut component_by_element: Vec<Option<usize>> = vec![None; elements.len()];
    let mut app = BTreeMap::new();
    let mut min_sdk = None;
    let mut target_sdk = None;
    let mut allow_backup = None;
    let mut cleartext = None;
    let mut netsec = None;
    for (element_index, e) in elements.iter().enumerate() {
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
                        let exported = attr("exported").and_then(|v| match v.as_str() {
                            "true" | "1" => Some(true),
                            "false" | "0" => Some(false),
                            _ => None,
                        });
                        let enabled = attr("enabled").and_then(|v| match v.as_str() {
                            "true" | "1" => Some(true),
                            "false" | "0" => Some(false),
                            _ => None,
                        });
                        let component_index = component_exposure.len();
                        component_by_element[element_index] = Some(component_index);
                        component_exposure.push(ComponentExposure {
                            component_type: e.name.clone(),
                            name: v,
                            attributes: e.attributes.clone(),
                            exported,
                            enabled,
                            effective_enabled: enabled,
                            intent_filter_count: 0,
                            actions: Vec::new(),
                            categories: Vec::new(),
                            data_constraints: Vec::new(),
                            permission: attr("permission")
                                .or_else(|| app.get("permission").cloned()),
                            authorities: attr("authorities"),
                            target_activity: attr("targetActivity"),
                            read_permission: attr("readPermission"),
                            write_permission: attr("writePermission"),
                            grant_uri_permissions: attr("grantUriPermissions").and_then(
                                |v| match v.as_str() {
                                    "true" | "1" => Some(true),
                                    "false" | "0" => Some(false),
                                    _ => None,
                                },
                            ),
                            effective_exported: exported,
                            exposure_classification: if exported == Some(true) {
                                if attr("permission")
                                    .or_else(|| app.get("permission").cloned())
                                    .is_some()
                                {
                                    "exported_permission_protected".into()
                                } else {
                                    "exported_unprotected".into()
                                }
                            } else if exported == Some(false) {
                                "not_exported".into()
                            } else {
                                "exported_default_requires_context".into()
                            },
                        });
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
    // Resolve nested intent-filter declarations through the nearest component
    // context captured during parsing. This is O(number of elements).
    let target_sdk_number: Option<u32> = target_sdk.as_deref().and_then(|v| v.parse().ok());
    for element in &elements {
        let Some(component_element) = element.component_ancestor else {
            continue;
        };
        let Some(component_index) = component_by_element.get(component_element).and_then(|v| *v)
        else {
            continue;
        };
        let Some(component) = component_exposure.get_mut(component_index) else {
            continue;
        };
        if element.name == "intent-filter" {
            component.intent_filter_count = component.intent_filter_count.saturating_add(1);
        } else if element.in_intent_filter
            && (element.name == "action" || element.name == "category")
        {
            if let Some(value) = element
                .attributes
                .iter()
                .find(|a| a.name == "name" && a.namespace.as_deref() == Some(ANDROID_NS))
                .map(|a| a.value.clone())
            {
                let list = if element.name == "action" {
                    &mut component.actions
                } else {
                    &mut component.categories
                };
                if list.len() < MAX_SEMANTIC_ITEMS && value.len() <= MAX_SEMANTIC_VALUE_BYTES {
                    list.push(value);
                }
            }
        } else if element.in_intent_filter && element.name == "data" {
            let mut data = BTreeMap::new();
            for attribute in &element.attributes {
                if attribute.namespace.as_deref() == Some(ANDROID_NS)
                    && attribute.name.len() <= 64
                    && attribute.value.len() <= MAX_SEMANTIC_VALUE_BYTES
                {
                    data.insert(attribute.name.clone(), attribute.value.clone());
                }
            }
            if component.data_constraints.len() < MAX_SEMANTIC_ITEMS {
                component.data_constraints.push(data);
            }
        }
    }
    let application_enabled = app
        .get("enabled")
        .and_then(|value| match value.as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        })
        .unwrap_or(true);
    for component in &mut component_exposure {
        if component.exported.is_some() {
            continue;
        }
        let inferred = match component.component_type.as_str() {
            "provider" => target_sdk_number.map(|sdk| sdk <= 16),
            "activity" | "activity-alias" | "service" | "receiver" => {
                if component.intent_filter_count > 0 {
                    target_sdk_number.and_then(|sdk| if sdk >= 31 { None } else { Some(true) })
                } else {
                    Some(false)
                }
            }
            _ => None,
        };
        component.effective_exported = inferred;
        component.effective_enabled =
            Some(application_enabled && component.enabled.unwrap_or(true));
        component.exposure_classification = match inferred {
            Some(true) => {
                if component.permission.is_some() {
                    "inferred_exported_permission_protected".into()
                } else {
                    "inferred_exported_unprotected".into()
                }
            }
            Some(false) => "inferred_not_exported".into(),
            None if component.intent_filter_count > 0
                && target_sdk_number.map(|sdk| sdk >= 31).unwrap_or(false) =>
            {
                "missing_exported_target_sdk_31_install_error".into()
            }
            None => "exported_default_requires_context".into(),
        };
    }
    for component in &mut component_exposure {
        if component.effective_enabled.is_none() {
            component.effective_enabled =
                Some(application_enabled && component.enabled.unwrap_or(true));
        }
        if component.effective_exported == Some(true) && component.effective_enabled == Some(false)
        {
            component.exposure_classification = if component.permission.is_some() {
                "disabled_exported_permission_protected".into()
            } else {
                "disabled_exported_unprotected".into()
            };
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
        component_exposure,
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
        while (8 + p.len()) % 4 != 0 {
            p.push(0);
        }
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
        let mut end_node = vec![];
        end_node.extend(1u32.to_le_bytes());
        end_node.extend(u32::MAX.to_le_bytes());
        end_node.extend(u32::MAX.to_le_bytes());
        end_node.extend(1u32.to_le_bytes());
        let end = chunk(RES_XML_END_ELEMENT_TYPE, &end_node);
        let mut body = vec![];
        body.extend(pool);
        body.extend(start);
        body.extend(end);
        let mut out = chunk(RES_XML_TYPE, &body);
        let n = out.len() as u32;
        out[4..8].copy_from_slice(&n.to_le_bytes());
        out
    }
    fn pool_chunk(strings: &[&str]) -> Vec<u8> {
        let mut encoded = Vec::new();
        let mut offsets = Vec::new();
        for value in strings {
            offsets.push(encoded.len() as u32);
            encoded.push(value.len() as u8);
            encoded.push(value.len() as u8);
            encoded.extend(value.as_bytes());
            encoded.push(0);
        }
        let strings_start = 28 + offsets.len() * 4;
        let mut body = Vec::new();
        body.extend((strings.len() as u32).to_le_bytes());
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
        chunk(RES_STRING_POOL_TYPE, &body)
    }
    fn start_element(name: u32, attrs: &[(u32, u32, u32, u8, u32)]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(1u32.to_le_bytes());
        body.extend(u32::MAX.to_le_bytes());
        body.extend(u32::MAX.to_le_bytes());
        body.extend(name.to_le_bytes());
        body.extend(20u16.to_le_bytes());
        body.extend(20u16.to_le_bytes());
        body.extend((attrs.len() as u16).to_le_bytes());
        body.extend([0u8; 6]);
        for (ns, attr_name, raw, value_type, value) in attrs {
            body.extend(ns.to_le_bytes());
            body.extend(attr_name.to_le_bytes());
            body.extend(raw.to_le_bytes());
            body.extend(8u16.to_le_bytes());
            body.extend([0u8, *value_type]);
            body.extend(value.to_le_bytes());
        }
        chunk(RES_XML_START_ELEMENT_TYPE, &body)
    }
    fn end_element(name: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(1u32.to_le_bytes());
        body.extend(u32::MAX.to_le_bytes());
        body.extend(u32::MAX.to_le_bytes());
        body.extend(name.to_le_bytes());
        chunk(RES_XML_END_ELEMENT_TYPE, &body)
    }
    fn component_fixture(
        target_sdk: u32,
        with_filter: bool,
        exported: Option<bool>,
        omit_exported_namespace: bool,
        omit_resource_map: bool,
        component_enabled: Option<bool>,
    ) -> Vec<u8> {
        let mut strings = [
            "manifest",
            "uses-sdk",
            "targetSdkVersion",
            "application",
            "activity",
            "name",
            "exported",
            "intent-filter",
            "action",
            "android.intent.action.VIEW",
            "category",
            "android.intent.category.DEFAULT",
            "data",
            "scheme",
            "https",
            ANDROID_NS,
            "com.example.Main",
            "enabled",
        ];
        if omit_exported_namespace && !omit_resource_map {
            strings[5] = "";
            strings[6] = "";
        }
        let mut body = pool_chunk(&strings);
        let mut resource_ids = vec![0u32; strings.len()];
        resource_ids[2] = 0x01010270; // android:targetSdkVersion
        resource_ids[5] = 0x01010003; // android:name
        resource_ids[6] = 0x01010010; // android:exported
        resource_ids[17] = 0x0101000e; // android:enabled
        let mut resource_map_body = Vec::new();
        for resource_id in resource_ids {
            resource_map_body.extend(resource_id.to_le_bytes());
        }
        if !omit_resource_map {
            body.extend(chunk(RES_XML_RESOURCE_MAP_TYPE, &resource_map_body));
        }
        body.extend(start_element(0, &[]));
        body.extend(start_element(1, &[(15, 2, u32::MAX, 0x10, target_sdk)]));
        body.extend(end_element(1));
        body.extend(start_element(3, &[]));
        let mut activity_attrs = vec![(15, 5, 16, 0x03, 16)];
        if let Some(value) = exported {
            activity_attrs.push((
                if omit_exported_namespace {
                    u32::MAX
                } else {
                    15
                },
                6,
                u32::MAX,
                0x12,
                u32::from(value),
            ));
        }
        if let Some(value) = component_enabled {
            activity_attrs.push((15, 17, u32::MAX, 0x12, u32::from(value)));
        }
        body.extend(start_element(4, &activity_attrs));
        if with_filter {
            body.extend(start_element(7, &[]));
            body.extend(start_element(8, &[(15, 5, 9, 0x03, 9)]));
            body.extend(end_element(8));
            body.extend(start_element(10, &[(15, 5, 11, 0x03, 11)]));
            body.extend(end_element(10));
            body.extend(start_element(12, &[(15, 13, 14, 0x03, 14)]));
            body.extend(end_element(12));
            body.extend(end_element(7));
        }
        body.extend(end_element(4));
        body.extend(end_element(3));
        body.extend(end_element(0));
        let mut output = chunk(RES_XML_TYPE, &body);
        let size = output.len() as u32;
        output[4..8].copy_from_slice(&size.to_le_bytes());
        output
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
    fn resolves_intent_filters_and_target_sdk_31_exported_requirement() {
        let result =
            decode_android_axml_manifest(&component_fixture(34, true, None, false, false, None));
        assert!(result.valid_axml, "{:?}", result.errors);
        assert_eq!(result.component_exposure.len(), 1);
        let component = &result.component_exposure[0];
        assert_eq!(component.intent_filter_count, 1);
        assert_eq!(component.actions, vec!["android.intent.action.VIEW"]);
        assert_eq!(
            component.categories,
            vec!["android.intent.category.DEFAULT"]
        );
        assert_eq!(
            component.data_constraints[0].get("scheme"),
            Some(&"https".to_string())
        );
        assert_eq!(component.effective_exported, None);
        assert_eq!(
            component.exposure_classification,
            "missing_exported_target_sdk_31_install_error"
        );
    }

    #[test]
    fn infers_pre_31_intent_filter_export_and_honors_explicit_false() {
        let inferred =
            decode_android_axml_manifest(&component_fixture(30, true, None, false, false, None));
        assert!(inferred.valid_axml, "{:?}", inferred.errors);
        assert_eq!(
            inferred.component_exposure[0].effective_exported,
            Some(true)
        );
        assert_eq!(
            inferred.component_exposure[0].exposure_classification,
            "inferred_exported_unprotected"
        );

        let explicit = decode_android_axml_manifest(&component_fixture(
            34,
            true,
            Some(false),
            false,
            false,
            None,
        ));
        assert!(explicit.valid_axml, "{:?}", explicit.errors);
        assert_eq!(
            explicit.component_exposure[0].effective_exported,
            Some(false)
        );
        assert_eq!(
            explicit.component_exposure[0].exposure_classification,
            "not_exported"
        );
    }

    #[test]
    fn resolves_android_attribute_namespace_from_resource_map() {
        let result = decode_android_axml_manifest(&component_fixture(
            34,
            true,
            Some(false),
            true,
            false,
            None,
        ));
        assert!(result.valid_axml, "{:?}", result.errors);
        assert_eq!(result.component_exposure[0].exported, Some(false));
        assert_eq!(result.component_exposure[0].effective_exported, Some(false));
        assert_eq!(
            result.component_exposure[0].exposure_classification,
            "not_exported"
        );
    }

    #[test]
    fn recognizes_android_attribute_names_without_namespace_or_resource_map() {
        let result = decode_android_axml_manifest(&component_fixture(
            34,
            true,
            Some(false),
            true,
            true,
            None,
        ));
        assert!(result.valid_axml, "{:?}", result.errors);
        assert_eq!(result.component_exposure[0].exported, Some(false));
        assert_eq!(result.component_exposure[0].effective_exported, Some(false));
        assert_eq!(
            result.component_exposure[0].exposure_classification,
            "not_exported"
        );
    }

    #[test]
    fn disabled_exported_component_is_not_reported_as_active_surface() {
        let result = decode_android_axml_manifest(&component_fixture(
            34,
            true,
            Some(true),
            false,
            false,
            Some(false),
        ));
        assert!(result.valid_axml, "{:?}", result.errors);
        let component = &result.component_exposure[0];
        assert_eq!(component.effective_exported, Some(true));
        assert_eq!(component.effective_enabled, Some(false));
        assert_eq!(
            component.exposure_classification,
            "disabled_exported_unprotected"
        );
    }

    #[test]
    fn component_without_intent_filter_is_not_exported_by_default() {
        let result =
            decode_android_axml_manifest(&component_fixture(34, false, None, false, false, None));
        assert!(result.valid_axml, "{:?}", result.errors);
        assert_eq!(result.component_exposure[0].effective_exported, Some(false));
        assert_eq!(
            result.component_exposure[0].exposure_classification,
            "inferred_not_exported"
        );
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
    fn captures_cdata_text_and_parent_relationships() {
        let mut body = pool_chunk(&["root", "domain", "example.org"]);
        body.extend(start_element(0, &[]));
        body.extend(start_element(1, &[]));
        let mut cdata = Vec::new();
        cdata.extend(1u32.to_le_bytes());
        cdata.extend(u32::MAX.to_le_bytes());
        cdata.extend(2u32.to_le_bytes());
        cdata.extend(8u16.to_le_bytes());
        cdata.extend([0u8, 3u8]);
        cdata.extend(2u32.to_le_bytes());
        body.extend(chunk(RES_XML_CDATA_TYPE, &cdata));
        body.extend(end_element(1));
        body.extend(end_element(0));
        let mut document = chunk(RES_XML_TYPE, &body);
        let size = document.len() as u32;
        document[4..8].copy_from_slice(&size.to_le_bytes());

        let decoded = decode_android_axml_manifest(&document);
        assert!(decoded.valid_axml, "{:?}", decoded.errors);
        let domain = decoded
            .elements
            .iter()
            .find(|element| element.name == "domain")
            .unwrap();
        assert_eq!(domain.parent, Some(0));
        assert_eq!(domain.text.as_deref(), Some("example.org"));
    }

    #[test]
    fn decodes_android_cesu8_surrogate_pairs() {
        let decoded = decode_android_utf8(b"hi\xed\xa0\xbd\xed\xb8\x80").unwrap();
        assert_eq!(decoded, "hi😀");
        assert_eq!(decoded.encode_utf16().count(), 4);
    }

    #[test]
    fn decodes_extended_utf8_and_utf16_string_lengths() {
        let utf8 = [0x80, 0x80];
        let mut p8 = 0;
        assert_eq!(utf8_len(&utf8, &mut p8), Some(128));
        assert_eq!(p8, 2);

        let utf16 = [0x00, 0x80, 0x00, 0x80];
        let mut p16 = 0;
        assert_eq!(utf16_len(&utf16, &mut p16), Some(32768));
        assert_eq!(p16, 4);
    }

    #[test]
    fn rejects_truncated_and_bad_chunk() {
        assert!(!decode_android_axml_manifest(&[3, 0, 8, 0]).valid_axml);
        let mut d = fixture();
        d[4..8].copy_from_slice(&999999u32.to_le_bytes());
        assert!(!decode_android_axml_manifest(&d).valid_axml);
    }
}
