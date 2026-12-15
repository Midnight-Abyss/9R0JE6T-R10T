//! Morrow — Full-Fledged Standalone 16-Category Native Rust CLI (`main.rs`)
//! Subcommands:
//!   morrow-rs all <binary_path>
//!   morrow-rs triage <binary_path>
//!   morrow-rs decompile <binary_path>
//!   morrow-rs visor <binary_path>
//!   morrow-rs bytecode <binary_path>
//!   morrow-rs firmware <binary_path>
//!   morrow-rs pcap <pcap_path>
//!   morrow-rs checksec <binary_path>
//!   morrow-rs memory <dump_or_pe_path>
//!   morrow-rs imhex <binary_path> [pattern]
//!   morrow-rs diff <primary_path> <secondary_path>

use std::env;
use std::fs;
use std::io::Read;
use std::process;
use std::time::Instant;

use reverse_forge_core::android_dex::analyze_dex;
use reverse_forge_core::bytecode_jvm_dex_clr_wasm::analyze_managed_bytecode;
use reverse_forge_core::checksec_cfi_audit::audit_binary_checksec_and_cfi;
use reverse_forge_core::deobfuscation_floss_mba::deobfuscate_strings_and_crypto;
use reverse_forge_core::deobfuscators_advanced_open_source::{
    inspect_and_locate_upx_oep, scan_function_boundaries_rizin,
};
use reverse_forge_core::diff_diaphora::diff_binaries_diaphora;
use reverse_forge_core::disasm::lift_bytes_to_pcode_blocks;
use reverse_forge_core::elf_macho_deep::{audit_elf_deep, audit_macho_deep};
use reverse_forge_core::firmware_binwalk::scan_firmware_image;
use reverse_forge_core::imhex_patcher::evaluate_imhex_pattern;
use reverse_forge_core::memory_volatility_pesieve::analyze_memory_and_unmap_pe;
use reverse_forge_core::network_pcap_netzob::dissect_pcap_and_infer_protocol;
use reverse_forge_core::parsers::parse_binary_zero_copy;
use reverse_forge_core::pcode_ssa::GhidraPcodeDecompiler;
use reverse_forge_core::pipeline_sarif_sbom_rfdb::run_12_stage_pipeline_rust;
use reverse_forge_core::scanner::{compute_flirt_crc16, fnv1a_64, scan_builtin_signatures};
use reverse_forge_core::symbols_rtti_golang_rust_pdb::analyze_symbols_rtti_pdb_syscalls;
use reverse_forge_core::taint_vsa_vuln_scanner::RustTaintVsaVulnEngine;
use reverse_forge_core::visor::RustMicroVisor;
use reverse_forge_core::yara_sigma_bridge_containers::synthesize_yara_sigma_and_layer2_bridge;

fn zip_entry_name_count(data: &[u8], target: &str) -> Result<usize, String> {
    const EOCD: u32 = 0x0605_4b50;
    const CENTRAL: u32 = 0x0201_4b50;
    if data.len() < 22 {
        return Err("zip_eocd_missing".into());
    }
    let tail_start = data.len().saturating_sub(22 + 65_535);
    let mut eocd = None;
    for pos in (tail_start..=data.len() - 22).rev() {
        let signature = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        if signature != EOCD {
            continue;
        }
        let comment_len = u16::from_le_bytes(data[pos + 20..pos + 22].try_into().unwrap()) as usize;
        if pos.checked_add(22 + comment_len) == Some(data.len()) {
            eocd = Some(pos);
            break;
        }
    }
    let eocd = eocd.ok_or("zip_eocd_not_found_or_invalid")?;
    let disk = u16::from_le_bytes(data[eocd + 4..eocd + 6].try_into().unwrap());
    let central_disk = u16::from_le_bytes(data[eocd + 6..eocd + 8].try_into().unwrap());
    let disk_entries = u16::from_le_bytes(data[eocd + 8..eocd + 10].try_into().unwrap());
    let total_entries = u16::from_le_bytes(data[eocd + 10..eocd + 12].try_into().unwrap()) as usize;
    let central_size = u32::from_le_bytes(data[eocd + 12..eocd + 16].try_into().unwrap());
    let central_offset = u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into().unwrap());
    if disk != 0 || central_disk != 0 || disk_entries as usize != total_entries {
        return Err("multi_disk_zip_not_supported".into());
    }
    if total_entries == u16::MAX as usize || central_size == u32::MAX || central_offset == u32::MAX
    {
        return Err("zip64_duplicate_name_scan_not_supported".into());
    }
    if total_entries > 65_536 {
        return Err("zip_entry_count_limit".into());
    }
    let mut cursor = central_offset as usize;
    let central_end = cursor
        .checked_add(central_size as usize)
        .ok_or("zip_central_directory_overflow")?;
    if central_end > eocd || central_end > data.len() {
        return Err("zip_central_directory_out_of_bounds".into());
    }
    let target = target.as_bytes();
    let mut matches = 0usize;
    for _ in 0..total_entries {
        if cursor
            .checked_add(46)
            .filter(|end| *end <= central_end)
            .is_none()
        {
            return Err("zip_central_entry_truncated".into());
        }
        let signature = u32::from_le_bytes(data[cursor..cursor + 4].try_into().unwrap());
        if signature != CENTRAL {
            return Err("zip_central_entry_signature_invalid".into());
        }
        let name_len =
            u16::from_le_bytes(data[cursor + 28..cursor + 30].try_into().unwrap()) as usize;
        let extra_len =
            u16::from_le_bytes(data[cursor + 30..cursor + 32].try_into().unwrap()) as usize;
        let comment_len =
            u16::from_le_bytes(data[cursor + 32..cursor + 34].try_into().unwrap()) as usize;
        let name_start = cursor + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or("zip_name_length_overflow")?;
        let record_end = name_end
            .checked_add(extra_len)
            .and_then(|x| x.checked_add(comment_len))
            .ok_or("zip_central_record_overflow")?;
        if record_end > central_end {
            return Err("zip_central_record_out_of_bounds".into());
        }
        if &data[name_start..name_end] == target {
            matches += 1;
        }
        cursor = record_end;
    }
    Ok(matches)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("MORROW // Native Analysis Suite (v0.0.1)");
        eprintln!("Usage: {} <all|triage|decompile|visor|bytecode|firmware|pcap|checksec|memory|imhex|diff|axml-decode|arsc-decode|apk-security|dex-analyze> <target> [target2_or_pattern]", args[0]);
        process::exit(1);
    }

    let cmd = args[1].as_str();
    let path = &args[2];
    let t0 = Instant::now();

    let mut data = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[-] Failed to read '{}': {}", path, e);
            process::exit(1);
        }
    };

    if cmd == "diff" {
        if args.len() < 4 {
            eprintln!(
                "Usage: {} diff <primary_binary> <secondary_binary>",
                args[0]
            );
            process::exit(1);
        }
        let sec_data = fs::read(&args[3]).unwrap_or_default();
        let dres = diff_binaries_diaphora(&data, &sec_data, 0x401000);
        println!(
            "{{\"classification\": \"{}\", \"similarity\": {:.4}, \"spp_match\": {}, \"primary_fnv1a\": \"0x{:016x}\", \"secondary_fnv1a\": \"0x{:016x}\"}}",
            dres.classification, dres.overall_similarity_score, dres.spp_prime_product_match, dres.primary_fnv1a, dres.secondary_fnv1a
        );
        return;
    }

    let summary = parse_binary_zero_copy(&data);
    let hits = scan_builtin_signatures(&data);
    let crc16 = compute_flirt_crc16(&data[..data.len().min(64)]);
    let fnv = fnv1a_64(&data);
    let cfi = audit_binary_checksec_and_cfi(&data);
    let fw = scan_firmware_image(&data);
    let bc = analyze_managed_bytecode(&data);

    match cmd {
        "dex-analyze" => {
            let dex = analyze_dex(&data);
            println!(
                "{}",
                serde_json::json!({
                    "format": "DEX",
                    "valid": dex.valid,
                    "version": dex.version,
                    "file_size": dex.file_size,
                    "strings": dex.string_count,
                    "types": dex.type_count,
                    "methods": dex.method_count,
                    "classes": dex.class_count,
                    "defined_methods": dex.defined_methods,
                    "code_items": dex.code_items,
                    "decoded_instructions": dex.decoded_instructions,
                    "basic_blocks": dex.basic_blocks,
                    "cfg_edges": dex.cfg_edges,
                    "switch_targets": dex.switch_targets,
                    "exception_edges": dex.exception_edges,
                    "invoke_references": dex.invoke_references,
                    "register_definitions": dex.register_definitions,
                    "register_uses": dex.register_uses,
                    "resolved_register_uses": dex.resolved_register_uses,
                    "register_flow_mode": "lexical_linear_not_ssa",
                    "invoked_methods": dex.invoked_methods,
                    "security_api_calls": dex.security_api_calls,
                    "method_samples": dex.methods,
                    "errors": dex.errors
                })
            );
            if !dex.valid {
                process::exit(2);
            }
            return;
        }
        "arsc-decode" => {
            let arsc_data = if data.starts_with(b"PK\x03\x04") {
                let cursor = std::io::Cursor::new(&data);
                let mut archive = match zip::ZipArchive::new(cursor) {
                    Ok(value) => value,
                    Err(error) => {
                        eprintln!("[-] Invalid APK/ZIP container: {error}");
                        process::exit(2);
                    }
                };
                let mut file = match archive.by_name("resources.arsc") {
                    Ok(value) => value,
                    Err(error) => {
                        eprintln!("[-] resources.arsc unavailable: {error}");
                        process::exit(2);
                    }
                };
                const MAX_ARSC_BYTES: u64 = 64 * 1024 * 1024;
                if file.size() > MAX_ARSC_BYTES {
                    eprintln!("[-] resources.arsc exceeds 64 MiB safety limit");
                    process::exit(2);
                }
                let mut out = Vec::with_capacity(file.size() as usize);
                if let Err(error) = file.read_to_end(&mut out) {
                    eprintln!("[-] Failed to extract resources.arsc: {error}");
                    process::exit(2);
                }
                out
            } else {
                data
            };
            let rep = reverse_forge_core::android_resource_table::parse_android_resource_table(
                &arsc_data,
            );
            let xml_resources = rep.entries.values().filter(|entry| entry.type_name.as_deref() == Some("xml"))
                .map(|entry| serde_json::json!({
                    "resource_id": format!("0x{:08x}", entry.resource_id),
                    "name": entry.key_name,
                    "value": match &entry.value {
                        reverse_forge_core::android_resource_table::ResourceValue::String(v) => serde_json::json!(v),
                        reverse_forge_core::android_resource_table::ResourceValue::Reference(v) => serde_json::json!({"reference": format!("0x{:08x}",v)}),
                        _ => serde_json::json!(null)
                    }
                })).collect::<Vec<_>>();
            println!(
                "{}",
                serde_json::json!({
                    "valid": rep.valid, "declared_size": rep.declared_size,
                    "package_count": rep.package_count, "global_string_count": rep.global_string_count,
                    "resource_entry_count": rep.entries.len(), "xml_resources": xml_resources,
                    "skipped_non_default_configs": rep.skipped_non_default_configs,
                    "skipped_complex_entries": rep.skipped_complex_entries, "errors": rep.errors
                })
            );
        }
        "apk-security" => {
            let cursor = std::io::Cursor::new(&data);
            let mut archive = match zip::ZipArchive::new(cursor) {
                Ok(value) => value,
                Err(error) => {
                    eprintln!("[-] Invalid APK/ZIP container: {error}");
                    process::exit(2);
                }
            };
            if archive.len() > 65_536 {
                eprintln!("[-] APK ZIP entry count exceeds 65,536 safety limit");
                process::exit(2);
            }
            let mut read_entry = |name: &str, limit: u64| -> Result<Vec<u8>, String> {
                let matches = zip_entry_name_count(&data, name)?;
                if matches != 1 {
                    return Err(format!(
                        "{name}: expected exactly one archive entry, found {matches}"
                    ));
                }
                let mut file = archive.by_name(name).map_err(|e| format!("{name}: {e}"))?;
                if file.size() > limit {
                    return Err(format!("{name} exceeds size limit"));
                }
                let mut out = Vec::with_capacity(file.size() as usize);
                file.read_to_end(&mut out)
                    .map_err(|e| format!("{name}: {e}"))?;
                Ok(out)
            };
            let manifest_bytes = match read_entry("AndroidManifest.xml", 16 * 1024 * 1024) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[-] {e}");
                    process::exit(2);
                }
            };
            let arsc_bytes = match read_entry("resources.arsc", 64 * 1024 * 1024) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[-] {e}");
                    process::exit(2);
                }
            };
            let manifest = reverse_forge_core::open_source_apktool_androguard_axml::decode_android_axml_manifest(&manifest_bytes);
            let resources =
                reverse_forge_core::android_resource_table::parse_android_resource_table(
                    &arsc_bytes,
                );
            let mut resolved = Vec::new();
            let resource_attributes = [
                ("networkSecurityConfig", "network_security_config"),
                ("fullBackupContent", "full_backup_content"),
                ("dataExtractionRules", "data_extraction_rules"),
                ("localeConfig", "locale_config"),
            ];
            for (attribute, label) in resource_attributes {
                let Some(raw) = manifest.application_attributes.get(attribute) else {
                    continue;
                };
                let Some(hex) = raw.strip_prefix("@0x") else {
                    resolved.push(serde_json::json!({"attribute":attribute,"label":label,"raw":raw,"status":"not_a_resource_id"}));
                    continue;
                };
                let Ok(id) = u32::from_str_radix(hex, 16) else {
                    resolved.push(serde_json::json!({"attribute":attribute,"label":label,"raw":raw,"status":"invalid_resource_id"}));
                    continue;
                };
                let Some(entry) = resources.entries.get(&id) else {
                    resolved.push(serde_json::json!({"attribute":attribute,"label":label,"resource_id":raw,"status":"unresolved_resource_id"}));
                    continue;
                };
                let reverse_forge_core::android_resource_table::ResourceValue::String(path) =
                    &entry.value
                else {
                    resolved.push(serde_json::json!({"attribute":attribute,"label":label,"resource_id":raw,"status":"non_string_resource_value"}));
                    continue;
                };
                if path.starts_with('/') || path.contains("..") || path.contains('\\') {
                    resolved.push(serde_json::json!({"attribute":attribute,"label":label,"resource_id":raw,"path":path,"status":"unsafe_archive_path_rejected"}));
                    continue;
                }
                let xml_bytes = match read_entry(path, 8 * 1024 * 1024) {
                    Ok(v) => v,
                    Err(e) => {
                        resolved.push(serde_json::json!({"attribute":attribute,"label":label,"resource_id":raw,"path":path,"status":"resource_file_unavailable","error":e}));
                        continue;
                    }
                };
                let xml = reverse_forge_core::open_source_apktool_androguard_axml::decode_android_axml_manifest(&xml_bytes);
                let attr_value = |element: &reverse_forge_core::open_source_apktool_androguard_axml::AxmlElement, name: &str| {
                    element.attributes.iter().find(|a| a.name == name).map(|a| a.value.clone())
                };
                let policy_summary = if label == "network_security_config" {
                    let base = xml.elements.iter().enumerate().find(|(_, e)| e.name == "base-config").map(|(base_index, e)| {
                        let mut trust_sources = Vec::new();
                        for (trust_index, trust) in xml.elements.iter().enumerate() {
                            if trust.name == "trust-anchors" && trust.parent == Some(base_index) {
                                for cert in &xml.elements {
                                    if cert.name == "certificates" && cert.parent == Some(trust_index) {
                                        if let Some(src) = attr_value(cert, "src") { trust_sources.push(src); }
                                    }
                                }
                            }
                        }
                        let certificate_transparency = xml.elements.iter()
                            .filter(|child| child.name == "certificateTransparency" && child.parent == Some(base_index))
                            .filter_map(|child| attr_value(child, "enabled"))
                            .collect::<Vec<_>>();
                        serde_json::json!({
                            "cleartext_traffic_permitted":attr_value(e,"cleartextTrafficPermitted"),
                            "trust_anchor_sources":trust_sources,
                            "certificate_transparency":certificate_transparency
                        })
                    });
                    let mut domain_configs = Vec::new();
                    for (index, element) in xml
                        .elements
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| e.name == "domain-config")
                    {
                        let domains = xml
                            .elements
                            .iter()
                            .filter(|child| child.name == "domain" && child.parent == Some(index))
                            .map(|child| {
                                serde_json::json!({
                                    "domain":child.text,
                                    "include_subdomains":attr_value(child,"includeSubdomains")
                                })
                            })
                            .collect::<Vec<_>>();
                        let certificate_transparency = xml
                            .elements
                            .iter()
                            .filter(|child| {
                                child.name == "certificateTransparency"
                                    && child.parent == Some(index)
                            })
                            .filter_map(|child| attr_value(child, "enabled"))
                            .collect::<Vec<_>>();
                        domain_configs.push(serde_json::json!({
                            "cleartext_traffic_permitted":attr_value(element,"cleartextTrafficPermitted"),
                            "domains":domains,
                            "certificate_transparency":certificate_transparency
                        }));
                    }
                    serde_json::json!({"base_config":base,"domain_configs":domain_configs})
                } else if label == "full_backup_content" || label == "data_extraction_rules" {
                    let mut sections = Vec::new();
                    for (index, element) in
                        xml.elements.iter().enumerate().filter(|(_, e)| {
                            e.name == "cloud-backup" || e.name == "device-transfer"
                        })
                    {
                        let rules = xml
                            .elements
                            .iter()
                            .filter(|child| {
                                child.parent == Some(index)
                                    && (child.name == "include" || child.name == "exclude")
                            })
                            .map(|child| {
                                serde_json::json!({
                                    "rule":child.name,
                                    "domain":attr_value(child,"domain"),
                                    "path":attr_value(child,"path")
                                })
                            })
                            .collect::<Vec<_>>();
                        sections.push(serde_json::json!({
                            "section":element.name,
                            "disable_if_no_encryption_capabilities":attr_value(element,"disableIfNoEncryptionCapabilities"),
                            "rules":rules
                        }));
                    }
                    let root_rules = if label == "full_backup_content" {
                        xml.elements.iter().filter(|child| child.parent == Some(0) && (child.name == "include" || child.name == "exclude"))
                            .map(|child| serde_json::json!({
                                "rule":child.name,"domain":attr_value(child,"domain"),"path":attr_value(child,"path")
                            })).collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    };
                    serde_json::json!({"sections":sections,"root_rules":root_rules})
                } else {
                    serde_json::Value::Null
                };
                let elements = xml.elements.iter().map(|element| serde_json::json!({
                    "name":element.name,
                    "namespace":element.namespace,
                    "attributes":element.attributes.iter().map(|a| serde_json::json!({
                        "name":a.name,"namespace":a.namespace,"value":a.value,"raw_value":a.raw_value
                    })).collect::<Vec<_>>(),
                    "parent":element.parent,"text":element.text,
                    "component_ancestor":element.component_ancestor,
                    "in_intent_filter":element.in_intent_filter
                })).collect::<Vec<_>>();
                resolved.push(serde_json::json!({
                    "attribute":attribute,"label":label,"resource_id":raw,
                    "resource_name":entry.key_name,"path":path,"status":if xml.valid_axml {"decoded"} else {"invalid_binary_xml"},
                    "valid_axml":xml.valid_axml,"elements":elements,"policy_summary":policy_summary,"errors":xml.errors
                }));
            }
            let mut dex_reports = Vec::new();
            let mut dex_total_bytes = 0u64;
            for index in 1..=16 {
                let dex_name = if index == 1 {
                    "classes.dex".to_string()
                } else {
                    format!("classes{index}.dex")
                };
                let dex_bytes = match read_entry(&dex_name, 64 * 1024 * 1024) {
                    Ok(bytes) => bytes,
                    Err(error) if error.contains("expected exactly one archive entry, found 0") => {
                        break
                    }
                    Err(error) => {
                        dex_reports.push(
                            serde_json::json!({"entry":dex_name,"valid":false,"error":error}),
                        );
                        break;
                    }
                };
                dex_total_bytes = dex_total_bytes.saturating_add(dex_bytes.len() as u64);
                if dex_total_bytes > 128 * 1024 * 1024 {
                    dex_reports.push(serde_json::json!({"entry":dex_name,"valid":false,"error":"aggregate_dex_size_limit"}));
                    break;
                }
                let dex = reverse_forge_core::android_dex::analyze_dex(&dex_bytes);
                dex_reports.push(serde_json::json!({
                    "entry":dex_name,"valid":dex.valid,"version":dex.version,
                    "file_size":dex.file_size,"string_count":dex.string_count,
                    "type_count":dex.type_count,"method_count":dex.method_count,
                    "class_count":dex.class_count,"defined_methods":dex.defined_methods,
                    "code_items":dex.code_items,"decoded_instructions":dex.decoded_instructions,
                    "basic_blocks":dex.basic_blocks,"cfg_edges":dex.cfg_edges,
                    "switch_targets":dex.switch_targets,"exception_edges":dex.exception_edges,
                    "invoke_references":dex.invoke_references,"register_definitions":dex.register_definitions,
                    "register_uses":dex.register_uses,"resolved_register_uses":dex.resolved_register_uses,"register_flow_mode":"lexical_linear_not_ssa",
                    "invoked_methods":dex.invoked_methods,
                    "security_api_calls":dex.security_api_calls,"method_samples":dex.methods,"errors":dex.errors
                }));
            }
            println!(
                "{}",
                serde_json::json!({
                    "manifest_valid":manifest.valid_axml,"manifest_errors":manifest.errors,
                    "package_permissions":manifest.permissions,"component_count":manifest.component_exposure.len(),
                    "min_sdk":manifest.min_sdk,"target_sdk":manifest.target_sdk,
                    "application_attributes":manifest.application_attributes,
                    "resource_table_valid":resources.valid,"resource_entry_count":resources.entries.len(),
                    "resource_table_errors":resources.errors,
                    "skipped_non_default_configs":resources.skipped_non_default_configs,
                    "skipped_complex_entries":resources.skipped_complex_entries,
                    "resolved_resource_xml":resolved,
                    "dex_analysis":dex_reports
                })
            );
        }
        "axml-decode" => {
            let manifest_data = if data.starts_with(b"PK\x03\x04") {
                let cursor = std::io::Cursor::new(&data);
                let mut archive = match zip::ZipArchive::new(cursor) {
                    Ok(value) => value,
                    Err(error) => {
                        eprintln!("[-] Invalid APK/ZIP container: {error}");
                        process::exit(2);
                    }
                };
                if archive.len() > 65_536 {
                    eprintln!("[-] APK ZIP entry count exceeds 65,536 safety limit");
                    process::exit(2);
                }
                let manifest_matches = archive
                    .file_names()
                    .filter(|name| *name == "AndroidManifest.xml")
                    .count();
                if manifest_matches != 1 {
                    eprintln!(
                        "[-] Expected exactly one AndroidManifest.xml; found {manifest_matches}"
                    );
                    process::exit(2);
                }
                let mut manifest = match archive.by_name("AndroidManifest.xml") {
                    Ok(value) => value,
                    Err(error) => {
                        eprintln!("[-] AndroidManifest.xml not found: {error}");
                        process::exit(2);
                    }
                };
                const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
                if manifest.size() > MAX_MANIFEST_BYTES {
                    eprintln!("[-] AndroidManifest.xml exceeds 16 MiB safety limit");
                    process::exit(2);
                }
                let mut extracted = Vec::with_capacity(manifest.size() as usize);
                if let Err(error) = manifest.read_to_end(&mut extracted) {
                    eprintln!("[-] Failed to extract AndroidManifest.xml: {error}");
                    process::exit(2);
                }
                extracted
            } else {
                data
            };
            let rep = reverse_forge_core::open_source_apktool_androguard_axml::decode_android_axml_manifest(&manifest_data);
            let output = serde_json::json!({
                "valid_axml": rep.valid_axml,
                "total_size": rep.total_size,
                "string_count": rep.string_pool.len(),
                "permissions": rep.permissions,
                "components": rep.components,
                "component_exposure": rep.component_exposure.iter().map(|component| serde_json::json!({
                    "component_type": component.component_type,
                    "name": component.name,
                    "attributes": component.attributes.iter().map(|attribute| serde_json::json!({
                        "name": attribute.name,
                        "namespace": attribute.namespace,
                        "value": attribute.value,
                        "resource_id": attribute.resource_id
                    })).collect::<Vec<_>>(),
                    "exported": component.exported,
                    "effective_exported": component.effective_exported,
                    "enabled": component.enabled,
                    "effective_enabled": component.effective_enabled,
                    "intent_filter_count": component.intent_filter_count,
                    "actions": component.actions,
                    "categories": component.categories,
                    "data_constraints": component.data_constraints,
                    "permission": component.permission,
                    "authorities": component.authorities,
                    "target_activity": component.target_activity,
                    "read_permission": component.read_permission,
                    "write_permission": component.write_permission,
                    "grant_uri_permissions": component.grant_uri_permissions,
                    "exposure_classification": component.exposure_classification
                })).collect::<Vec<_>>(),
                "elements": rep.elements.len(),
                "min_sdk": rep.min_sdk,
                "target_sdk": rep.target_sdk,
                "allow_backup": rep.allow_backup,
                "uses_cleartext_traffic": rep.uses_cleartext_traffic,
                "network_security_config": rep.network_security_config,
                "application_attributes": rep.application_attributes,
                "errors": rep.errors
            });
            println!("{}", output);
        }
        "all" | "triage" => {
            let code_slice = &data[..data.len().min(512)];
            let blocks = lift_bytes_to_pcode_blocks(code_slice, summary.entry_point_va);
            let pcode_res = GhidraPcodeDecompiler::emit_structured_c(
                &blocks,
                "entry_main",
                summary.entry_point_va,
            );
            let mut visor = RustMicroVisor::new(summary.entry_point_va);
            let vres = visor.execute(summary.entry_point_va, code_slice, 128);
            let elapsed_us = t0.elapsed().as_micros();

            println!("{{");
            println!("  \"engine\": \"morrow-rs (16-Category Standalone Native Rust Suite)\",");
            println!("  \"version\": \"0.0.1\",");
            println!("  \"elapsed_microseconds\": {},", elapsed_us);
            println!("  \"format\": \"{}\",", summary.format);
            println!("  \"architecture\": \"{}\",", summary.architecture);
            println!("  \"size_bytes\": {},", summary.size_bytes);
            println!("  \"entropy\": {:.4},", summary.entropy);
            println!("  \"entry_point_va\": \"0x{:x}\",", summary.entry_point_va);
            println!("  \"flirt_crc16_head\": \"0x{:04x}\",", crc16);
            println!("  \"fnv1a_64\": \"0x{:016x}\",", fnv);
            println!("  \"checksec_cfi\": {{ \"aslr\": {}, \"dep_nx\": {}, \"cfg\": {}, \"canary\": {}, \"cet_endbr_count\": {}, \"score\": {} }},",
                cfi.aslr_or_pie, cfi.dep_nx, cfi.control_flow_guard, cfi.stack_canary_present, cfi.intel_cet_endbr_count, cfi.hardening_score);
            println!("  \"bytecode_runtime\": \"{}\",", bc.runtime);
            println!(
                "  \"firmware_partitions_carved\": {},",
                fw.carved_partitions.len()
            );
            println!("  \"visor_execution\": {{ \"steps\": {}, \"auto_paged_faults\": {}, \"final_rax\": \"0x{:x}\" }},",
                vres.steps_executed, vres.auto_paged_faults, vres.final_rax);
            println!("  \"pcode_ops_lifted\": {},", pcode_res.total_pcode_ops);
            println!("  \"signature_hits_count\": {}", hits.len());
            println!("}}");
        }
        "decompile" => {
            let code_slice = &data[..data.len().min(512)];
            let blocks = lift_bytes_to_pcode_blocks(code_slice, summary.entry_point_va);
            let res = GhidraPcodeDecompiler::emit_structured_c(
                &blocks,
                "entry_main",
                summary.entry_point_va,
            );
            println!("{}", res.c_source);
        }
        "visor" => {
            let code_slice = &data[..data.len().min(512)];
            let mut visor = RustMicroVisor::new(summary.entry_point_va);
            let vres = visor.execute(summary.entry_point_va, code_slice, 128);
            println!(
                "{{\"steps\": {}, \"auto_paged_faults\": {}, \"final_rax\": \"0x{:x}\", \"halt_reason\": \"{}\"}}",
                vres.steps_executed, vres.auto_paged_faults, vres.final_rax, vres.halt_reason
            );
        }
        "bytecode" => {
            println!(
                "{{\"runtime\": \"{}\", \"version\": \"{}\", \"strings_count\": {}, \"tables_count\": {}}}",
                bc.runtime, bc.version_info, bc.constant_pool_or_strings.len(), bc.metadata_tables.len()
            );
            println!("{}", bc.decompiled_source);
        }
        "firmware" => {
            println!(
                "{{\"is_cortex_m\": {}, \"inferred_base\": \"0x{:x}\", \"partitions_count\": {}}}",
                fw.is_cortex_m_vector_table,
                fw.inferred_base_address,
                fw.carved_partitions.len()
            );
        }
        "pcap" => {
            let net = dissect_pcap_and_infer_protocol(&data);
            println!(
                "{{\"valid_pcap\": {}, \"packets\": {}, \"grammar\": {:?}}}",
                net.is_valid_pcap, net.total_packets, net.inferred_protocol_grammar
            );
        }
        "checksec" => {
            println!(
                "{{\"aslr\": {}, \"dep_nx\": {}, \"cfg\": {}, \"canary\": {}, \"cet_endbr\": {}, \"score\": {}}}",
                cfi.aslr_or_pie, cfi.dep_nx, cfi.control_flow_guard, cfi.stack_canary_present, cfi.intel_cet_endbr_count, cfi.hardening_score
            );
        }
        "memory" => {
            let mrep = analyze_memory_and_unmap_pe(&mut data);
            println!(
                "{{\"dump_type\": \"{}\", \"streams\": {}, \"hollowing_detected\": {}, \"repaired_sections\": {}}}",
                mrep.dump_type, mrep.streams_count, mrep.hollowing_or_tampering_detected, mrep.unmapped_sections_repaired
            );
        }
        "imhex" => {
            let pat = if args.len() >= 4 {
                args[3].as_str()
            } else {
                "struct Header { u16 magic; u16 cblp; u32 reserved; };"
            };
            let fields = evaluate_imhex_pattern(&data, 0, pat);
            for f in fields {
                println!(
                    "0x{:04x}: {} {} = {}",
                    f.offset, f.field_type, f.field_name, f.formatted_value
                );
            }
        }
        "deobfuscate" => {
            let deob = deobfuscate_strings_and_crypto(&data);
            println!(
                "{{\"stack_and_xor_strings\": {}, \"custom_b64_tables\": {}, \"rc4_ksa_hits\": {}}}",
                deob.stack_and_xor_strings.len(), deob.custom_base64_alphabets.len(), deob.rc4_ksa_offsets.len()
            );
        }
        "symbols" => {
            let syms = analyze_symbols_rtti_pdb_syscalls(&data, summary.image_base);
            println!(
                "{{\"cpp_rtti_classes\": {:?}, \"go_version\": {:?}, \"go_funcs\": {}, \"rust_symbols\": {:?}, \"syscalls\": {}}}",
                syms.cpp_rtti_classes, syms.go_version_family, syms.go_recovered_functions.len(), syms.demangled_rust_symbols, syms.direct_syscalls.len()
            );
        }
        "vuln-scan" => {
            let mut v_eng = RustTaintVsaVulnEngine::new();
            let v_rep = v_eng.audit_binary_and_insns(&data, &[], cfi.rwx_sections_count > 0);
            println!(
                "{{\"overall_risk\": \"{}\", \"critical\": {}, \"high\": {}, \"findings_count\": {}}}",
                v_rep.overall_risk, v_rep.critical_count, v_rep.high_count, v_rep.findings.len()
            );
        }
        "yara-bridge" => {
            let mut v_eng = RustTaintVsaVulnEngine::new();
            let v_rep = v_eng.audit_binary_and_insns(&data, &[], cfi.rwx_sections_count > 0);
            let bundle = synthesize_yara_sigma_and_layer2_bridge(
                &data,
                path,
                fnv,
                summary.entry_point_va,
                &v_rep.findings,
            );
            println!("{}", bundle.yara_rule);
        }
        "elf-deep" => {
            let erep = audit_elf_deep(&data);
            println!(
                "{{\"is_elf\": {}, \"type\": \"{}\", \"arch\": \"{}\", \"relro\": \"{}\", \"nx\": {}, \"pie\": {}, \"canary\": {}, \"needed_libs\": {:?}, \"eh_frame_funcs\": {}}}",
                erep.is_elf, erep.elf_type, erep.machine_arch, erep.relro_mode, erep.nx_enabled, erep.pie_enabled, erep.stack_canary, erep.shared_libraries_needed, erep.eh_frame_functions.len()
            );
        }
        "macho-deep" => {
            let mrep = audit_macho_deep(&data);
            println!(
                "{{\"is_macho\": {}, \"arch\": \"{}\", \"pie\": {}, \"canary\": {}, \"code_signed\": {}, \"dylibs\": {:?}, \"risks\": {:?}}}",
                mrep.is_macho, mrep.architecture, mrep.pie_enabled, mrep.stack_canary, mrep.code_signed, mrep.dylibs, mrep.entitlements_risks
            );
        }
        "pipeline-12" => {
            let prep = run_12_stage_pipeline_rust(&data, path);
            println!(
                "{{\"stages_completed\": {}, \"fnv1a_64\": \"{}\", \"sarif_len\": {}, \"sbom_len\": {}}}",
                prep.stages_completed, prep.fnv1a_64_hash, prep.sarif_v210_json.len(), prep.cyclonedx_v15_sbom_json.len()
            );
        }
        "upx-oep" => {
            let urep = inspect_and_locate_upx_oep(&data, summary.image_base);
            println!(
                "{{\"is_upx\": {}, \"method\": \"{}\", \"oep_va\": {:?}}}",
                urep.is_upx_packed, urep.compression_method, urep.recovered_oep_jmp_va
            );
        }
        "fcn-scan" => {
            let fcns = scan_function_boundaries_rizin(&data, summary.entry_point_va);
            println!("{{\"functions_discovered\": {}}}", fcns.len());
        }
        _ => {
            eprintln!("Unknown command '{}'.", cmd);
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod zip_safety_tests {
    use super::zip_entry_name_count;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;

    #[test]
    fn counts_duplicate_central_directory_names() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            writer
                .start_file("AndroidManifest.xml", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"manifest").unwrap();
            writer
                .start_file("resources.arsc", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"first").unwrap();
            writer
                .start_file("resourcez.arsc", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"second").unwrap();
            writer.finish().unwrap();
        }
        let mut archive = cursor.into_inner();
        let original = b"resourcez.arsc";
        let replacement = b"resources.arsc";
        let mut replaced = 0usize;
        for index in 0..=archive.len() - original.len() {
            if &archive[index..index + original.len()] == original {
                archive[index..index + original.len()].copy_from_slice(replacement);
                replaced += 1;
            }
        }
        assert!(replaced >= 2);
        assert_eq!(zip_entry_name_count(&archive, "AndroidManifest.xml"), Ok(1));
        assert_eq!(zip_entry_name_count(&archive, "resources.arsc"), Ok(2));
        assert_eq!(zip_entry_name_count(&archive, "missing.xml"), Ok(0));
    }

    #[test]
    fn rejects_invalid_zip_central_directory() {
        assert!(zip_entry_name_count(b"not a zip archive", "resources.arsc").is_err());
    }
}
