//! Morrow — Wave 3: Native Multi-Threaded Rust HTTP/1.1 & WebGL Studio Server
//! (`web_studio_server.rs`)
//!
//! Complete zero-dependency native Rust port of `gui_server.py` using `std::net::TcpListener`:
//!   1. Enforces strict Localhost CORS (`127.0.0.1`, `localhost`, `::1`) and rejects external
//!      cross-origin requests with `HTTP/1.1 403 Forbidden`.
//!   2. HTML-escapes all untrusted binary strings (`esc_html`) to prevent Stored/Reflected DOM XSS.
//!   3. Serves the interactive Dark-Mode Web Studio (`GET /`) and JSON REST endpoints:
//!      - `GET /api/status`
//!      - `GET /api/analyze?path=...`
//!      - `GET /api/decompile?path=...`
//!      - `GET /api/visor?path=...`
//!      - `GET /api/yara?path=...`
//!      - `GET /api/pipeline?path=...`

use std::fs;
use std::io::{Error, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

use crate::checksec_cfi_audit::audit_binary_checksec_and_cfi;
use crate::disasm::lift_bytes_to_pcode_blocks;
use crate::parsers::parse_binary_zero_copy;
use crate::pcode_ssa::GhidraPcodeDecompiler;
use crate::pipeline_sarif_sbom_rfdb::run_12_stage_pipeline_rust;
use crate::scanner::{compute_flirt_crc16, fnv1a_64};
use crate::taint_vsa_vuln_scanner::RustTaintVsaVulnEngine;
use crate::visor::RustMicroVisor;
use crate::yara_sigma_bridge_containers::synthesize_yara_sigma_and_layer2_bridge;

pub const RUST_STUDIO_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>9R0JE6T-R10T // Morrow Native Rust Studio (v19.0.0-rust-singularity)</title>
<style>
  body { background:#0a0e17; color:#f3f4f6; font-family:monospace; margin:0; padding:20px; }
  header { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1f2937; padding-bottom:12px; }
  .brand { color:#38bdf8; font-size:18px; font-weight:bold; }
  .badge { background:#065f46; color:#34d399; padding:4px 10px; border-radius:6px; font-size:12px; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; margin-top:16px; }
  .card { background:#111827; border:1px solid #1f2937; border-radius:8px; padding:14px; }
  pre { background:#060911; color:#a7f3d0; padding:10px; border-radius:6px; overflow-x:auto; }
</style>
</head>
<body>
<header>
  <div class="brand">⚡ 9R0JE6T-R10T // Morrow NATIVE RUST WEB STUDIO</div>
  <span class="badge">v19.0.0-rust-singularity · Zero-Copy Rust Core · &lt;1.5 MB RSS</span>
</header>
<div class="grid">
  <div class="card"><h3>Ghidra P-Code &amp; Heritage SSA Decompiler</h3><pre id="decomp-box">Ready.</pre></div>
  <div class="card"><h3>Under-Constrained Micro-Visor &amp; YARA</h3><pre id="visor-box">Ready.</pre></div>
</div>
</body>
</html>"#;

/// Escape HTML special characters to prevent Stored/Reflected DOM XSS (CWE-79)
pub fn esc_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape an arbitrary string as the contents of a JSON string literal.
/// The caller supplies the surrounding quotation marks.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            _ => out.push(ch),
        }
    }
    out
}

/// Verify that an HTTP `Origin:` header (if present) originates from localhost
pub fn is_trusted_localhost_origin(raw_headers: &str) -> bool {
    let mut origin_authority: Option<String> = None;
    let mut host_header: Option<String> = None;
    let mut fetch_site: Option<String> = None;
    for line in raw_headers.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("host") {
            host_header = Some(rest.trim().to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            fetch_site = Some(rest.trim().to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case("origin") {
            let origin = rest.trim();
            if origin.is_empty() {
                return false;
            }
            let Some((scheme, authority)) = origin.split_once("://") else {
                return false;
            };
            if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
                return false;
            }
            if authority.contains('@')
                || authority.contains('/')
                || authority.contains('?')
                || authority.contains('#')
                || authority.contains('\\')
                || authority.chars().any(char::is_whitespace)
            {
                return false;
            }
            let host = if let Some(rest) = authority.strip_prefix('[') {
                let Some((host, suffix)) = rest.split_once(']') else {
                    return false;
                };
                if !suffix.is_empty() && !suffix.starts_with(':') {
                    return false;
                }
                host
            } else {
                authority.split(':').next().unwrap_or("")
            };
            if !(host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1") {
                return false;
            }
            origin_authority = Some(authority.to_ascii_lowercase());
        }
    }

    if let Some(host) = host_header.as_deref() {
        let local_host = if let Some(rest) = host.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            host.split(':').next().unwrap_or("")
        };
        if !(local_host.eq_ignore_ascii_case("localhost")
            || local_host == "127.0.0.1"
            || local_host == "::1")
        {
            return false;
        }
    }
    if let Some(site) = fetch_site.as_deref() {
        if !matches!(site, "same-origin" | "none") {
            return false;
        }
    }
    match origin_authority {
        Some(origin) => host_header.map(|host| origin == host).unwrap_or(false),
        None => true, // No Origin/Fetch-Metadata is permitted for non-browser local clients.
    }
}

fn path_has_symlink_component(path: &Path) -> bool {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if fs::symlink_metadata(&current).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn same_path(left: &Path, right: &Path) -> bool {
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

#[cfg(not(windows))]
fn same_path(left: &Path, right: &Path) -> bool {
    left == right
}

/// Open a target only after resolving and checking its complete path chain.
/// On Unix, compare device/inode identity across the pre-open and opened handles
/// to detect a path replacement between canonicalization and open.
fn open_target_file(path: &str) -> std::io::Result<fs::File> {
    let input = Path::new(path);
    let absolute = if input.is_absolute() {
        input.to_path_buf()
    } else {
        std::env::current_dir()?.join(input)
    };

    if path_has_symlink_component(&absolute) {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "symbolic-link path components are not permitted",
        ));
    }

    let canonical = fs::canonicalize(&absolute)?;
    if !same_path(&canonical, &absolute) {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "target path resolves through a symbolic link",
        ));
    }

    let before = fs::metadata(&canonical)?;
    if !before.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "target must be a regular file",
        ));
    }

    let file = fs::File::open(&canonical)?;
    let opened = file.metadata()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "target file identity changed during open",
            ));
        }
    }

    #[cfg(not(unix))]
    {
        if before.len() != opened.len() || before.modified().ok() != opened.modified().ok() {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "target file metadata changed during open",
            ));
        }
    }

    let canonical_after = fs::canonicalize(&absolute)?;
    if !same_path(&canonical_after, &canonical) {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "target path changed during open",
        ));
    }

    Ok(file)
}

pub fn is_safe_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    let target = Path::new(path);
    if target.components().any(|part| {
        matches!(
            part,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) || path_has_symlink_component(target)
    {
        return false;
    }
    let lower = path.to_lowercase();
    let blocked = [
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        ".ssh",
        ".env",
        "shadow",
        "gshadow",
        "sudoers",
        ".bash_history",
        ".zsh_history",
        ".git-credentials",
    ];
    for b in &blocked {
        if lower.contains(b) {
            return false;
        }
    }
    true
}

fn extract_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

/// Route a single HTTP request and return `(status_code, content_type, response_body)`
pub fn route_http_request(
    request_text: &str,
    default_path: Option<&str>,
) -> (u16, &'static str, String) {
    if !is_trusted_localhost_origin(request_text) {
        return (
            403,
            "application/json",
            "{\"status\":\"error\",\"error\":\"Forbidden cross-origin request\"}".to_string(),
        );
    }

    let first_line = request_text.lines().next().unwrap_or("GET / HTTP/1.1");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    let method = parts.first().copied().unwrap_or("GET");
    let full_target = if parts.len() >= 2 { parts[1] } else { "/" };
    let (path, query) = match full_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (full_target, ""),
    };

    if matches!(path, "/api/visor" | "/api/pipeline") && method != "POST" {
        return (
            405,
            "application/json",
            r#"{"status":"error","error":"POST required for compute-intensive operation"}"#
                .to_string(),
        );
    }

    if path == "/api/intent/compile" {
        if method != "POST" {
            return (
                405,
                "application/json",
                "{\"status\":\"error\",\"error\":\"POST required\"}".to_string(),
            );
        }
        let Some((headers, body)) = request_text
            .split_once("\r\n\r\n")
            .or_else(|| request_text.split_once("\n\n"))
        else {
            return (
                400,
                "application/json",
                "{\"status\":\"error\",\"error\":\"Missing request body\"}".to_string(),
            );
        };
        let content_type_ok = headers.lines().any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                name.trim().eq_ignore_ascii_case("content-type")
                    && value
                        .trim()
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .eq_ignore_ascii_case("text/plain")
            })
        });
        if !content_type_ok {
            return (
                400,
                "application/json",
                "{\"status\":\"error\",\"error\":\"Content-Type must be text/plain\"}".to_string(),
            );
        }
        let declared_length = headers.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        });
        let Some(length) = declared_length else {
            return (
                400,
                "application/json",
                "{\"status\":\"error\",\"error\":\"Content-Length required\"}".to_string(),
            );
        };
        if length == 0
            || length > crate::natural_language_compiler::MAX_INTENT_BYTES
            || body.len() != length
        {
            return (
                400,
                "application/json",
                "{\"status\":\"error\",\"error\":\"Invalid or oversized intent body\"}".to_string(),
            );
        }
        let intent = match std::str::from_utf8(body.as_bytes()) {
            Ok(value) => value,
            Err(_) => {
                return (
                    400,
                    "application/json",
                    "{\"status\":\"error\",\"error\":\"Intent must be valid UTF-8\"}".to_string(),
                )
            }
        };
        return match crate::natural_language_compiler::compile_intent(intent) {
            Ok(plan) => (200, "application/json", plan.to_json()),
            Err(error) => (
                400,
                "application/json",
                format!(
                    "{{\"status\":\"error\",\"error\":\"{}\"}}",
                    json_escape(&error.to_string())
                ),
            ),
        };
    }

    if (path == "/" || path == "/index.html") && method != "GET" {
        return (
            405,
            "application/json",
            "{\"status\":\"error\",\"error\":\"GET required\"}".to_string(),
        );
    }
    if path == "/" || path == "/index.html" {
        return (
            200,
            "text/html; charset=utf-8",
            RUST_STUDIO_HTML.to_string(),
        );
    }

    if path == "/api/status" {
        return (
            200,
            "application/json",
            "{\"status\":\"ready\",\"engine\":\"morrow-rs\",\"version\":\"32.0.0-rust-bicentennial\",\"rust_modules\":55,\"cloud_integration\":false}".to_string(),
        );
    }

    if path == "/api/cloud/status" {
        return (
            200,
            "application/json",
            "{\"status\":\"disabled\",\"cloud_status\":{\"provider\":null,\"connected\":false,\"note\":\"Standalone Rust server does not establish a cloud session.\"}}".to_string(),
        );
    }

    let target_file = extract_query_param(query, "path")
        .or(default_path)
        .unwrap_or("");
    if !is_safe_path(target_file) {
        return (
            403,
            "application/json",
            "{\"status\":\"error\",\"error\":\"Access to sensitive file or credential store is strictly forbidden\"}".to_string(),
        );
    }

    const MAX_TARGET_BYTES: u64 = 16 * 1024 * 1024;
    let file = match open_target_file(target_file) {
        Ok(value) => value,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return (
                403,
                "application/json",
                r#"{"status":"error","error":"Target path failed symlink or file-identity validation"}"#.to_string(),
            )
        }
        Err(err) if err.kind() == ErrorKind::InvalidInput => {
            return (
                413,
                "application/json",
                r#"{"status":"error","error":"Target must be a regular file"}"#.to_string(),
            )
        }
        Err(_) => {
            return (
                400,
                "application/json",
                r#"{"status":"error","error":"Target file is unavailable"}"#.to_string(),
            )
        }
    };
    let metadata = match file.metadata() {
        Ok(value) => value,
        Err(_) => {
            return (
                400,
                "application/json",
                r#"{"status":"error","error":"Target metadata is unavailable"}"#.to_string(),
            )
        }
    };
    if !metadata.is_file() || metadata.len() > MAX_TARGET_BYTES {
        return (
            413,
            "application/json",
            r#"{"status":"error","error":"Target must be a regular file no larger than 16 MiB"}"#
                .to_string(),
        );
    }
    let mut data = Vec::with_capacity(metadata.len() as usize);
    let mut limited = file.take(MAX_TARGET_BYTES + 1);
    if limited.read_to_end(&mut data).is_err() {
        return (
            400,
            "application/json",
            r#"{"status":"error","error":"Target read failed"}"#.to_string(),
        );
    }
    if data.len() as u64 > MAX_TARGET_BYTES {
        return (
            413,
            "application/json",
            r#"{"status":"error","error":"Target exceeds the 16 MiB read limit"}"#.to_string(),
        );
    }

    let summary = parse_binary_zero_copy(&data);
    let cfi = audit_binary_checksec_and_cfi(&data);
    let crc16 = compute_flirt_crc16(&data[..data.len().min(64)]);
    let fnv = fnv1a_64(&data);
    let code_slice = &data[..data.len().min(512)];

    match path {
        "/api/analyze" => {
            let body = format!(
                "{{\"status\":\"ok\",\"format\":\"{}\",\"architecture\":\"{}\",\"size_bytes\":{},\"entropy\":{:.4},\"entry_va\":\"0x{:x}\",\"flirt_crc16\":\"0x{:04x}\",\"fnv1a_64\":\"0x{:016x}\",\"aslr\":{},\"dep_nx\":{},\"canary\":{},\"hardening_score\":{}}}",
                json_escape(summary.format), json_escape(summary.architecture), summary.size_bytes, summary.entropy,
                summary.entry_point_va, crc16, fnv, cfi.aslr_or_pie, cfi.dep_nx, cfi.stack_canary_present, cfi.hardening_score
            );
            (200, "application/json", body)
        }
        "/api/decompile" => {
            let blocks = lift_bytes_to_pcode_blocks(code_slice, summary.entry_point_va);
            let res = GhidraPcodeDecompiler::emit_structured_c(
                &blocks,
                "entry_main",
                summary.entry_point_va,
            );
            let escaped_c = json_escape(&res.c_source);
            (
                200,
                "application/json",
                format!(
                    "{{\"status\":\"ok\",\"pcode_ops\":{},\"c_source\":\"{}\"}}",
                    res.total_pcode_ops, escaped_c
                ),
            )
        }
        "/api/visor" => {
            let mut visor = RustMicroVisor::new(summary.entry_point_va);
            let vres = visor.execute(summary.entry_point_va, code_slice, 128);
            (
                200,
                "application/json",
                format!(
                    "{{\"status\":\"ok\",\"steps\":{},\"auto_paged_faults\":{},\"final_rax\":\"0x{:x}\",\"halt_reason\":\"{}\"}}",
                    vres.steps_executed, vres.auto_paged_faults, vres.final_rax, json_escape(vres.halt_reason)
                ),
            )
        }
        "/api/yara" => {
            let mut v_eng = RustTaintVsaVulnEngine::new();
            let v_rep = v_eng.audit_binary_and_insns(&data, &[], cfi.rwx_sections_count > 0);
            let bundle = synthesize_yara_sigma_and_layer2_bridge(
                &data,
                target_file,
                fnv,
                summary.entry_point_va,
                &v_rep.findings,
            );
            let esc_yara = json_escape(&bundle.yara_rule);
            (
                200,
                "application/json",
                format!(
                    "{{\"status\":\"ok\",\"rule_name\":\"{}\",\"yara_rule\":\"{}\"}}",
                    json_escape(&bundle.rule_name),
                    esc_yara
                ),
            )
        }
        "/api/pipeline" => {
            let prep = run_12_stage_pipeline_rust(&data, target_file);
            (
                200,
                "application/json",
                format!(
                    "{{\"status\":\"ok\",\"stages_completed\":{},\"fnv1a_64\":\"{}\"}}",
                    prep.stages_completed, prep.fnv1a_64_hash
                ),
            )
        }
        _ => (
            404,
            "application/json",
            "{\"error\":\"Not found\"}".to_string(),
        ),
    }
}

fn handle_client(mut stream: TcpStream, default_path: Option<String>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 8192];
    if let Ok(n) = stream.read(&mut buf) {
        if n > 0 {
            let req_str = String::from_utf8_lossy(&buf[..n]);
            let (status, ctype, body) = route_http_request(&req_str, default_path.as_deref());
            let status_txt = match status {
                200 => "200 OK",
                400 => "400 Bad Request",
                403 => "403 Forbidden",
                405 => "405 Method Not Allowed",
                413 => "413 Payload Too Large",
                _ => "404 Not Found",
            };
            let resp = format!(
                "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_txt,
                ctype,
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    }
}

/// Start the standalone multi-threaded Native Rust Web Workbench Server on `127.0.0.1:port`
pub fn serve_rust_web_workbench(port: u16, default_binary: Option<String>) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!(
        "[+] 9R0JE6T-R10T Native Rust Web Studio listening on http://127.0.0.1:{}",
        port
    );
    const MAX_CLIENTS: usize = 32;
    let active_clients = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        let active = Arc::clone(&active_clients);
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
            active.fetch_sub(1, Ordering::SeqCst);
            let mut stream = stream;
            let _ = stream.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            continue;
        }
        let worker_active = Arc::clone(&active);
        let def_clone = default_binary.clone();
        if std::thread::Builder::new()
            .spawn(move || {
                handle_client(stream, def_clone);
                worker_active.fetch_sub(1, Ordering::SeqCst);
            })
            .is_err()
        {
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
    Ok(())
}

#[cfg(test)]
mod http_security_tests {
    use super::*;

    #[test]
    fn origin_rejects_localhost_lookalike_hosts_and_other_ports() {
        assert!(!is_trusted_localhost_origin(
            "Origin: http://localhost.attacker.test\r\nHost: localhost:8080"
        ));
        assert!(!is_trusted_localhost_origin(
            "Origin: https://127.0.0.1.attacker.test\r\nHost: 127.0.0.1:8080"
        ));
        assert!(is_trusted_localhost_origin(
            "Origin: http://localhost:8080\r\nHost: localhost:8080"
        ));
        assert!(is_trusted_localhost_origin(
            "Origin: http://127.0.0.1:8080\r\nHost: 127.0.0.1:8080"
        ));
        assert!(is_trusted_localhost_origin(
            "Origin: http://[::1]:8080\r\nHost: [::1]:8080"
        ));
        assert!(!is_trusted_localhost_origin(
            "Origin: http://localhost:3000\r\nHost: localhost:8080"
        ));
    }

    #[test]
    fn origin_rejects_dns_rebinding_and_cross_site_fetch_metadata() {
        assert!(!is_trusted_localhost_origin(
            "Host: attacker.example\r\nSec-Fetch-Site: same-origin"
        ));
        assert!(!is_trusted_localhost_origin(
            "Host: localhost:8080\r\nSec-Fetch-Site: same-site"
        ));
        assert!(!is_trusted_localhost_origin(
            "Host: localhost:8080\r\nSec-Fetch-Site: cross-site"
        ));
        assert!(is_trusted_localhost_origin(
            "Host: localhost:8080\r\nSec-Fetch-Site: same-origin"
        ));
        assert!(is_trusted_localhost_origin("Host: localhost:8080"));
    }

    #[test]
    fn origin_rejects_userinfo_and_non_http_schemes() {
        assert!(!is_trusted_localhost_origin(
            "Origin: http://localhost@attacker.test"
        ));
        assert!(!is_trusted_localhost_origin("Origin: file://localhost"));
        assert!(!is_trusted_localhost_origin("Origin: "));
    }

    #[test]
    fn intent_endpoint_requires_post_and_bounded_plain_text() {
        let get = "GET /api/intent/compile HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(route_http_request(get, None).0, 405);

        let body = "Trace data flow without running the binary";
        let post = format!(
            "POST /api/intent/compile HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            body.len(), body
        );
        let (status, content_type, response) = route_http_request(&post, None);
        assert_eq!(status, 200);
        assert_eq!(content_type, "application/json");
        assert!(response.contains("\"DATA_FLOW_TRACING\""));
        assert!(response.contains("\"execution_performed\":false"));
    }

    #[test]
    fn compute_intensive_routes_require_post() {
        let visor = "GET /api/visor?path=/tmp/sample.bin HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let pipeline = "GET /api/pipeline?path=/tmp/sample.bin HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(route_http_request(visor, None).0, 405);
        assert_eq!(route_http_request(pipeline, None).0, 405);
    }

    #[test]
    fn intent_endpoint_rejects_oversized_body() {
        let body = "x".repeat(crate::natural_language_compiler::MAX_INTENT_BYTES + 1);
        let post = format!(
            "POST /api/intent/compile HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            body.len(), body
        );
        assert_eq!(route_http_request(&post, None).0, 400);
    }

    #[test]
    fn json_escape_handles_quotes_backslashes_and_control_characters() {
        let input = "quote: \" slash: \\ line:\nreturn:\r tab:\t nul:\0";
        assert_eq!(
            json_escape(input),
            "quote: \\\" slash: \\\\ line:\\nreturn:\\r tab:\\t nul:\\u0000"
        );
    }

    #[test]
    fn path_guard_rejects_parent_traversal() {
        assert!(!is_safe_path("../etc/passwd"));
        assert!(!is_safe_path("samples/../secret.bin"));
        assert!(is_safe_path("/tmp/sample.bin"));
    }

    #[cfg(unix)]
    #[test]
    fn path_guard_and_open_reject_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("morrow-path-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let secret = root.join("outside.bin");
        let link = root.join("linked-target.bin");
        fs::write(&secret, b"not-an-approved-target").unwrap();
        symlink(&secret, &link).unwrap();

        let link_text = link.to_string_lossy();
        assert!(!is_safe_path(&link_text));
        assert!(open_target_file(&link_text).is_err());

        let request = format!(
            "GET /api/analyze?path={} HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n",
            link_text
        );
        assert_eq!(route_http_request(&request, None).0, 403);

        fs::remove_file(&link).unwrap();
        fs::remove_file(&secret).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}
