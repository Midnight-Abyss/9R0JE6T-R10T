//! Morrow — Complete 16-Category Native Rust Library Root & C-ABI FFI Bridge (`lib.rs`)
//! Unifies all 16 categories of the Open-Source Reverse Engineering Toolkit into a single
//! zero-copy, low-memory (`<1.5 MB` RSS) Native Rust crate (`reverse_forge_core`):
//!   - Cat 1: `pcode_ssa` & `disasm` (Ghidra SLEIGH P-Code, Heritage SSA, RuleAction, Rizin/RetDec structuring)
//!   - Cat 2 & 3: `visor` (x64dbg/GDB-RSP/Frida/Unicorn Under-Constrained Force-Execution Micro-Visor)
//!   - Cat 4: `symbolic_angr_smt` (angr/KLEE/Triton 64-bit Bit-Vector Domain & CWE-190 Solver)
//!   - Cat 5 & 14: `scanner` (CAPA, YARA, FLOSS, FLIRT CRC-16, Wildcard Signature Scanner)
//!   - Cat 6, 7, 8, 9: `bytecode_jvm_dex_clr_wasm` (JADX Android DEX, Recaf/CFR JVM `.class`, ILSpy/de4dot `.NET`, WABT `WASM`)
//!   - Cat 10: `firmware_binwalk` (Binwalk/FACT SquashFS/CramFS/uImage/DTB Carver & Cortex-M Vector Base)
//!   - Cat 11: `network_pcap_netzob` (Wireshark/Zeek PCAP Dissector & Netzob Protocol Grammar Inferencer)
//!   - Cat 12: `parsers` & `checksec_cfi_audit` (LIEF/DIE/PE-bear Zero-Copy Parsers & checksec/CET/CFI Auditor)
//!   - Cat 13: `diff_diaphora` (Diaphora/BinDiff Small-Prime-Product & Normalized Opcode Binary Differ)
//!   - Cat 15: `memory_volatility_pesieve` (Volatility 3/PE-sieve Minidump, Hollowing & In-Memory PE Unmapper)
//!   - Cat 16: `imhex_patcher` (ImHex `.hexpat` Struct Pattern Evaluator & Keystone/LIEF Micro-Patcher)

pub mod android_dex;
pub mod android_resource_table;
pub mod natural_language_compiler;
pub mod open_source_angr_vex_claripy;
pub mod open_source_apktool_androguard_axml;
pub mod open_source_binwalk_fdt_firmware;
pub mod open_source_bsdiff_xdelta_patch;
pub mod open_source_cfr_fernflower_jvm;
pub mod open_source_de4dot_asmresolver_dotnet;
pub mod open_source_diaphora_bindiff_wl;
pub mod open_source_die_packer_detector;
pub mod open_source_dwarf5_pdb_type_tree;
pub mod open_source_frida_stalker_gum;
pub mod open_source_galileo_cfi_gadget_auditor;
pub mod open_source_ghidra_typefactory;
pub mod open_source_imhex_pattern_lang;
pub mod open_source_jadx_ilspy_ast;
pub mod open_source_lief_binary_builder;
pub mod open_source_master_orchestrator;
pub mod open_source_pesieve_hollowshunter;
pub mod open_source_pwndbg_heap_x64dbg;
pub mod open_source_qbdi_dynamorio_trace;
pub mod open_source_retdec_jumptable;
pub mod open_source_rizin_esil;
pub mod open_source_rr_panda_timetravel;
pub mod open_source_sleigh_zydis_capstone;
pub mod open_source_triton_symcc_dse;
pub mod open_source_unicorn_softmmu;
pub mod open_source_volatility3_memory;
pub mod open_source_wabt_binaryen_wasm;
pub mod open_source_wireshark_zeek_netzob;
pub mod open_source_yara_ahocorasick_capa;
pub mod repl_canvas_corpus_gdb;
pub mod web_studio_server;
pub mod workflow_intent_engine;

pub mod bytecode_jvm_dex_clr_wasm;
pub mod checksec_cfi_audit;
pub mod deobfuscation_floss_mba;
pub mod deobfuscators_advanced_open_source;
pub mod diff_diaphora;
pub mod disasm;
pub mod elf_macho_deep;
pub mod firmware_binwalk;
pub mod ghidra_blockaction_structurer;
pub mod ghidra_ruleaction_types;
pub mod imhex_patcher;
pub mod memory_volatility_pesieve;
pub mod network_pcap_netzob;
pub mod parsers;
pub mod pcode_ssa;
pub mod pipeline_sarif_sbom_rfdb;
pub mod scanner;
pub mod symbolic_angr_smt;
pub mod symbols_rtti_golang_rust_pdb;
pub mod taint_vsa_vuln_scanner;
pub mod visor;
pub mod yara_sigma_bridge_containers;

use std::slice;

/// Maximum byte length accepted by bulk-analysis FFI entry points.
pub const MAX_FFI_INPUT_BYTES: usize = 256 * 1024 * 1024;
/// Maximum byte length accepted by code-analysis and emulation FFI entry points.
pub const MAX_FFI_CODE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum instruction steps accepted by the FFI micro-visor entry point.
pub const MAX_FFI_EXEC_STEPS: usize = 1_000_000;

#[no_mangle]
pub extern "C" fn rf_native_backend_identity() -> *const std::os::raw::c_char {
    c"RUST_NATIVE".as_ptr()
}

/// Compile bounded natural-language intent into an explainable JSON plan.
/// Returns the number of bytes copied, or zero for invalid input/insufficient output.
///
/// # Safety
/// intent_ptr must be readable for intent_len bytes. out_buf must be writable
/// for out_buf_cap bytes. Both ranges must remain valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_intent_compile(
    intent_ptr: *const u8,
    intent_len: usize,
    out_buf: *mut u8,
    out_buf_cap: usize,
) -> usize {
    if intent_ptr.is_null()
        || intent_len == 0
        || intent_len > natural_language_compiler::MAX_INTENT_BYTES
        || out_buf.is_null()
        || out_buf_cap == 0
    {
        return 0;
    }
    let input = slice::from_raw_parts(intent_ptr, intent_len);
    let intent = match std::str::from_utf8(input) {
        Ok(value) => value,
        Err(_) => return 0,
    };
    let plan = match natural_language_compiler::compile_intent(intent) {
        Ok(value) => value,
        Err(_) => return 0,
    };
    let encoded = plan.to_json();
    let bytes = encoded.as_bytes();
    if bytes.len() >= out_buf_cap {
        return 0;
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
    *out_buf.add(bytes.len()) = 0;
    bytes.len()
}

/// Calculate Shannon entropy for a caller-provided byte range.
///
/// # Safety
/// If len is nonzero, ptr must be readable for len bytes and remain valid
/// for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_entropy(ptr: *const u8, len: usize) -> f64 {
    if ptr.is_null() || len == 0 || len > MAX_FFI_INPUT_BYTES {
        return 0.0;
    }
    parsers::compute_shannon_entropy(slice::from_raw_parts(ptr, len))
}

/// Calculate the FLIRT CRC-16 for a caller-provided byte range.
///
/// # Safety
/// If len is nonzero, ptr must be readable for len bytes and remain valid
/// for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_flirt_crc16(ptr: *const u8, len: usize) -> u16 {
    if ptr.is_null() || len == 0 || len > MAX_FFI_INPUT_BYTES {
        return 0;
    }
    scanner::compute_flirt_crc16(slice::from_raw_parts(ptr, len))
}

/// Calculate FNV-1a-64 for a caller-provided byte range.
///
/// # Safety
/// If len is nonzero, ptr must be readable for len bytes and remain valid
/// for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_fnv1a_64(ptr: *const u8, len: usize) -> u64 {
    if ptr.is_null() || len == 0 || len > MAX_FFI_INPUT_BYTES {
        return 0;
    }
    scanner::fnv1a_64(slice::from_raw_parts(ptr, len))
}

/// Execute bounded x86-64 code in the in-process micro-visor.
///
/// # Safety
/// code_ptr must be readable for code_len bytes. Each non-null output pointer
/// must be properly aligned and writable for one usize, and remain valid for the call.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_visor_exec(
    code_ptr: *const u8,
    code_len: usize,
    base_va: u64,
    max_steps: usize,
    out_steps: *mut usize,
    out_faults: *mut usize,
) -> u64 {
    if code_ptr.is_null()
        || code_len == 0
        || code_len > MAX_FFI_CODE_BYTES
        || max_steps > MAX_FFI_EXEC_STEPS
    {
        return 0;
    }
    let code = slice::from_raw_parts(code_ptr, code_len);
    let mut v = visor::RustMicroVisor::new(base_va);
    let res = v.execute(base_va, code, max_steps);
    if !out_steps.is_null() {
        *out_steps = res.steps_executed;
    }
    if !out_faults.is_null() {
        *out_faults = res.auto_paged_faults;
    }
    res.final_rax
}

/// Lift a bounded byte range into structured P-Code C output.
///
/// # Safety
/// code_ptr must be readable for code_len bytes and out_buf writable for
/// out_buf_cap bytes. Both ranges must remain valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_pcode_decompile(
    code_ptr: *const u8,
    code_len: usize,
    base_va: u64,
    out_buf: *mut u8,
    out_buf_cap: usize,
) -> usize {
    if code_ptr.is_null()
        || code_len == 0
        || code_len > MAX_FFI_CODE_BYTES
        || out_buf.is_null()
        || out_buf_cap == 0
    {
        return 0;
    }
    let code = slice::from_raw_parts(code_ptr, code_len);
    let blocks = disasm::lift_bytes_to_pcode_blocks(code, base_va);
    let res = pcode_ssa::GhidraPcodeDecompiler::emit_structured_c(&blocks, "entry_main", base_va);
    let c_bytes = res.c_source.as_bytes();
    if c_bytes.len() >= out_buf_cap {
        return 0;
    }
    std::ptr::copy_nonoverlapping(c_bytes.as_ptr(), out_buf, c_bytes.len());
    *out_buf.add(c_bytes.len()) = 0;
    c_bytes.len()
}

#[cfg(test)]
mod ffi_boundary_tests {
    use super::*;

    #[test]
    fn intent_classifier_rejects_oversized_input_and_short_output() {
        let oversized = vec![b'x'; natural_language_compiler::MAX_INTENT_BYTES + 1];
        let mut output = [0u8; 512];
        let rejected = unsafe {
            workflow_intent_engine::rf_rust_intent_classify(
                oversized.as_ptr(),
                oversized.len(),
                output.as_mut_ptr(),
                output.len(),
            )
        };
        assert_eq!(rejected, 0);

        let intent = b"trace data flow";
        let mut short_output = [0u8; 1];
        let truncated = unsafe {
            workflow_intent_engine::rf_rust_intent_classify(
                intent.as_ptr(),
                intent.len(),
                short_output.as_mut_ptr(),
                short_output.len(),
            )
        };
        assert_eq!(truncated, 0);
        assert_eq!(short_output, [0]);
    }

    #[test]
    fn visor_rejects_excessive_step_budget_before_execution() {
        let code = [0x90u8];
        let result = unsafe {
            rf_rust_visor_exec(
                code.as_ptr(),
                code.len(),
                0x1000,
                MAX_FFI_EXEC_STEPS + 1,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(result, 0);
    }

    #[test]
    fn pcode_ffi_does_not_return_truncated_source() {
        let code = [0x90u8];
        let mut output = [0xAAu8; 1];
        let copied = unsafe {
            rf_rust_pcode_decompile(
                code.as_ptr(),
                code.len(),
                0x1000,
                output.as_mut_ptr(),
                output.len(),
            )
        };
        assert_eq!(copied, 0);
        assert_eq!(output, [0xAA]);
    }
}
