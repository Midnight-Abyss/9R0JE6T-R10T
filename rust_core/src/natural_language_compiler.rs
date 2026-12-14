//! Deterministic, bounded natural-language intent compiler.
//!
//! This module translates operator prose into a typed, explainable investigation plan.
//! It never emits shell/source code and never executes capabilities. Dispatch remains a
//! separate policy-enforcing operation.

use std::fmt::{self, Write as _};

pub const MAX_INTENT_BYTES: usize = 4096;
pub const MAX_TOKENS: usize = 512;
pub const MAX_CLAUSES: usize = 32;
pub const INTENT_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Objective {
    ConfigExtraction,
    CrashRootCause,
    InputValidation,
    DataFlowTracing,
    SuspiciousBehavior,
    BinaryDiffing,
    VulnerabilityResearch,
    ArchitectureMapping,
    GeneralRecon,
}

impl Objective {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfigExtraction => "CONFIG_EXTRACTION",
            Self::CrashRootCause => "CRASH_ROOT_CAUSE",
            Self::InputValidation => "INPUT_VALIDATION",
            Self::DataFlowTracing => "DATA_FLOW_TRACING",
            Self::SuspiciousBehavior => "SUSPICIOUS_BEHAVIOR",
            Self::BinaryDiffing => "BINARY_DIFFING",
            Self::VulnerabilityResearch => "VULNERABILITY_RESEARCH",
            Self::ArchitectureMapping => "ARCHITECTURE_MAPPING",
            Self::GeneralRecon => "GENERAL_RECON",
        }
    }
}

impl fmt::Display for Objective {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceBudget {
    pub wall_time_seconds: u32,
    pub max_iterations: u32,
    pub max_input_bytes: u64,
    pub max_output_bytes: u64,
    pub max_capability_nodes: u32,
}

impl Default for ResourceBudget {
    fn default() -> Self {
        Self {
            wall_time_seconds: 60,
            max_iterations: 25,
            max_input_bytes: 16 * 1024 * 1024,
            max_output_bytes: 4 * 1024 * 1024,
            max_capability_nodes: 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentPlan {
    pub normalized_text: String,
    pub objectives: Vec<Objective>,
    /// Advisory path extracted from operator prose. Dispatch must canonicalize and authorize it.
    pub target: Option<String>,
    pub target_format: Option<String>,
    pub target_architecture: Option<String>,
    pub requested_evidence: Vec<String>,
    pub resource_budget: ResourceBudget,
    pub static_only: bool,
    pub dynamic_requested: bool,
    pub dynamic_blocked_by_static_only: bool,
    pub requires_hil: bool,
    pub ambiguous: bool,
    pub alternatives_present: bool,
    pub requires_clarification: bool,
    pub unresolved: Vec<String>,
    pub assumptions: Vec<String>,
    pub capability_nodes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    Empty,
    TooLong,
    TooManyTokens,
    TooManyClauses,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "intent must not be empty",
            Self::TooLong => "intent exceeds the 4096-byte limit",
            Self::TooManyTokens => "intent exceeds the token limit",
            Self::TooManyClauses => "intent exceeds the clause limit",
        })
    }
}

fn normalize(input: &str) -> String {
    input
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in input.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            current.push(ch);
        } else {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            if matches!(ch, ';' | '.' | ',' | '\n') {
                tokens.push("§".to_string());
            }
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn contains_phrase(tokens: &[String], phrase: &str) -> bool {
    let wanted: Vec<String> = tokenize(phrase);
    !wanted.is_empty()
        && tokens
            .windows(wanted.len())
            .any(|window| window.iter().zip(wanted.iter()).all(|(a, b)| a == b))
}

fn has_any(tokens: &[String], phrases: &[&str]) -> bool {
    phrases.iter().any(|phrase| contains_phrase(tokens, phrase))
}

fn is_negated_clause(tokens: &[String]) -> bool {
    // Negation scopes over the objective it precedes, not over later constraints.
    // Example: "trace data flow without running the binary" remains a positive
    // static objective, while "without vulnerability research" excludes that work.
    let objective_start = objective_phrase_start(tokens).unwrap_or(tokens.len());
    let prefix = &tokens[..objective_start];
    let explicit_not = prefix.iter().enumerate().any(|(index, token)| {
        token == "not"
            && !matches!(
                prefix.get(index + 1).map(String::as_str),
                Some("only" | "just")
            )
    });
    let contraction = has_any(prefix, &["don't"]) && !has_any(prefix, &["don't just"]);
    explicit_not || contraction || has_any(prefix, &["never", "exclude", "avoid", "without", "no"])
}

fn clause_tokens(tokens: &[String]) -> Vec<&[String]> {
    let mut clauses = Vec::new();
    let mut start = 0;
    for (index, token) in tokens.iter().enumerate() {
        if matches!(
            token.as_str(),
            "and" | "then" | "also" | "plus" | "afterwards" | "or" | "but" | "however" | "§"
        ) {
            if index > start {
                clauses.push(&tokens[start..index]);
            }
            start = index + 1;
        }
    }
    if start < tokens.len() {
        clauses.push(&tokens[start..]);
    }
    clauses
}

fn extract_target(input: &str) -> Option<String> {
    // ASCII marker folding preserves byte offsets into the original UTF-8 input.
    let lower = input.to_ascii_lowercase();
    let markers = [
        "target file:",
        "target file ",
        "target:",
        "target ",
        "file:",
        "file ",
        "binary:",
        "binary ",
        "artifact:",
        "artifact ",
    ];
    for marker in markers {
        if let Some(index) = lower.find(marker) {
            let rest = input[index + marker.len()..].trim_start();
            if rest.is_empty() {
                continue;
            }
            let candidate =
                if let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    let after_quote = &rest[quote.len_utf8()..];
                    match after_quote.find(quote) {
                        Some(end) => &after_quote[..end],
                        None => continue,
                    }
                } else {
                    rest.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')'))
                        .next()
                        .unwrap_or("")
                };
            let candidate = candidate.trim();
            let looks_like_path = candidate.starts_with('/')
                || candidate.starts_with("./")
                || candidate.starts_with("../")
                || candidate.starts_with("~/")
                || candidate.contains('/')
                || candidate.contains('\\')
                || candidate
                    .rsplit('/')
                    .next()
                    .unwrap_or(candidate)
                    .contains('.');
            if !candidate.is_empty()
                && candidate.len() <= 4096
                && looks_like_path
                && !candidate.chars().any(|c| c.is_control())
            {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

fn extract_format(tokens: &[String]) -> Option<String> {
    if has_any(tokens, &["pe", "portable executable"]) {
        Some("PE".to_string())
    } else if has_any(tokens, &["elf"]) {
        Some("ELF".to_string())
    } else if has_any(tokens, &["mach o", "macho", "mach-o"]) {
        Some("Mach-O".to_string())
    } else if has_any(tokens, &["wasm", "webassembly"]) {
        Some("WASM".to_string())
    } else {
        None
    }
}

fn extract_architecture(tokens: &[String]) -> Option<String> {
    if has_any(tokens, &["x86 64", "x86_64", "amd64", "x64"]) {
        Some("x86_64".to_string())
    } else if has_any(tokens, &["aarch64", "arm64"]) {
        Some("ARM64".to_string())
    } else if has_any(tokens, &["i386", "i686", "x86"]) {
        Some("x86".to_string())
    } else if has_any(tokens, &["mips", "mips64"]) {
        Some("MIPS".to_string())
    } else {
        None
    }
}

fn requested_evidence(tokens: &[String]) -> Vec<String> {
    let evidence: &[(&str, &[&str])] = &[
        ("CFG", &["cfg", "control flow graph", "basic blocks"]),
        ("CALL_GRAPH", &["call graph", "callgraph"]),
        ("IMPORTS", &["imports", "import table"]),
        ("EXPORTS", &["exports", "export table"]),
        ("STRINGS", &["strings", "string references"]),
        ("DISASSEMBLY", &["disassembly", "disassemble", "assembly"]),
        (
            "DECOMPILED_CODE",
            &["decompiled code", "decompilation", "pseudocode"],
        ),
        ("TAINT_PATH", &["taint path", "source to sink", "data flow"]),
        (
            "MITIGATIONS",
            &["mitigations", "checksec", "security protections"],
        ),
        ("DETECTION_RULES", &["yara", "sigma", "detection rules"]),
        ("ENTROPY", &["entropy", "section entropy"]),
        ("SYMBOLS", &["symbols", "symbol table"]),
    ];
    let mut result = Vec::new();
    for (label, phrases) in evidence {
        if has_any(tokens, phrases) {
            push_unique(&mut result, label);
        }
    }
    result
}

fn numeric_prefix(token: &str) -> Option<u64> {
    let digits: String = token.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn budget_number_before_unit(tokens: &[String], units: &[&str]) -> Option<u64> {
    for index in 1..tokens.len() {
        if units.contains(&tokens[index].as_str()) {
            if let Some(value) = numeric_prefix(&tokens[index - 1]) {
                return Some(value);
            }
        }
    }
    None
}

fn budget_number_after_label(tokens: &[String], labels: &[&str]) -> Option<u64> {
    for index in 0..tokens.len().saturating_sub(1) {
        if labels.contains(&tokens[index].as_str()) {
            if let Some(value) = numeric_prefix(&tokens[index + 1]) {
                return Some(value);
            }
        }
    }
    None
}

fn is_size_unit(unit: &str) -> bool {
    matches!(
        unit,
        "b" | "byte" | "bytes" | "kb" | "kib" | "mb" | "mib" | "gb" | "gib" | "tb" | "tib"
    )
}

fn parse_size_quantity(tokens: &[String], index: usize) -> Option<u64> {
    let token = tokens.get(index)?;
    let digit_count = token.chars().take_while(|ch| ch.is_ascii_digit()).count();
    if digit_count == 0 {
        return None;
    }
    let value = token.get(..digit_count)?.parse::<u64>().ok()?;
    let suffix = token.get(digit_count..)?.to_ascii_lowercase();
    let next_unit = tokens
        .get(index + 1)
        .map(|unit| unit.to_ascii_lowercase())
        .filter(|unit| is_size_unit(unit));
    let unit = if suffix.is_empty() {
        next_unit.unwrap_or_default()
    } else {
        suffix
    };
    let multiplier = match unit.as_str() {
        "" | "b" | "byte" | "bytes" => 1,
        "kb" => 1_000,
        "kib" => 1_024,
        "mb" => 1_000_000,
        "mib" => 1_048_576,
        "gb" => 1_000_000_000,
        "gib" => 1_073_741_824,
        "tb" => 1_000_000_000_000,
        "tib" => 1_099_511_627_776,
        _ => return None,
    };
    Some(value.saturating_mul(multiplier))
}

fn size_budget_after_phrase(tokens: &[String], phrases: &[&str]) -> Option<u64> {
    for phrase in phrases {
        let wanted = tokenize(phrase);
        if wanted.is_empty() || wanted.len() > tokens.len() {
            continue;
        }
        for index in 0..=tokens.len() - wanted.len() {
            if tokens[index..index + wanted.len()] == wanted[..] {
                if let Some(value) = parse_size_quantity(tokens, index + wanted.len()) {
                    return Some(value);
                }
            }
        }
    }
    None
}

fn parse_resource_budget(tokens: &[String], unresolved: &mut Vec<String>) -> ResourceBudget {
    let mut budget = ResourceBudget::default();
    if let Some(seconds) =
        budget_number_before_unit(tokens, &["second", "seconds", "sec", "secs", "s"])
    {
        if seconds == 0 {
            unresolved.push(
                "A zero-second time budget is invalid; the safe default was retained.".to_string(),
            );
        } else {
            budget.wall_time_seconds = seconds.min(300) as u32;
            if seconds > 300 {
                unresolved.push("Requested wall-time budget exceeded the 300-second compiler ceiling and was clamped.".to_string());
            }
        }
    } else if let Some(minutes) =
        budget_number_before_unit(tokens, &["minute", "minutes", "min", "mins", "m"])
    {
        let seconds = minutes.saturating_mul(60);
        budget.wall_time_seconds = seconds.clamp(1, 300) as u32;
        if seconds > 300 {
            unresolved.push("Requested wall-time budget exceeded the 300-second compiler ceiling and was clamped.".to_string());
        }
    }
    if let Some(iterations) =
        budget_number_before_unit(tokens, &["iteration", "iterations", "iter", "iters"])
            .or_else(|| budget_number_after_label(tokens, &["iterations", "iteration", "iter"]))
    {
        if iterations == 0 {
            unresolved.push(
                "A zero-iteration budget is invalid; the safe default was retained.".to_string(),
            );
        } else {
            budget.max_iterations = iterations.min(100) as u32;
            if iterations > 100 {
                unresolved.push("Requested iteration budget exceeded the 100-iteration compiler ceiling and was clamped.".to_string());
            }
        }
    }

    if let Some(input_bytes) = size_budget_after_phrase(
        tokens,
        &["max input", "input bytes", "input limit", "input"],
    ) {
        if input_bytes == 0 {
            unresolved.push(
                "A zero-byte input budget is invalid; the safe default was retained.".to_string(),
            );
        } else {
            const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
            budget.max_input_bytes = input_bytes.min(MAX_INPUT_BYTES);
            if input_bytes > MAX_INPUT_BYTES {
                unresolved.push(
                    "Requested input budget exceeded the 64 MiB compiler ceiling and was clamped."
                        .to_string(),
                );
            }
        }
    }

    if let Some(output_bytes) = size_budget_after_phrase(
        tokens,
        &["max output", "output bytes", "output limit", "output"],
    ) {
        if output_bytes == 0 {
            unresolved.push(
                "A zero-byte output budget is invalid; the safe default was retained.".to_string(),
            );
        } else {
            const MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
            budget.max_output_bytes = output_bytes.min(MAX_OUTPUT_BYTES);
            if output_bytes > MAX_OUTPUT_BYTES {
                unresolved.push(
                    "Requested output budget exceeded the 16 MiB compiler ceiling and was clamped."
                        .to_string(),
                );
            }
        }
    }

    if let Some(nodes) = budget_number_after_label(
        tokens,
        &["max_nodes", "maxnodes", "capabilities", "capability_nodes"],
    )
    .or_else(|| {
        size_budget_after_phrase(
            tokens,
            &["max capability nodes", "capability nodes", "max nodes"],
        )
    })
    .or_else(|| budget_number_before_unit(tokens, &["capability", "capabilities", "node", "nodes"]))
    {
        if nodes == 0 {
            unresolved.push(
                "A zero-capability-node budget is invalid; the safe default was retained."
                    .to_string(),
            );
        } else {
            budget.max_capability_nodes = nodes.min(64) as u32;
            if nodes > 64 {
                unresolved.push("Requested capability-node budget exceeded the 64-node compiler ceiling and was clamped.".to_string());
            }
        }
    }
    budget
}

fn objective_groups() -> &'static [(Objective, &'static [&'static str])] {
    &[
        (
            Objective::CrashRootCause,
            &[
                "root cause",
                "core dump",
                "segmentation fault",
                "segfault",
                "crash",
                "panic",
                "exception",
            ],
        ),
        (
            Objective::InputValidation,
            &[
                "input validation",
                "bounds check",
                "length check",
                "sanitize",
                "validation",
                "validate",
            ],
        ),
        (
            Objective::DataFlowTracing,
            &[
                "data flow",
                "dataflow",
                "source to sink",
                "taint",
                "trace data",
                "trace the data",
            ],
        ),
        (
            Objective::SuspiciousBehavior,
            &[
                "suspicious behavior",
                "anti debug",
                "anti debugging",
                "persistence",
                "malware",
                "trojan",
                "evasion",
                "hollowing",
            ],
        ),
        (
            Objective::BinaryDiffing,
            &[
                "binary diff",
                "compare binaries",
                "compare versions",
                "diff",
                "compare",
                "patch",
            ],
        ),
        (
            Objective::VulnerabilityResearch,
            &[
                "buffer overflow",
                "use after free",
                "format string",
                "memory corruption",
                "vulnerability research",
                "vulnerability analysis",
                "analyze for vulnerabilities",
                "vulnerabilities",
                "vulnerability",
                "vuln analysis",
                "vulns",
                "vuln",
                "exploit",
                "cwe",
                "cve",
                "rop",
                "gadget",
            ],
        ),
        (
            Objective::ConfigExtraction,
            &[
                "configuration",
                "config",
                "embedded url",
                "embedded endpoint",
                "extract strings",
                "secret",
                "domain",
                "endpoint",
            ],
        ),
        (
            Objective::ArchitectureMapping,
            &[
                "call graph",
                "callgraph",
                "architecture",
                "map functions",
                "function map",
                "modules",
                "components",
            ],
        ),
    ]
}

fn objective_phrase_start(tokens: &[String]) -> Option<usize> {
    for index in 0..tokens.len() {
        for (_, phrases) in objective_groups() {
            for phrase in *phrases {
                let wanted = tokenize(phrase);
                if !wanted.is_empty()
                    && index + wanted.len() <= tokens.len()
                    && tokens[index..index + wanted.len()] == wanted[..]
                {
                    return Some(index);
                }
            }
        }
    }
    None
}

fn objective_for_clause(tokens: &[String]) -> Option<Objective> {
    // Longest, domain-specific phrases are checked before broad single-token terms.
    let mut best: Option<(Objective, usize)> = None;
    for (objective, phrases) in objective_groups() {
        for phrase in *phrases {
            let phrase_len = tokenize(phrase).len();
            if contains_phrase(tokens, phrase) && best.is_none_or(|(_, n)| phrase_len > n) {
                best = Some((*objective, phrase_len));
            }
        }
    }
    best.map(|(objective, _)| objective)
}

fn objective_capabilities(objective: Objective, output: &mut Vec<String>) {
    let common = ["rust_zero_copy_parser", "whole_binary_indexer"];
    for item in common {
        push_unique(output, item);
    }
    let selected: &[&str] = match objective {
        Objective::ConfigExtraction => &["yara_sigma_synthesizer", "ida_universal_loader"],
        Objective::CrashRootCause => &["ghidra_pcode_ssa", "datalog_vsa_taint"],
        Objective::InputValidation => {
            &["ghidra_pcode_ssa", "datalog_vsa_taint", "smt_solver_engine"]
        }
        Objective::DataFlowTracing => &["ghidra_pcode_ssa", "datalog_vsa_taint"],
        Objective::SuspiciousBehavior => &["yara_sigma_synthesizer", "ida_universal_loader"],
        Objective::BinaryDiffing => &["whole_binary_indexer", "ghidra_pcode_ssa"],
        Objective::VulnerabilityResearch => {
            &["ghidra_pcode_ssa", "datalog_vsa_taint", "smt_solver_engine"]
        }
        Objective::ArchitectureMapping => &["whole_binary_indexer", "ghidra_pcode_ssa"],
        Objective::GeneralRecon => &["rust_zero_copy_parser", "whole_binary_indexer"],
    };
    for item in selected {
        push_unique(output, item);
    }
}

fn push_unique(output: &mut Vec<String>, value: &str) {
    if !output.iter().any(|existing| existing == value) {
        output.push(value.to_string());
    }
}

pub fn compile_intent(input: &str) -> Result<IntentPlan, CompileError> {
    if input.trim().is_empty() {
        return Err(CompileError::Empty);
    }
    if input.len() > MAX_INTENT_BYTES {
        return Err(CompileError::TooLong);
    }

    let normalized_text = normalize(input);
    let tokens = tokenize(&normalized_text);
    if tokens.len() > MAX_TOKENS {
        return Err(CompileError::TooManyTokens);
    }
    let alternatives_present = tokens.iter().any(|token| token == "or");
    let clauses = clause_tokens(&tokens);
    if clauses.len() > MAX_CLAUSES {
        return Err(CompileError::TooManyClauses);
    }

    let static_only = has_any(
        &tokens,
        &[
            "static only",
            "static analysis only",
            "do not execute",
            "don't execute",
            "without executing",
            "without running",
            "never run",
            "no dynamic execution",
            "without dynamic execution",
            "avoid dynamic execution",
            "never perform dynamic execution",
            "do not perform dynamic execution",
            "don't perform dynamic execution",
            "do not run",
            "don't run",
            "do not fuzz",
            "don't fuzz",
            "do not emulate",
            "don't emulate",
        ],
    );
    let dynamic_requested = has_any(
        &tokens,
        &[
            "execute dynamically",
            "dynamic execution",
            "dynamic sandbox",
            "run in sandbox",
            "execute in sandbox",
            "live instrumentation",
            "instrument at runtime",
            "runtime instrumentation",
            "runtime hook",
            "hook at runtime",
            "emulate the binary",
            "fuzz the target",
            "fuzzing",
            "run the binary",
            "run under debugger",
        ],
    );
    let dynamic_blocked_by_static_only = static_only && dynamic_requested;
    let modification_requested = clauses.iter().any(|clause| {
        has_any(
            clause,
            &[
                "patch binary",
                "patch the binary",
                "patch target",
                "patch the target",
                "modify binary",
                "modify the binary",
                "modify artifact",
                "modify the artifact",
                "apply patch",
                "apply a patch",
                "overwrite binary",
                "overwrite the binary",
                "write to binary",
                "write to the binary",
                "inject payload",
                "deploy payload",
            ],
        ) && !is_negated_clause(clause)
    });
    let modification_conflicts_with_static_only = static_only && modification_requested;
    let requires_hil = (dynamic_requested && !static_only) || modification_requested;

    let mut objectives = Vec::new();
    for clause in &clauses {
        if let Some(objective) = objective_for_clause(clause) {
            if !objectives.contains(&objective) {
                objectives.push(objective);
            }
        }
    }
    if objectives.is_empty() {
        objectives.push(Objective::GeneralRecon);
    }

    // Negated objectives are not silently compiled as requested work.
    let negated_objective = clauses
        .iter()
        .any(|clause| is_negated_clause(clause) && objective_for_clause(clause).is_some());
    if negated_objective {
        objectives.retain(|objective| {
            !clauses.iter().any(|clause| {
                is_negated_clause(clause) && objective_for_clause(clause) == Some(*objective)
            })
        });
        if objectives.is_empty() {
            objectives.push(Objective::GeneralRecon);
        }
    }

    let requires_clarification = alternatives_present
        || modification_conflicts_with_static_only
        || (negated_objective && objectives.len() == 1 && objectives[0] == Objective::GeneralRecon);

    let mut unresolved = Vec::new();
    let target = extract_target(input);
    let target_format = extract_format(&tokens);
    let target_architecture = extract_architecture(&tokens);
    let evidence = requested_evidence(&tokens);
    let resource_budget = parse_resource_budget(&tokens, &mut unresolved);
    if objectives.len() == 1 && objectives[0] == Objective::GeneralRecon {
        unresolved.push("No supported objective phrase was recognized; general reconnaissance is a conservative fallback.".to_string());
    }
    if alternatives_present {
        unresolved.push("The request contains alternative objectives; an operator must select an alternative before dispatch.".to_string());
    }
    if dynamic_blocked_by_static_only {
        unresolved.push("The request contains both dynamic-execution language and a static-only constraint; dynamic execution is blocked.".to_string());
    }
    if negated_objective {
        unresolved.push("At least one negated objective was excluded from the plan.".to_string());
    }
    if modification_conflicts_with_static_only {
        unresolved.push("The static-only constraint conflicts with requested artifact modification; resolve the conflict and obtain separate HIL authorization before any mutation.".to_string());
    }

    let mut capability_nodes = Vec::new();
    for objective in &objectives {
        objective_capabilities(*objective, &mut capability_nodes);
    }

    Ok(IntentPlan {
        normalized_text,
        objectives,
        target,
        target_format,
        target_architecture,
        requested_evidence: evidence,
        resource_budget,
        static_only,
        dynamic_requested,
        dynamic_blocked_by_static_only,
        requires_hil,
        ambiguous: !unresolved.is_empty(),
        alternatives_present,
        requires_clarification,
        unresolved,
        assumptions: vec![
            "The request is interpreted as static analysis unless explicit dynamic execution is requested.".to_string(),
            "No capability is executed by the compiler; a separate policy gate must authorize dispatch.".to_string(),
            if modification_requested {
                "Artifact modification is HIL-gated independently of dynamic execution.".to_string()
            } else {
                "No artifact modification was inferred from the request.".to_string()
            },
        ],
        capability_nodes,
    })
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

impl IntentPlan {
    pub fn to_json(&self) -> String {
        let objectives = self
            .objectives
            .iter()
            .map(|v| format!("\"{}\"", v.as_str()))
            .collect::<Vec<_>>()
            .join(",");
        let nodes = self
            .capability_nodes
            .iter()
            .map(|v| format!("\"{}\"", json_escape(v)))
            .collect::<Vec<_>>()
            .join(",");
        let unresolved = self
            .unresolved
            .iter()
            .map(|v| format!("\"{}\"", json_escape(v)))
            .collect::<Vec<_>>()
            .join(",");
        let assumptions = self
            .assumptions
            .iter()
            .map(|v| format!("\"{}\"", json_escape(v)))
            .collect::<Vec<_>>()
            .join(",");
        let target = self
            .target
            .as_ref()
            .map(|value| format!("\"{}\"", json_escape(value)))
            .unwrap_or_else(|| "null".to_string());
        let target_format = self
            .target_format
            .as_ref()
            .map(|value| format!("\"{}\"", json_escape(value)))
            .unwrap_or_else(|| "null".to_string());
        let target_architecture = self
            .target_architecture
            .as_ref()
            .map(|value| format!("\"{}\"", json_escape(value)))
            .unwrap_or_else(|| "null".to_string());
        let evidence = self
            .requested_evidence
            .iter()
            .map(|value| format!("\"{}\"", json_escape(value)))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"status\":\"ok\",\"schema_version\":{},\"normalized_intent\":\"{}\",\"objectives\":[{}],\"static_only\":{},\"dynamic_requested\":{},\"dynamic_blocked_by_static_only\":{},\"requires_hil\":{},\"ambiguous\":{},\"alternatives_present\":{},\"requires_clarification\":{},\"target\":{},\"target_format\":{},\"target_architecture\":{},\"requested_evidence\":[{}],\"resource_budget\":{{\"wall_time_seconds\":{},\"max_iterations\":{},\"max_input_bytes\":{},\"max_output_bytes\":{},\"max_capability_nodes\":{}}},\"capability_nodes\":[{}],\"unresolved\":[{}],\"assumptions\":[{}],\"execution_performed\":false}}",
            INTENT_SCHEMA_VERSION, json_escape(&self.normalized_text), objectives, self.static_only, self.dynamic_requested,
            self.dynamic_blocked_by_static_only, self.requires_hil, self.ambiguous, self.alternatives_present,
            self.requires_clarification, target, target_format, target_architecture, evidence,
            self.resource_budget.wall_time_seconds, self.resource_budget.max_iterations,
            self.resource_budget.max_input_bytes, self.resource_budget.max_output_bytes,
            self.resource_budget.max_capability_nodes, nodes, unresolved, assumptions
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objective_phrase_corpus_covers_every_supported_objective() {
        let cases = [
            (
                "Extract the embedded endpoint from the binary",
                Objective::ConfigExtraction,
            ),
            (
                "Find the segmentation fault root cause",
                Objective::CrashRootCause,
            ),
            (
                "Validate the input bounds check",
                Objective::InputValidation,
            ),
            (
                "Trace data flow from source to sink",
                Objective::DataFlowTracing,
            ),
            (
                "Inspect suspicious anti-debugging behavior",
                Objective::SuspiciousBehavior,
            ),
            (
                "Compare binaries across two versions",
                Objective::BinaryDiffing,
            ),
            (
                "Research a possible buffer overflow vulnerability",
                Objective::VulnerabilityResearch,
            ),
            (
                "Map the architecture and call graph",
                Objective::ArchitectureMapping,
            ),
        ];

        for (request, expected) in cases {
            let plan = compile_intent(request).unwrap();
            assert!(
                plan.objectives.contains(&expected),
                "request {request:?} did not produce {expected}"
            );
        }
    }

    #[test]
    fn static_trace_is_not_dynamic_execution() {
        let plan = compile_intent(
            "Trace data flow from socket input to memcpy without running the binary",
        )
        .unwrap();
        assert_eq!(plan.objectives, vec![Objective::DataFlowTracing]);
        assert!(!plan.dynamic_requested);
        assert!(!plan.requires_hil);
    }

    #[test]
    fn explicit_dynamic_request_requires_hil() {
        let plan =
            compile_intent("Run the binary in sandbox and inspect suspicious behavior").unwrap();
        assert!(plan.dynamic_requested);
        assert!(plan.requires_hil);
        assert!(plan.objectives.contains(&Objective::SuspiciousBehavior));
    }

    #[test]
    fn dynamic_sandbox_phrase_requires_hil() {
        let plan = compile_intent("Analyze and run dynamic sandbox trace on binary").unwrap();
        assert!(plan.dynamic_requested);
        assert!(plan.requires_hil);
    }

    #[test]
    fn static_only_wins_over_dynamic_request() {
        let plan =
            compile_intent("Execute dynamically but static analysis only; do not run the target")
                .unwrap();
        assert!(plan.dynamic_requested);
        assert!(plan.static_only);
        assert!(plan.dynamic_blocked_by_static_only);
        assert!(!plan.requires_hil);
    }

    #[test]
    fn token_boundaries_prevent_substring_false_positives() {
        let plan = compile_intent("This is a configurationless example").unwrap();
        assert_eq!(plan.objectives, vec![Objective::GeneralRecon]);
    }

    #[test]
    fn conjunction_compiles_multiple_objectives() {
        let plan =
            compile_intent("Map the call graph and compare binaries then trace data flow").unwrap();
        assert_eq!(
            plan.objectives,
            vec![
                Objective::ArchitectureMapping,
                Objective::BinaryDiffing,
                Objective::DataFlowTracing
            ]
        );
    }

    #[test]
    fn alternatives_are_reported_for_operator_resolution() {
        let plan = compile_intent("Map the architecture or compare binaries").unwrap();
        assert!(plan.alternatives_present);
        assert!(plan.ambiguous);
        assert!(plan
            .unresolved
            .iter()
            .any(|item| item.contains("alternative")));
    }

    #[test]
    fn negated_objective_is_not_selected() {
        let plan =
            compile_intent("Do not perform vulnerability research; map the architecture").unwrap();
        assert_eq!(plan.objectives, vec![Objective::ArchitectureMapping]);
    }

    #[test]
    fn contrastive_negation_preserves_the_positive_following_objective() {
        let plan = compile_intent(
            "Do not perform vulnerability research, but trace data flow from input to sink",
        )
        .unwrap();

        assert_eq!(plan.objectives, vec![Objective::DataFlowTracing]);
        assert!(plan
            .unresolved
            .iter()
            .any(|item| item.contains("negated objective")));
        assert!(plan.ambiguous);
    }

    #[test]
    fn bounded_input_rejected() {
        assert_eq!(
            compile_intent(&"x".repeat(MAX_INTENT_BYTES + 1)),
            Err(CompileError::TooLong)
        );
    }

    #[test]
    fn extracts_target_format_architecture_and_requested_evidence() {
        let plan = compile_intent("Map the call graph for target: ./samples/Widget.exe on x86_64 PE and include imports, CFG and symbols").unwrap();
        assert_eq!(plan.target.as_deref(), Some("./samples/Widget.exe"));
        assert_eq!(plan.target_format.as_deref(), Some("PE"));
        assert_eq!(plan.target_architecture.as_deref(), Some("x86_64"));
        assert!(plan.requested_evidence.contains(&"CALL_GRAPH".to_string()));
        assert!(plan.requested_evidence.contains(&"IMPORTS".to_string()));
        assert!(plan.requested_evidence.contains(&"CFG".to_string()));
        assert!(plan.requested_evidence.contains(&"SYMBOLS".to_string()));
    }

    #[test]
    fn extracts_quoted_target_with_spaces_without_lowercasing_it() {
        let plan =
            compile_intent("Inspect file: \"./Samples/My App.EXE\" and list imports").unwrap();
        assert_eq!(plan.target.as_deref(), Some("./Samples/My App.EXE"));
    }

    #[test]
    fn parses_and_clamps_explicit_resource_budgets() {
        let plan =
            compile_intent("Map architecture within 15 seconds and at most 8 iterations").unwrap();
        assert_eq!(plan.resource_budget.wall_time_seconds, 15);
        assert_eq!(plan.resource_budget.max_iterations, 8);

        let clamped =
            compile_intent("Map architecture within 900 seconds and 200 iterations").unwrap();
        assert_eq!(clamped.resource_budget.wall_time_seconds, 300);
        assert_eq!(clamped.resource_budget.max_iterations, 100);
        assert!(clamped
            .unresolved
            .iter()
            .any(|item| item.contains("300-second")));
        assert!(clamped
            .unresolved
            .iter()
            .any(|item| item.contains("100-iteration")));
    }

    #[test]
    fn not_only_clause_is_not_misread_as_negation() {
        let plan = compile_intent("Not only map architecture but also trace data flow").unwrap();
        assert_eq!(
            plan.objectives,
            vec![Objective::ArchitectureMapping, Objective::DataFlowTracing]
        );
        assert!(!plan
            .unresolved
            .iter()
            .any(|item| item.contains("negated objective")));
    }

    #[test]
    fn comma_separated_objectives_are_compiled_independently() {
        let plan = compile_intent("Map architecture, trace data flow, compare binaries").unwrap();
        assert_eq!(
            plan.objectives,
            vec![
                Objective::ArchitectureMapping,
                Objective::DataFlowTracing,
                Objective::BinaryDiffing,
            ]
        );
    }

    #[test]
    fn explicit_dynamic_negation_blocks_dynamic_execution() {
        let plan =
            compile_intent("Do not perform dynamic execution, but map architecture").unwrap();
        assert!(plan.static_only);
        assert!(plan.dynamic_requested);
        assert!(plan.dynamic_blocked_by_static_only);
        assert!(!plan.requires_hil);
        assert!(!plan.requires_clarification);
    }

    #[test]
    fn artifact_modification_requires_hil_without_implying_dynamic_execution() {
        let plan = compile_intent("Patch the binary at offset 0x1000").unwrap();
        assert!(!plan.dynamic_requested);
        assert!(plan.requires_hil);
        assert!(plan
            .assumptions
            .iter()
            .any(|item| item.contains("modification is HIL-gated")));
    }

    #[test]
    fn negated_artifact_modification_does_not_request_hil() {
        let plan = compile_intent("Do not patch the binary; map architecture").unwrap();
        assert!(!plan.requires_hil);
        assert_eq!(plan.objectives, vec![Objective::ArchitectureMapping]);
    }

    #[test]
    fn static_only_and_artifact_modification_conflict_requires_clarification() {
        let plan = compile_intent("Static analysis only; patch the binary").unwrap();
        assert!(plan.static_only);
        assert!(plan.requires_hil);
        assert!(plan.requires_clarification);
        assert!(plan
            .unresolved
            .iter()
            .any(|item| item.contains("conflicts with requested artifact modification")));
    }

    #[test]
    fn recognizes_common_vulnerability_research_synonyms() {
        for phrase in [
            "analyze for vulnerabilities",
            "vuln analysis",
            "vulnerability research",
        ] {
            let plan = compile_intent(phrase).unwrap();
            assert!(
                plan.objectives.contains(&Objective::VulnerabilityResearch),
                "{phrase}"
            );
            assert!(!plan.requires_clarification, "{phrase}");
        }
    }

    #[test]
    fn parses_and_clamps_input_output_and_capability_budgets() {
        let plan = compile_intent(
            "Map architecture with max input 128 MiB, output 2 MB, and max capability nodes 12",
        )
        .unwrap();
        assert_eq!(plan.resource_budget.max_input_bytes, 64 * 1024 * 1024);
        assert_eq!(plan.resource_budget.max_output_bytes, 2_000_000);
        assert_eq!(plan.resource_budget.max_capability_nodes, 12);
        assert!(plan.unresolved.iter().any(|item| item.contains("64 MiB")));

        let clamped =
            compile_intent("Map architecture with output 20 MiB and 80 capability nodes").unwrap();
        assert_eq!(clamped.resource_budget.max_output_bytes, 16 * 1024 * 1024);
        assert_eq!(clamped.resource_budget.max_capability_nodes, 64);
        assert!(clamped
            .unresolved
            .iter()
            .any(|item| item.contains("16 MiB")));
        assert!(clamped
            .unresolved
            .iter()
            .any(|item| item.contains("64-node")));
    }

    #[test]
    fn zero_size_budget_retains_safe_default_and_reports_uncertainty() {
        let plan = compile_intent("Map architecture with input 0 bytes").unwrap();
        assert_eq!(plan.resource_budget.max_input_bytes, 16 * 1024 * 1024);
        assert!(plan
            .unresolved
            .iter()
            .any(|item| item.contains("zero-byte input")));
    }

    #[test]
    fn output_contains_typed_slots_and_never_executes() {
        let plan =
            compile_intent("Map target: ./bin/sample.elf and inspect imports within 20 seconds")
                .unwrap();
        let json = plan.to_json();
        assert!(json.contains("\"target\":\"./bin/sample.elf\""));
        assert!(json.contains("\"target_format\":\"ELF\""));
        assert!(json.contains("\"requested_evidence\":[\"IMPORTS\"]"));
        assert!(json.contains("\"wall_time_seconds\":20"));
        assert!(json.contains("\"execution_performed\":false"));
    }

    #[test]
    fn output_is_json_escaped_and_never_executes() {
        let plan = compile_intent("Map functions \"quoted\"").unwrap();
        let json = plan.to_json();
        assert!(json.contains("\\\"quoted\\\""));
        assert!(json.contains("\"execution_performed\":false"));
    }
}
