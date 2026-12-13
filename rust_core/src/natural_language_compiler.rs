//! Deterministic, bounded natural-language intent compiler.
//!
//! This module translates operator prose into a typed, explainable investigation plan.
//! It never emits shell/source code and never executes capabilities. Dispatch remains a
//! separate policy-enforcing operation.

use std::fmt::{self, Write as _};

pub const MAX_INTENT_BYTES: usize = 4096;
pub const MAX_TOKENS: usize = 512;
pub const MAX_CLAUSES: usize = 32;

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
pub struct IntentPlan {
    pub normalized_text: String,
    pub objectives: Vec<Objective>,
    pub target: Option<String>,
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
    input.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in input.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            current.push(ch);
        } else {
            if !current.is_empty() { tokens.push(std::mem::take(&mut current)); }
            if matches!(ch, ';' | '.' | '\n') { tokens.push("§".to_string()); }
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
        && tokens.windows(wanted.len()).any(|window| {
            window.iter().zip(wanted.iter()).all(|(a, b)| a == b)
        })
}

fn has_any(tokens: &[String], phrases: &[&str]) -> bool {
    phrases.iter().any(|phrase| contains_phrase(tokens, phrase))
}

fn clause_tokens<'a>(tokens: &'a [String]) -> Vec<&'a [String]> {
    let mut clauses = Vec::new();
    let mut start = 0;
    for (index, token) in tokens.iter().enumerate() {
        if matches!(token.as_str(), "and" | "then" | "also" | "plus" | "afterwards" | "or" | "§") {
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

fn objective_for_clause(tokens: &[String]) -> Option<Objective> {
    // Longest, domain-specific phrases are checked before broad single-token terms.
    let groups: &[(Objective, &[&str])] = &[
        (Objective::CrashRootCause, &["root cause", "core dump", "segmentation fault", "segfault", "crash", "panic", "exception"]),
        (Objective::InputValidation, &["input validation", "bounds check", "length check", "sanitize", "validation", "validate"]),
        (Objective::DataFlowTracing, &["data flow", "dataflow", "source to sink", "taint", "trace data", "trace the data"]),
        (Objective::SuspiciousBehavior, &["suspicious behavior", "anti debug", "anti debugging", "persistence", "malware", "trojan", "evasion", "hollowing"]),
        (Objective::BinaryDiffing, &["binary diff", "compare binaries", "compare versions", "diff", "compare", "patch"]),
        (Objective::VulnerabilityResearch, &["buffer overflow", "use after free", "format string", "memory corruption", "vulnerability", "exploit", "cwe", "cve", "rop", "gadget"]),
        (Objective::ConfigExtraction, &["configuration", "config", "embedded url", "embedded endpoint", "extract strings", "secret", "domain", "endpoint"]),
        (Objective::ArchitectureMapping, &["call graph", "callgraph", "architecture", "map functions", "function map", "modules", "components"]),
    ];
    let mut best: Option<(Objective, usize)> = None;
    for (objective, phrases) in groups {
        for phrase in *phrases {
            let phrase_len = tokenize(phrase).len();
            if contains_phrase(tokens, phrase) && best.map_or(true, |(_, n)| phrase_len > n) {
                best = Some((*objective, phrase_len));
            }
        }
    }
    best.map(|(objective, _)| objective)
}

fn objective_capabilities(objective: Objective, output: &mut Vec<String>) {
    let common = ["rust_zero_copy_parser", "whole_binary_indexer"];
    for item in common { push_unique(output, item); }
    let selected: &[&str] = match objective {
        Objective::ConfigExtraction => &["yara_sigma_synthesizer", "ida_universal_loader"],
        Objective::CrashRootCause => &["ghidra_pcode_ssa", "datalog_vsa_taint"],
        Objective::InputValidation => &["ghidra_pcode_ssa", "datalog_vsa_taint", "smt_solver_engine"],
        Objective::DataFlowTracing => &["ghidra_pcode_ssa", "datalog_vsa_taint"],
        Objective::SuspiciousBehavior => &["yara_sigma_synthesizer", "ida_universal_loader"],
        Objective::BinaryDiffing => &["whole_binary_indexer", "ghidra_pcode_ssa"],
        Objective::VulnerabilityResearch => &["ghidra_pcode_ssa", "datalog_vsa_taint", "smt_solver_engine"],
        Objective::ArchitectureMapping => &["whole_binary_indexer", "ghidra_pcode_ssa"],
        Objective::GeneralRecon => &["rust_zero_copy_parser", "whole_binary_indexer"],
    };
    for item in selected { push_unique(output, item); }
}

fn push_unique(output: &mut Vec<String>, value: &str) {
    if !output.iter().any(|existing| existing == value) {
        output.push(value.to_string());
    }
}

pub fn compile_intent(input: &str) -> Result<IntentPlan, CompileError> {
    if input.trim().is_empty() { return Err(CompileError::Empty); }
    if input.len() > MAX_INTENT_BYTES { return Err(CompileError::TooLong); }

    let normalized_text = normalize(input);
    let tokens = tokenize(&normalized_text);
    if tokens.len() > MAX_TOKENS { return Err(CompileError::TooManyTokens); }
    let alternatives_present = tokens.iter().any(|token| token == "or");
    let clauses = clause_tokens(&tokens);
    if clauses.len() > MAX_CLAUSES { return Err(CompileError::TooManyClauses); }

    let static_only = has_any(&tokens, &[
        "static only", "static analysis only", "do not execute", "don't execute",
        "without executing", "without running", "never run", "no dynamic execution",
        "do not run", "don't run",
    ]);
    let dynamic_requested = has_any(&tokens, &[
        "execute dynamically", "dynamic execution", "dynamic sandbox", "run in sandbox", "execute in sandbox",
        "live instrumentation", "instrument at runtime", "runtime hook", "hook at runtime",
        "emulate the binary", "fuzz the target", "run the binary",
    ]);
    let dynamic_blocked_by_static_only = static_only && dynamic_requested;
    let requires_hil = dynamic_requested && !static_only;

    let mut objectives = Vec::new();
    for clause in &clauses {
        if let Some(objective) = objective_for_clause(clause) {
            if !objectives.contains(&objective) { objectives.push(objective); }
        }
    }
    if objectives.is_empty() { objectives.push(Objective::GeneralRecon); }

    // Negated objectives are not silently compiled as requested work.
    let negated_objective = clauses.iter().any(|clause| {
        let negated = has_any(clause, &["do not", "don't", "not", "never", "exclude", "avoid"]);
        negated && objective_for_clause(clause).is_some()
    });
    if negated_objective {
        objectives.retain(|objective| {
            !clauses.iter().any(|clause| {
                has_any(clause, &["do not", "don't", "not", "never", "exclude", "avoid"])
                    && objective_for_clause(clause) == Some(*objective)
            })
        });
        if objectives.is_empty() { objectives.push(Objective::GeneralRecon); }
    }

    let requires_clarification = alternatives_present
        || (negated_objective && objectives.len() == 1 && objectives[0] == Objective::GeneralRecon);

    let mut unresolved = Vec::new();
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

    let mut capability_nodes = Vec::new();
    for objective in &objectives { objective_capabilities(*objective, &mut capability_nodes); }

    Ok(IntentPlan {
        normalized_text,
        objectives,
        target: None,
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
            c if c.is_control() => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out
}

impl IntentPlan {
    pub fn to_json(&self) -> String {
        let objectives = self.objectives.iter().map(|v| format!("\"{}\"", v.as_str())).collect::<Vec<_>>().join(",");
        let nodes = self.capability_nodes.iter().map(|v| format!("\"{}\"", json_escape(v))).collect::<Vec<_>>().join(",");
        let unresolved = self.unresolved.iter().map(|v| format!("\"{}\"", json_escape(v))).collect::<Vec<_>>().join(",");
        let assumptions = self.assumptions.iter().map(|v| format!("\"{}\"", json_escape(v))).collect::<Vec<_>>().join(",");
        format!(
            "{{\"status\":\"ok\",\"normalized_intent\":\"{}\",\"objectives\":[{}],\"static_only\":{},\"dynamic_requested\":{},\"dynamic_blocked_by_static_only\":{},\"requires_hil\":{},\"ambiguous\":{},\"alternatives_present\":{},\"requires_clarification\":{},\"target\":null,\"capability_nodes\":[{}],\"unresolved\":[{}],\"assumptions\":[{}],\"execution_performed\":false}}",
            json_escape(&self.normalized_text), objectives, self.static_only, self.dynamic_requested,
            self.dynamic_blocked_by_static_only, self.requires_hil, self.ambiguous, self.alternatives_present, self.requires_clarification, nodes, unresolved, assumptions
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_trace_is_not_dynamic_execution() {
        let plan = compile_intent("Trace data flow from socket input to memcpy without running the binary").unwrap();
        assert_eq!(plan.objectives, vec![Objective::DataFlowTracing]);
        assert!(!plan.dynamic_requested);
        assert!(!plan.requires_hil);
    }

    #[test]
    fn explicit_dynamic_request_requires_hil() {
        let plan = compile_intent("Run the binary in sandbox and inspect suspicious behavior").unwrap();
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
        let plan = compile_intent("Execute dynamically but static analysis only; do not run the target").unwrap();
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
        let plan = compile_intent("Map the call graph and compare binaries then trace data flow").unwrap();
        assert_eq!(plan.objectives, vec![Objective::ArchitectureMapping, Objective::BinaryDiffing, Objective::DataFlowTracing]);
    }

    #[test]
    fn alternatives_are_reported_for_operator_resolution() {
        let plan = compile_intent("Map the architecture or compare binaries").unwrap();
        assert!(plan.alternatives_present);
        assert!(plan.ambiguous);
        assert!(plan.unresolved.iter().any(|item| item.contains("alternative")));
    }

    #[test]
    fn negated_objective_is_not_selected() {
        let plan = compile_intent("Do not perform vulnerability research; map the architecture").unwrap();
        assert_eq!(plan.objectives, vec![Objective::ArchitectureMapping]);
    }

    #[test]
    fn bounded_input_rejected() {
        assert_eq!(compile_intent(&"x".repeat(MAX_INTENT_BYTES + 1)), Err(CompileError::TooLong));
    }

    #[test]
    fn output_is_json_escaped_and_never_executes() {
        let plan = compile_intent("Map functions \"quoted\"").unwrap();
        let json = plan.to_json();
        assert!(json.contains("\\\"quoted\\\""));
        assert!(json.contains("\"execution_performed\":false"));
    }
}
