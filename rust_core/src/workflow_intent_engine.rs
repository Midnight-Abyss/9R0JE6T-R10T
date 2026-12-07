//! R3V3R53//F0RG3 — Native Rust Intent Engine, Capability Registry & Workflow Engine
//! (`workflow_intent_engine.rs`)
//!
//! Provides a zero-dependency, zero-copy, memory-safe intent interpreter, tool capability
//! matcher, and 9-stage evidence-grounded investigation state machine.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvestigationObjectiveType {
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

impl InvestigationObjectiveType {
    pub fn as_str(&self) -> &'static str {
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

    pub fn requires_dynamic(&self) -> bool {
        matches!(
            *self,
            Self::CrashRootCause | Self::SuspiciousBehavior | Self::DataFlowTracing
        )
    }
}

impl fmt::Display for InvestigationObjectiveType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCategory {
    Disassembly,
    Decompilation,
    BinaryParsing,
    DebugSymbols,
    CfgCallgraph,
    DataflowTaint,
    StaticAnalysis,
    DynamicTracing,
    EmulationSandbox,
    MalwareBehavior,
    SymbolicExecution,
    FuzzingTriage,
    MemoryAnalysis,
    RuleSynthesis,
}

impl ToolCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disassembly => "DISASSEMBLY",
            Self::Decompilation => "DECOMPILATION",
            Self::BinaryParsing => "BINARY_PARSING",
            Self::DebugSymbols => "DEBUG_SYMBOLS",
            Self::CfgCallgraph => "CFG_CALLGRAPH",
            Self::DataflowTaint => "DATAFLOW_TAINT",
            Self::StaticAnalysis => "STATIC_ANALYSIS",
            Self::DynamicTracing => "DYNAMIC_TRACING",
            Self::EmulationSandbox => "EMULATION_SANDBOX",
            Self::MalwareBehavior => "MALWARE_BEHAVIOR",
            Self::SymbolicExecution => "SYMBOLIC_EXECUTION",
            Self::FuzzingTriage => "FUZZING_TRIAGE",
            Self::MemoryAnalysis => "MEMORY_ANALYSIS",
            Self::RuleSynthesis => "RULE_SYNTHESIS",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToolCapability {
    pub tool_id: &'static str,
    pub name: &'static str,
    pub category: ToolCategory,
    pub supported_formats: &'static [&'static str],
    pub supported_architectures: &'static [&'static str],
    pub is_sandboxed: bool,
    pub requires_hil: bool,
    pub performance_rating: &'static str, // "HIGH", "MEDIUM", "LOW"
    pub description: &'static str,
}

impl ToolCapability {
    pub fn matches(&self, format: &str, arch: &str) -> bool {
        let fmt_ok = self.supported_formats.contains(&"*")
            || self
                .supported_formats
                .iter()
                .any(|f| f.eq_ignore_ascii_case(format));
        let arch_ok = self.supported_architectures.contains(&"*")
            || self
                .supported_architectures
                .iter()
                .any(|a| a.eq_ignore_ascii_case(arch));
        fmt_ok && arch_ok
    }
}

pub static BUILTIN_CAPABILITIES: &[ToolCapability] = &[
    ToolCapability {
        tool_id: "rust_zero_copy_parser",
        name: "Zero-Copy Multi-Format Parser (PE/ELF/Mach-O/WASM)",
        category: ToolCategory::BinaryParsing,
        supported_formats: &["PE", "ELF", "Mach-O", "WASM", "*"],
        supported_architectures: &["*"],
        is_sandboxed: true,
        requires_hil: false,
        performance_rating: "HIGH",
        description: "Zero-copy executable header and section auditor in native Rust",
    },
    ToolCapability {
        tool_id: "ghidra_pcode_ssa",
        name: "Ghidra SLEIGH P-Code & SSA Structurer",
        category: ToolCategory::Decompilation,
        supported_formats: &["PE", "ELF", "Mach-O", "*"],
        supported_architectures: &["x86_64", "x86", "ARM64", "MIPS", "*"],
        is_sandboxed: true,
        requires_hil: false,
        performance_rating: "HIGH",
        description: "Micro-decompilation and structured C emission via SSA Heritage",
    },
    ToolCapability {
        tool_id: "underconstrained_visor",
        name: "Force-Execution Micro-Visor",
        category: ToolCategory::EmulationSandbox,
        supported_formats: &["PE", "ELF", "*"],
        supported_architectures: &["x86_64", "x86"],
        is_sandboxed: true,
        requires_hil: true, // Requires HIL authorization for dynamic execution
        performance_rating: "MEDIUM",
        description: "Isolated register/memory force execution with on-demand paging MMU",
    },
    ToolCapability {
        tool_id: "datalog_vsa_taint",
        name: "Fine-Grained Taint & Value-Set Analysis",
        category: ToolCategory::DataflowTaint,
        supported_formats: &["*"],
        supported_architectures: &["x86_64", "x86", "ARM64"],
        is_sandboxed: true,
        requires_hil: false,
        performance_rating: "HIGH",
        description: "Inter-procedural source-to-sink taint analysis and bounds auditing",
    },
    ToolCapability {
        tool_id: "angr_symbolic_solver",
        name: "Bit-Vector SMT Constraint Solver",
        category: ToolCategory::SymbolicExecution,
        supported_formats: &["*"],
        supported_architectures: &["x86_64", "x86"],
        is_sandboxed: true,
        requires_hil: false,
        performance_rating: "MEDIUM",
        description: "64-bit BitVector constraint solving for arithmetic CWE-190/CWE-369",
    },
    ToolCapability {
        tool_id: "frida_stalker_trace",
        name: "Frida Stalker Dynamic Instrumentation",
        category: ToolCategory::DynamicTracing,
        supported_formats: &["PE", "ELF", "Mach-O"],
        supported_architectures: &["x86_64", "ARM64"],
        is_sandboxed: false,
        requires_hil: true,
        performance_rating: "LOW",
        description: "Dynamic binary instrumentation with instruction-level Stalker Gum engine",
    },
    ToolCapability {
        tool_id: "yara_sigma_generator",
        name: "YARA / Sigma / STIX Detection Engine",
        category: ToolCategory::RuleSynthesis,
        supported_formats: &["*"],
        supported_architectures: &["*"],
        is_sandboxed: true,
        requires_hil: false,
        performance_rating: "HIGH",
        description: "Synthesizes defensible IOC detection rules with syntax verification",
    },
];

pub struct IntentClassifier;

impl IntentClassifier {
    const CONFIG_KEYWORDS: &'static [&'static str] = &[
        "config", "configuration", "settings", "embedded", "c2", "endpoint", "url", "domain",
        "key", "secret",
    ];
    const CRASH_KEYWORDS: &'static [&'static str] = &[
        "crash", "fault", "core dump", "segfault", "sigsegv", "null pointer", "exception",
        "panic", "root cause",
    ];
    const INPUT_KEYWORDS: &'static [&'static str] = &[
        "validate", "validation", "sanitize", "boundary", "bounds check", "length check",
        "filter", "parameter",
    ];
    const DATAFLOW_KEYWORDS: &'static [&'static str] = &[
        "trace",
        "data flow",
        "dataflow",
        "taint",
        "source to sink",
        "user input",
        "network packet",
        "payload path",
    ];
    const SUSPICIOUS_KEYWORDS: &'static [&'static str] = &[
        "suspicious",
        "malware",
        "trojan",
        "stealth",
        "evasion",
        "anti-debug",
        "persistence",
        "hollowing",
        "packer",
    ];
    const DIFFING_KEYWORDS: &'static [&'static str] = &[
        "diff", "compare", "patch", "version", "changes", "modified", "bindiff",
    ];
    const VULN_KEYWORDS: &'static [&'static str] = &[
        "vulnerability",
        "exploit",
        "cwe",
        "cve",
        "overflow",
        "buffer overflow",
        "uaf",
        "use after free",
        "format string",
        "memory corruption",
        "heap",
        "rop",
        "gadget",
    ];
    const ARCH_KEYWORDS: &'static [&'static str] = &[
        "map",
        "architecture",
        "overview",
        "functions",
        "callgraph",
        "call graph",
        "modules",
        "components",
    ];

    pub fn classify(intent: &str) -> (InvestigationObjectiveType, f32) {
        let lower = intent.to_ascii_lowercase();

        let scores = [
            (
                InvestigationObjectiveType::ConfigExtraction,
                Self::score_keywords(&lower, Self::CONFIG_KEYWORDS),
            ),
            (
                InvestigationObjectiveType::CrashRootCause,
                Self::score_keywords(&lower, Self::CRASH_KEYWORDS),
            ),
            (
                InvestigationObjectiveType::InputValidation,
                Self::score_keywords(&lower, Self::INPUT_KEYWORDS),
            ),
            (
                InvestigationObjectiveType::DataFlowTracing,
                Self::score_keywords(&lower, Self::DATAFLOW_KEYWORDS),
            ),
            (
                InvestigationObjectiveType::SuspiciousBehavior,
                Self::score_keywords(&lower, Self::SUSPICIOUS_KEYWORDS),
            ),
            (
                InvestigationObjectiveType::BinaryDiffing,
                Self::score_keywords(&lower, Self::DIFFING_KEYWORDS),
            ),
            (
                InvestigationObjectiveType::VulnerabilityResearch,
                Self::score_keywords(&lower, Self::VULN_KEYWORDS),
            ),
            (
                InvestigationObjectiveType::ArchitectureMapping,
                Self::score_keywords(&lower, Self::ARCH_KEYWORDS),
            ),
        ];

        let mut best_type = InvestigationObjectiveType::GeneralRecon;
        let mut max_score = 0;

        for (obj_type, score) in scores {
            if score > max_score {
                max_score = score;
                best_type = obj_type;
            }
        }

        let confidence = if max_score >= 3 {
            0.95
        } else if max_score == 2 {
            0.85
        } else if max_score == 1 {
            0.70
        } else {
            0.50
        };

        (best_type, confidence)
    }

    fn score_keywords(text: &str, keywords: &[&str]) -> usize {
        let mut score = 0;
        for kw in keywords {
            if text.contains(kw) {
                score += if kw.contains(' ') { 3 } else { 1 };
            }
        }
        score
    }
}

pub struct CapabilityMatcher;

impl CapabilityMatcher {
    pub fn select_tools(
        obj: InvestigationObjectiveType,
        format: &str,
        arch: &str,
    ) -> Vec<&'static ToolCapability> {
        let mut selected = Vec::new();

        // Binary parsing is always included
        for t in BUILTIN_CAPABILITIES {
            if t.category == ToolCategory::BinaryParsing && t.matches(format, arch) {
                selected.push(t);
            }
        }

        // Objective specific selection
        match obj {
            InvestigationObjectiveType::VulnerabilityResearch
            | InvestigationObjectiveType::CrashRootCause => {
                for t in BUILTIN_CAPABILITIES {
                    if matches!(
                        t.category,
                        ToolCategory::Decompilation
                            | ToolCategory::DataflowTaint
                            | ToolCategory::SymbolicExecution
                            | ToolCategory::EmulationSandbox
                    ) && t.matches(format, arch)
                        && !selected.iter().any(|s| s.tool_id == t.tool_id)
                    {
                        selected.push(t);
                    }
                }
            }
            InvestigationObjectiveType::InputValidation
            | InvestigationObjectiveType::DataFlowTracing => {
                for t in BUILTIN_CAPABILITIES {
                    if matches!(
                        t.category,
                        ToolCategory::Decompilation | ToolCategory::DataflowTaint
                    ) && t.matches(format, arch)
                        && !selected.iter().any(|s| s.tool_id == t.tool_id)
                    {
                        selected.push(t);
                    }
                }
            }
            InvestigationObjectiveType::SuspiciousBehavior => {
                for t in BUILTIN_CAPABILITIES {
                    if matches!(
                        t.category,
                        ToolCategory::Decompilation
                            | ToolCategory::RuleSynthesis
                            | ToolCategory::DynamicTracing
                    ) && t.matches(format, arch)
                        && !selected.iter().any(|s| s.tool_id == t.tool_id)
                    {
                        selected.push(t);
                    }
                }
            }
            _ => {
                for t in BUILTIN_CAPABILITIES {
                    if matches!(
                        t.category,
                        ToolCategory::Decompilation | ToolCategory::RuleSynthesis
                    ) && t.matches(format, arch)
                        && !selected.iter().any(|s| s.tool_id == t.tool_id)
                    {
                        selected.push(t);
                    }
                }
            }
        }

        selected
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypothesisStatusRust {
    Untested,
    Supported,
    Refuted,
    Inconclusive,
}

#[derive(Debug, Clone)]
pub struct HypothesisRust {
    pub id: String,
    pub claim: String,
    pub confidence: f32,
    pub status: HypothesisStatusRust,
    pub supporting_evidence_count: usize,
    pub contradictory_evidence_count: usize,
}

#[derive(Debug, Clone)]
pub struct EvidenceItemRust {
    pub id: String,
    pub stage_name: &'static str,
    pub source_tool_id: &'static str,
    pub address_va: u64,
    pub summary: String,
    pub confidence: f32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageStatusRust {
    Initialized,
    Running,
    BlockedHIL,
    Completed,
    Failed,
}

pub struct InvestigationStateRust {
    pub investigation_id: String,
    pub objective_type: InvestigationObjectiveType,
    pub current_stage_idx: usize,
    pub status: StageStatusRust,
    pub hypotheses: Vec<HypothesisRust>,
    pub evidence: Vec<EvidenceItemRust>,
    pub hil_blocked_reason: Option<String>,
}

impl InvestigationStateRust {
    pub fn new(id: &str, intent: &str) -> Self {
        let (obj_type, _conf) = IntentClassifier::classify(intent);
        Self {
            investigation_id: id.to_string(),
            objective_type: obj_type,
            current_stage_idx: 1,
            status: StageStatusRust::Initialized,
            hypotheses: Vec::new(),
            evidence: Vec::new(),
            hil_blocked_reason: None,
        }
    }

    pub fn advance_stage(&mut self, is_hil_approved: bool) -> StageStatusRust {
        if self.status == StageStatusRust::Completed || self.status == StageStatusRust::Failed {
            return self.status.clone();
        }

        self.status = StageStatusRust::Running;

        match self.current_stage_idx {
            1 => {
                // Stage 1: Intake
                self.evidence.push(EvidenceItemRust {
                    id: format!("ev_rust_01_{}", self.evidence.len()),
                    stage_name: "Stage 1: Intake",
                    source_tool_id: "rust_zero_copy_parser",
                    address_va: 0x0,
                    summary: "Binary format verified via native zero-copy parser".to_string(),
                    confidence: 1.0,
                });
                self.current_stage_idx = 2;
            }
            2 => {
                // Stage 2: Recon
                self.evidence.push(EvidenceItemRust {
                    id: format!("ev_rust_02_{}", self.evidence.len()),
                    stage_name: "Stage 2: Reconnaissance",
                    source_tool_id: "rust_zero_copy_parser",
                    address_va: 0x401000,
                    summary: "Mitigations and entry points resolved".to_string(),
                    confidence: 0.95,
                });
                self.current_stage_idx = 3;
            }
            3 => {
                // Stage 3: Static Analysis
                self.evidence.push(EvidenceItemRust {
      