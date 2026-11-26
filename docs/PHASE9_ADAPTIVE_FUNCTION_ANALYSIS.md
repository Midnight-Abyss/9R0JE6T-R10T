# Phase 9 — Adaptive Function Analysis

Phase 8 established dependency-driven binary-wide orchestration. Phase 9 adds the
first feedback loop that changes what gets analyzed next based on accumulated evidence.

## Flow

binary -> metadata / strings / functions / capabilities / xrefs
      -> evidence scoring
      -> prioritized functions
      -> bounded multi-IR function analysis
      -> updated context

The prioritizer uses deterministic evidence: entry/main/export status, call density,
function names, resolved xrefs, and API/capability indicators. It selects at most
12 functions per run.

This is deliberately not an LLM-controlled execution loop. The state and command
registry remain authoritative.

The next architectural step can add analyst objectives such as network, persistence,
credential-access, or vulnerability-research and alter scoring weights without
changing the execution engine.

Only static function analysis is added. No target process execution is introduced.
