# Phase 11 — Interprocedural Evidence Tracing

Phase 11 extends objective-aware function prioritization into a bounded call-graph
and source/sink evidence correlation stage.

## Pipeline

`deep_analyze_functions` → `correlate_function_flows` → `build_context`

The correlation stage consumes decoded per-function `called_functions` and
RIP-relative `referenced_strings` from the existing function indexer.

## Produced facts

- `function_relationships`: resolved internal calls and external/unresolved call
  observations, with evidence type and confidence.
- `function_api_evidence`: objective-specific API calls classified as potential
  sources or sinks.
- `source_sink_paths`: candidate paths between functions containing source and
  sink calls, when the selected-function call graph has a directed path.
- `function_string_context`: strings referenced by each analyzed function.
- `relationship_summary`: bounded counts and explicit limitations.

The context packet includes the call-edge and candidate-path summary.

## Interpretation limits

This is static call-graph reachability, not dynamic taint analysis. A path does not
prove that data from a source reaches a sink, that a branch is feasible, or that a
function executes. Indirect calls, stripped symbols, incomplete boundaries, and
unselected functions can cause missing edges. String references are context only;
they are not labeled tainted input.

The graph is bounded to the functions selected for deep analysis. All relationships
carry evidence descriptions and confidence labels. No target execution is added.
