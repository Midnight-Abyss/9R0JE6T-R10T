# Phase 19 — Evidence-Driven Investigation Prioritization

Phase 19 adds a deterministic investigation queue after evidence-graph queries.

## Input evidence

The queue consumes only evidence already produced by earlier phases:

- object-to-API paths from Phase 18
- object-capacity correlation from Phase 16
- API role/risk metadata already present in the analysis state

## Ranking

Targets receive a deterministic score from:

- API operation weight
- capacity-correlation status
- evidence confidence
- path-length penalty

A POTENTIAL_CAPACITY_MISMATCH receives a stronger review weight than an
UNKNOWN_CAPACITY or ordinary bounded operation. Unknown evidence is retained
rather than silently discarded.

Results are deduplicated by target kind and evidence path, then sorted by
descending score with stable lexical tie-breaking.

## Pipeline

deep analysis → evidence graph → evidence queries → investigation queue → call-flow correlation → context → dossier

## Interpretation

The queue is an analyst triage mechanism. A high score is not a CVSS score,
vulnerability finding, exploitability claim, or proof of runtime data flow.

The queue does not introduce new pointer analysis, taint propagation, dynamic
execution, or exploit generation. Analysts should inspect the underlying
evidence before making a security conclusion.
