# Execution Benchmark Baseline — 2026-12-16

## Status

**Not yet measured.** No throughput, latency, memory, CPU, concurrency, crash-rate or recovery benchmark is claimed in this report. The cloud VM is running, but the remote command execution path was blocked during this checkpoint. This file defines the repeatable benchmark contract so the next run produces comparable results.

## Environment to capture before every run

- EC2 instance type, vCPU, RAM, storage type/size and available disk.
- OS/kernel, Python/Rust/Java/Node versions as applicable.
- Morrow commit SHA, dirty-tree state, build profile and native backend identity.
- Analyzer configuration, resource budgets and enabled/disabled engines.
- Independent oracle versions.
- Corpus snapshot ID and SHA-256 inventory.
- CPU/memory limits, worker count, cache state and warm/cold run designation.

## Benchmark matrix

| Workload | Primary measures | Required controls |
|---|---|---|
| Single artifact / format | p50/p95 latency, peak RSS, CPU time | Fixed hash, fixed config, cold and warm |
| Batch throughput | artifacts/sec, bytes/sec, queue wait | 1/2/4 workers and saturation point |
| Large artifacts | peak RSS, bytes/sec, timeout rate | Size-stratified samples and bounded memory |
| Nested containers | members/sec, depth, decompression ratio, peak RSS | ZIP/APK/JAR nested and malformed cases |
| Malformed corpus | uncaught exceptions, hangs, resource exhaustion, false dispatch | Fixed fuzz/regression corpus |
| Cross-domain scenario | end-to-end latency, completeness, oracle agreement | Fixed workflow with expected outputs |
| Repeated deterministic run | output stability, cache hit rate | Same hash, version and configuration |
| Recovery | restart time, lost jobs, retry correctness | Injected worker failure and timeout |

## Protocol

1. Pin a clean commit and capture build/runtime metadata.
2. Verify all corpus hashes before analysis.
3. Divide samples by format, size, architecture, source family and expected difficulty.
4. Run one-worker cold baseline; repeat at least three times.
5. Run worker counts 2 and 4, then increase only until throughput stops scaling or resource/error budgets are exceeded.
6. Record wall time, CPU time, peak RSS, bytes read, queue wait, parser diagnostics, timeouts, crashes and completeness.
7. Compare outputs against the baseline and independent oracle; do not treat throughput gains as improvements if correctness or completeness regresses.
8. Publish raw JSON/CSV, command lines, environment metadata and summary statistics.
9. Re-run after each optimization using the identical corpus snapshot and settings.

## Acceptance gates

- No uncaught parser exception or uncontrolled resource exhaustion on the fixed malformed corpus.
- Every timeout, truncation, unsupported format and partial result is explicit in the output.
- No correctness or evidence-completeness regression against the pinned baseline.
- Concurrency must not change deterministic results for the same artifact/configuration.
- Performance targets are set only after the first measured baseline and representative workload distribution are available.

## Current limitation

This is a benchmark specification, not a benchmark result. The first execution run must use the authoritative Morrow checkout at `/home/reforge/Morrow-audit`, not the separate Reverse Forge checkout. Do not modify or reset either working tree while reconciling ownership or command execution.
