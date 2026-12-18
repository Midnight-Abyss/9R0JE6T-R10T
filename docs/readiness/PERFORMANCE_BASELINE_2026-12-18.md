# Performance baseline - 2026-12-18

This record captures the first reproducible benchmark measurements for the
Execution gate (NQ-010). It is a dated point measurement on one host, not a
performance guarantee, and it deliberately does not diagnose the cause of the
wall-time gap it reports.

## Environment

- EC2 `t3a.large`: 2 vCPU, 7 GiB RAM, ap-south-1a
- Ubuntu 24.04, kernel `7.0.0-1021-aws` x86_64, glibc 2.39
- Python 3.12.3, Morrow checkout `fd61a9a` (main) with a local venv
- Static analysis only; `/bin/ls` and kernel modules are read as inert bytes

## Measurements

### Unified static-analysis benchmark (`morrow benchmark -i /bin/ls`)

Configuration: `--trials 3 --warmup 1`, objective `general`, `max_steps 100`.
Target: `/usr/bin/ls`, 142,312 bytes, SHA-256
`2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf`,
unchanged during the run.

| Run | Wall (ms) | CPU (ms) | Commands | Failures |
|---|---:|---:|---:|---:|
| First invocation | 38,977.7 | 1,485.0 | 21 | 0 |
| Repeated runs (mean) | 39,203.1 | 1,454.6 | 21 | 0 |

The wall/CPU ratio is approximately 26x: the pipeline spends the large
majority of its wall time waiting, not computing.

### Scaled runs (`--trials 1 --warmup 0 --max-steps N`)

| max steps | Wall (ms) | CPU (ms) | Commands |
|---:|---:|---:|---:|
| 1 | 442 | 11 | 1 |
| 5 | 3,538 | 50 | 5 |
| 10 | 34,059 | 431 | 10 |

Growth is strongly superlinear between 5 and 10 commands (3.5 s -> 34.1 s)
while CPU remains negligible. The commands in that window include the heavier
analysis stages (deep function analysis, VSA, taint), but their CPU cost does
not explain the wall time.

### Import cost (separate probe)

- Bare interpreter: ~47 ms
- `import reverse_forge.analysis_orchestrator`: ~308 ms
- `import reverse_forge.ebpf_engine`: ~279 ms

Import time does not explain the per-command wall cost.

### A/B experiment (`morrow ab-bench -i /bin/ls -n 3 --warmup 1`)

- Control (in-memory): mean 9.853 ms, p50 9.867 ms, p95 9.882 ms
- Treatment (streaming mmap): mean 11.010 ms, p50 11.001 ms, p95 11.044 ms
- Guardrail verification reported `FAILED (1 mismatches)`; the report's own
  decision line is "No Statistically Significant Difference (Inconclusive)".
  On this 0.14 MB target the streaming path is slower than in-memory.

## Observations (not conclusions)

- The dominant wall-time cost is waiting, and it grows superlinearly with the
  number of analysis commands.
- Candidate causes that remain uninvestigated: per-command worker spawn/IPC
  transport, supervision polling, or per-command scheduling/deadlines. No
  cause is claimed here; profiling `capability_worker.py` and the
  `analysis_orchestrator` supervision loop is required first.
- The A/B guardrail mismatch should be investigated before treating either
  path as the default for small targets.

## Limitations

- One host, 2 vCPU, uncontrolled OS page cache, 3 trials, no worker-concurrency
  variants (the CLI exposes no concurrency flag).
- Numbers are machine-specific point measurements; they do not establish
  production performance, regression-free optimization, or TRL evidence on
  their own.
