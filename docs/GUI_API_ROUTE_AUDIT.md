# Morrow GUI API Route Inventory and Trust-Boundary Audit

**Snapshot:** source-code checkpoint `155d25faeda52816bf4bfa5387c7a90d9ae0a301`  
**Source:** `reverse_forge/gui_server.py`  
**Status:** static source inventory; not a live deployment assessment and not a declaration that every route is secure.

## Scope and counting

The handler contains 11 explicit POST branches and 34 explicit GET branches. Four paths are present under both methods because their legacy GET form is retained only as a 405 rejection stub:

- `/api/pipeline`
- `/api/cloud/sync`
- `/api/force-exec`
- `/api/debug`

That produces **41 unique API paths**, plus `/` and `/index.html`. The 34 GET branches include those four rejection stubs; the effective read surface has 30 GET routes.

## Shared ingress controls

### GET

- Trusted-origin validation runs before route dispatch.
- API reads are default-deny: every `/api/*` route requires a cryptographically verified bearer principal except `/api/status` and `/api/capabilities`.
- The four legacy mutation GET paths above bypass the auth preflight only to return 405; they must remain side-effect free.
- `/api/jobs` additionally binds the lookup to `owner_uid` and `tenant_id`.
- `/api/investigate/status` additionally requires exact owner UID and tenant equality.

### POST

- Trusted-origin validation runs before route dispatch.
- `Content-Length` must be positive and no greater than the 32 MiB global upload ceiling.
- Control routes (`investigate/compile`, `investigate/start`, `investigate/approve`, `pipeline`, `cloud/sync`, `force-exec`, `debug`) are limited to 64 KiB.
- Investigation compile/start, pipeline, cloud sync, force-exec and debugger control require verified authentication in the common ingress path. Start, pipeline, cloud sync, force-exec and debugger additionally require modify-capable role.
- Upload, annotation, project import, patch and HIL approval have route-local authentication/authorization checks.
- Force-exec and patch retain central scope and signed approval-grant checks.

These are source-level observations. Trusted-origin validation is not authentication. The standalone Rust HTTP server has a separate loopback-only deployment contract and is not covered by this Python handler inventory.

## POST route inventory

| Path | Ingress/route controls observed | Remaining assessment |
|---|---|---|
| `/api/investigate/compile` | Verified bearer principal; 64 KiB body cap; target path validation | Input schema fuzzing, target disclosure, CPU budget, compile/plan provenance |
| `/api/investigate/start` | Verified principal; analyst/lead modify role; 64 KiB cap; target validation; owner/tenant binding | Duplicate submissions, queue admission, per-principal concurrency, cancellation, resume ownership |
| `/api/investigate/approve` | Route-local verified principal and role; 64 KiB cap; signed approval grant | Single-use/replay, principal/tenant/target binding, expiry and TOCTOU |
| `/api/pipeline` | Verified principal; modify role; 64 KiB cap; target validation; POST-only | Job owner binding, per-target concurrency, work budgets, cancellation and audit record |
| `/api/cloud/sync` | Verified principal; modify role; 64 KiB cap; target validation; POST-only | Tenant/path binding, remote data minimization, replay/idempotency, bounded payload |
| `/api/force-exec` | Verified principal; modify role; 64 KiB cap; target validation; central scope and signed HIL grant | Grant replay, target hash binding, CPU/memory ceiling, concurrent invocation and complete audit evidence |
| `/api/debug` | Verified principal; modify role; 64 KiB cap; POST-only | Debugger session ownership, shared-state races, target binding, command allowlist and cancellation |
| `/api/upload` | Route-local verified principal and role; global 32 MiB body ceiling | Filename/path handling, content-type ambiguity, archive bombs, atomic writes, per-user storage quotas |
| `/api/annotate` | Route-local verified principal and role; explicit target and address validation; principal-scoped project binding | Annotation size/encoding, concurrent update integrity, audit provenance |
| `/api/project/import` | Route-local verified principal and role; target validation; import stored under tenant + user + target digest | Import schema limits, decompression/JSON resource bounds, transaction atomicity |
| `/api/patch` | Route-local verified principal and role; target validation; central scope and signed approval grant | Patch format validation, TOCTOU/hash binding, rollback integrity, audit completeness |

## GET route inventory

All routes below require a verified principal by the shared default-deny guard unless marked public or 405-only.

| Path | Access classification | Path/ownership observations | Remaining assessment |
|---|---|---|---|
| `/api/status` | Public metadata | No target path | Minimize host/runtime fingerprinting; truthful status only |
| `/api/capabilities` | Public metadata | Registry catalog | Ensure unwired/policy-blocked tools are not represented as executable |
| `/api/cloud/status` | Authenticated | Route-local verified principal | Tenant/account disclosure and response minimization |
| `/api/jobs` | Authenticated, owner + tenant bound | Exact `owner_uid` and `tenant_id` lookup | Output redaction, job expiry, response size and pagination |
| `/api/investigate/status` | Authenticated, owner + tenant bound | Exact owner UID and tenant equality | State/evidence redaction, large-result bounds and terminal-state consistency |
| `/api/function` | Authenticated | `_extract_and_validate_path` | Per-user target scope, address bounds, disassembly work budget |
| `/api/native-rust` | Authenticated | No route-local path validation observed in branch | Command allowlist, target binding, native worker isolation and resource ceilings |
| `/api/pcap` | Authenticated | `_extract_and_validate_path` | Capture size, packet-count and parser budgets; malformed corpus |
| `/api/imhex` | Authenticated | `_extract_and_validate_path` | Pattern/input limits, CPU budget and output bounds |
| `/api/rust-bench` | Authenticated | No route-local target validation observed in branch | Benchmark target binding, concurrency and runtime limits |
| `/api/force-exec` | 405-only legacy method | No GET execution | Preserve side-effect-free 405 response |
| `/api/decompile-fuse` | Authenticated | `_extract_and_validate_path` | Input size, engine fan-out, output size and cancellation |
| `/api/memory-dump` | Authenticated | `_extract_and_validate_path` | Dump size, parser budgets, sensitive data exposure |
| `/api/yara` | Authenticated | `_extract_and_validate_path` | Rule size, scan budget, result cap and false-negative scope |
| `/api/bridge` | Authenticated | Validated target; project annotations are loaded through tenant + user + target binding | Adapter command surface, external process isolation and output limits |
| `/api/container` | Authenticated | `_extract_and_validate_path` | Archive depth, decompression ratio, member count and aggregate size |
| `/api/emulate` | Authenticated | `_extract_and_validate_path` | Explicit HIL boundary, execution budget and target identity |
| `/api/bytecode` | Authenticated | `_extract_and_validate_path` | Bytecode parser budgets, recursion and output bounds |
| `/api/config-extract` | Authenticated | `_extract_and_validate_path` | Secret-handling, output redaction and scan limits |
| `/api/vulns` | Authenticated | `_extract_and_validate_path` | Evidence provenance, output limits and candidate-vs-confirmed semantics |
| `/api/project/export` | Authenticated | Validated target; project state scoped by tenant + user + target digest | Export path traversal and data minimization |
| `/api/project/state` | Authenticated | Validated target; reads only the request principal's project state | Response redaction, object lifecycle and explicit project ACLs |
| `/api/export-header` | Authenticated | Validated target; exports only the request principal's project header | Output size and response redaction |
| `/api/load` | Authenticated | `_extract_and_validate_path` | File identity/TOCTOU, size cap and project ownership |
| `/api/analyze` | Authenticated | `_extract_and_validate_path` | CPU/wall-time budget, cancellation and response limits |
| `/api/hex` | Authenticated | `_extract_and_validate_path` | Offset overflow, range bounds and output row limits |
| `/api/cfg` | Authenticated | `_extract_and_validate_path` | Block/edge ceilings, graph output bounds and cancellation |
| `/api/pipeline` | 405-only legacy method | No GET pipeline dispatch | Preserve side-effect-free 405 response |
| `/api/inspect` | Authenticated | `_extract_and_validate_path` | Offset/range validation, target scope and response limits |
| `/api/query` | Authenticated | `_extract_and_validate_path` | Query length, pattern complexity, CPU budget and result caps |
| `/api/debug` | 405-only legacy method | No GET debugger control | Preserve side-effect-free 405 response |
| `/api/canvas` | Authenticated | No route-local path validation observed in branch | Input schema, object size, CPU/memory budget and session ownership |
| `/api/decompile` | Authenticated | `_extract_and_validate_path` | Decompiler fan-out, output limits, cancellation and evidence provenance |
| `/api/cloud/sync` | 405-only legacy method | No GET synchronization | Preserve side-effect-free 405 response |

## Implemented P0 refinement — project workspace isolation

At source checkpoint `0c0ee3f1d544390a40893be48cd329bf9670f667`, the legacy GUI's shared class-level active project was replaced with a request-local project binding and a registry keyed by the tuple `(tenant_id, uid, target_sha256)`.

- A verified principal with non-empty tenant and user identifiers is required before a project can be bound.
- The same target opened by different users or tenants receives distinct `ProjectWorkspaceDB` instances.
- Different target digests under one principal remain distinct projects.
- The project import path writes to the same principal-scoped key.
- Project state and C-header export now validate/bind the requested target before reading project data.
- Function analysis, bridge export and whole-target analysis bind their annotation context to the authenticated principal and target.

Regression coverage was added for same-principal reuse, cross-user isolation, cross-tenant isolation, different-target isolation and unauthenticated binding rejection. These tests are committed; hosted execution for this incremental commit has not yet been observed. This closes the identified shared-project-state exposure in the covered code paths, not the complete route audit.


## Latest route-drift regression

At checkpoint `155d25faeda52816bf4bfa5387c7a90d9ae0a301`, `tests/test_phase43_gui_read_auth.py` additionally parses the handler's GET route literals and compares them with the explicit protected/public/405 route sets. A new GET API branch therefore causes the test to fail until its access classification is reviewed. This check detects inventory drift; it does not prove route-local object authorization or resource safety.

## Prioritized execution queue

### P0 — Close the trust boundary

1. Generate a machine-readable route manifest from source and bind every route to its auth policy.
2. Add table-driven tests for unauthenticated, invalid token, insufficient role, cross-user, cross-tenant, malformed, oversized, valid-owner and cancelled cases.
3. Verify owner/tenant/target binding on every job, project, export and analysis object; do not rely on authentication alone to prevent BOLA.
4. Add per-route CPU, wall-time, concurrency, parser-depth, output and cancellation budgets.
5. Verify all path-bearing routes against traversal, symlink, hard-link, race and file-replacement cases.
6. Verify error redaction and audit provenance for every state-changing route.

### P1 — Contract and integration parity

1. Ensure API-triggered analysis uses the same bounded controller, capability registry and policy enforcement as CLI execution.
2. Align response states for complete, partial, blocked, uncertain, cancelled, failed and resumable operations.
3. Keep GET mutation stubs at 405 and add explicit no-side-effect regressions.
4. Validate GUI credential lifetime, CSP/security headers and trusted-origin parsing.

### P2 — Operational qualification

1. Fuzz JSON and binary request boundaries.
2. Measure worst-case request cost under bounded concurrency.
3. Verify clean shutdown and cancellation of background jobs.
4. Validate the route manifest against the handler source in CI to detect route drift.

## Proof standard

A route is not marked closed because it contains an authentication check. Closure requires a verified identity, correct object/tenant authorization, target scope, bounded resource use, safe error behavior, cancellation semantics, and positive/negative integration evidence. This document is a source-derived assessment queue, not a vulnerability report or a live deployment certification.
