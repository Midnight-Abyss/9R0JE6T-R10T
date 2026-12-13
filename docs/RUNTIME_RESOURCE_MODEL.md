# Runtime resource model and large-target I/O

This document records implemented behavior and platform qualification limits. It is not a guarantee of identical hard isolation on every host.

## Worker process and publication contract

Built-in analysis capabilities run in fresh multiprocessing `spawn` workers on supported hosts. The parent preflights serialized input size, starts the child behind a gate, attaches it to the available OS containment boundary, and only then releases it to execute. The child receives a detached analysis-state snapshot rather than parent threads, callbacks, mmap handles, open snapshot files, or cached target bytes. It reopens and revalidates target input against the expected size and SHA-256.

The parent is the only publisher of analysis facts. Worker output is bounded JSON; the parent validates the envelope, declared facts, resource-budget consumption, and permitted state updates before publishing anything. Incomplete results are discarded. Worker timeout, cancellation, resource exhaustion, abnormal exit, and execution failure remain distinct outcomes. Non-importable or non-serializable callables fail closed; there is no fallback to `fork`.

Defaults are 120 seconds of CPU time, 150 seconds of wall time, 1 GiB of worker memory allowance, 64 MiB of serialized input, 16 MiB of serialized output, 64 MiB of file growth, and 64 processes. The orchestrator tightens CPU, wall, and output ceilings from the active command budget.

## Worker failure telemetry and memory-limit semantics

Isolated capability results retain worker telemetry on both success and failure. The
parent records terminal status, failure reason, elapsed wall time, PID/exit code,
spawn method, serialized input size, requested memory limit, containment mode,
and any available OS-level peak-memory/cgroup counters. Cancellation, wall timeout,
abnormal exit, CPU-limit termination, cgroup OOM, and containment-attach failure
therefore remain diagnosable in the command result even though partial facts are
discarded.

The field worker_memory_limit_bytes is the requested policy ceiling, not proof that
every platform enforced a physical-RSS cap. The field worker_memory_enforcement
distinguishes cgroup_v2_hard_limit, windows_job_object_hard_limit, and
rlimit_as_virtual_address_space_only. The last is an address-space ceiling and
must not be described as an RSS ceiling. Peak RSS can be unavailable after forced
termination; in that case the record explicitly says so rather than fabricating a
measurement. Containment cleanup errors are retained when the parent can observe
them.

These metrics improve failure analysis; they do not make unsupported platforms
equivalent to cgroup/Job Object hard containment. Production policy must still
require hard containment where the deployment threat model needs it.

## Linux cgroup v2 containment

On Linux, Morrow discovers a cgroup v2 hierarchy only when the memory controller is already enabled for child cgroups and the current process has permission to create and configure a private leaf group. It does not enable controllers or rewrite the parent cgroup's `cgroup.subtree_control`.

For each worker, the leaf group applies:

- `memory.max` at the configured worker memory ceiling;
- `memory.swap.max=0` when that control is available;
- `memory.oom.group=1`, so a memory OOM terminates the worker group together;
- `pids.max` at the configured process ceiling when the pids controller is already enabled.

The child is held behind a start gate until its PID has been moved into the cgroup. The parent collects `memory.peak`, `pids.peak`, and memory/pids event counters. OOM-killed workers are reported as resource exhaustion. In cgroup mode, `RLIMIT_AS` has extra virtual-address headroom so the cgroup memory ceiling remains the authoritative resident-memory limit. The parent cleans up remaining group members and removes the temporary leaf group. A worker-side parent-liveness guard also detects an abruptly lost parent, empties its cgroup where permissions allow, and terminates the worker process group.

The optional `MORROW_WORKER_CGROUP_ROOT` environment variable selects an already-delegated writable cgroup v2 directory. `MORROW_REQUIRE_CGROUP_V2=1` makes Linux worker startup fail closed when a usable memory controller cannot be acquired. Without a writable delegated hierarchy, the worker reports `rlimit_as_only`; this is not a physical-RAM limit. A cgroup memory limit is only active when the runtime reports `cgroup_v2_memory_pids` or `cgroup_v2_memory_only` in worker metrics.

The EC2 qualification host exposes memory and pids controllers at the cgroup root. A root-run worker was attached successfully and reported cgroup peak-memory/process metrics, with no leftover worker cgroup. The ordinary `reforge` account does not have write access to that root hierarchy, so its normal test runs use the explicit `rlimit_as_only` fallback. Production service deployment needs its own writable delegated subtree; do not run the analysis service as root merely to obtain cgroup access.

## Windows Job Objects

The Windows worker path uses a Job Object configured with process and job memory ceilings, process/job CPU-time ceilings, an active-process limit, and kill-on-job-close behavior. The parent assigns the spawned process to the Job Object before releasing the start gate. Closing or terminating the job also contains descendant processes.

This adapter is implemented but was not runtime-qualified on a Windows host in this Linux EC2 increment. Windows CI must verify assignment under nested-job restrictions, memory/CPU limit behavior, descendant cleanup, and handle closure before this path is considered production-qualified. If Job Object creation or assignment fails, worker startup fails rather than silently running without the boundary.

## POSIX fallback and remaining limits

On POSIX hosts without usable cgroup v2 delegation, workers still receive `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, and disabled core dumps. `RLIMIT_AS` limits virtual address space, not physical resident memory. Parent wall-clock deadlines remain active. The worker starts a separate process group and watches its original parent PID; parent loss, cancellation, timeout, and final cleanup terminate the group, including descendants that outlive the worker entry process.

Custom or injected commands remain in-process by default to preserve callback and caller-owned state semantics. They do not receive the worker process boundary unless explicitly registered for isolation. File-growth enforcement on Windows and equivalent hard memory containment on macOS remain open qualification items.

## Large-target I/O

For target I/O, Morrow creates a private, SHA-256-verified snapshot. Small targets (up to 256 MiB) use the in-memory cache. Large targets use aligned, short-lived mmap windows for bounded range reads; each requested range is copied out and its mapping is closed immediately. Chunk iteration and section-relative reads do not retain a full-file mapping. Section APIs validate raw file offsets and sizes against the immutable target size; virtual-only or malformed section ranges are rejected. The unified string-extraction command now scans file-backed sections in 1 MiB chunks, preserves printable strings across chunk boundaries, and caps total section bytes at 64 MiB per command. If no valid normalized section ranges are available, it explicitly falls back to a 2 MiB header-prefix scan. The unified xref command now reads at most a 512-byte entry-point code window plus at most 40 bytes per RIP-relative target preview. It validates entry offsets/section ranges through the snapshot range API, avoids constructing a second whole-file BinaryIntelEngine, and emits xref_scan metadata. A header-prefix fallback is explicitly bounded_partial; a successful entry-point scan is complete only for that 512-byte window, not for the whole executable section or binary. Legacy whole-buffer consumers can still promote the verified snapshot to a full-file mapping. This bounds resident working memory only insofar as pages remain demand-paged; the virtual mapping spans the complete target, and the snapshot is still a complete temporary-file copy of the source. The unified capability-correlation command consumes the parsed import table and bounded string facts rather than constructing a second BinaryIntelEngine over the complete target. It emits capability_scan status: only a complete_for_selected_ranges string scan can yield that status; a truncated, missing, or unknown string scan yields bounded_partial. Positive matches remain available as evidence, but absent matches from a partial scan are not a complete negative conclusion. The unified function-indexing command consumes the verified read-only mapping for large targets and now caps disassembly work at 64 MiB total, 1 MiB per candidate function, and 10,000 processed candidates. It publishes function_scan metadata (complete or bounded_partial, bytes scanned, processed/candidate counts and limits) so a capped result is not represented as exhaustive. Its ELF64 metadata parser additionally caps the section-name table at 4 MiB, each linked symbol string table at 16 MiB, aggregate materialized string tables at 32 MiB, section names at 1 KiB and symbol names at 4 KiB; linked string tables are cached by section index to avoid repeated copies. Existing section, symbol, relocation, dynamic-entry and PLT count/scan ceilings remain in force. Exceeding a metadata ceiling invalidates the entire ELF index and reports bounded_incomplete rather than publishing a partial symbol/relocation map. These limits do not yet make every standalone ELF analyzer range-backed: VSA memory-table construction, standalone BinaryIntelEngine initialization, and several standalone format analyzers retain separate whole-buffer paths.


## VSA immutable-image input (2026-12-13)

The unified VSA command now obtains its ELF input through
AnalysisState.read_target_buffer() with a 512 MiB input ceiling. Targets above
the in-memory cache threshold use the existing SHA-256-verified private
snapshot and read-only mmap rather than allocating a second target-sized
Python bytes object. The ELF parser continues to enforce its independent
program-header, section, symbol, relocation, and string-table limits; immutable
pointer-table extraction remains capped at 1 MiB and 65,536 entries by default.

This is mmap-backed whole-file addressability, not a claim that the parser is
fully range-native: the virtual mapping spans the file, snapshot creation still
copies the source to temporary storage, and parser metadata/table reads remain
bounded by their existing structural ceilings. Targets above 512 MiB are
reported unavailable for this VSA memory-image path. No target process is
executed and no loader state is inferred.


## Investigation workflow prefix scope (2026-12-13)

The nine-stage investigation workflow deliberately uses bounded prefix inputs
for several legacy BinaryIntelEngine and emulation consumers (1 MiB, 4 MiB, or
8 MiB depending on the stage). Those consumers are not yet range-native. The
workflow now records a per-stage analysis_scopes entry containing the actual
bytes read, target size, prefix/complete mode, truncation flag, and covered
range. Evidence confidence is reduced for prefix-limited recon/static results;
Stage 6 records the emulation input scope; Stage 8 findings carry their scan
scope and an empty result is explicitly not proof of absence in an unscanned
suffix. Stage 9 deliverables retain the original target SHA-256 separately
from the digest of the analyzed input and export all stage scopes.

Each bounded read compares descriptor identity/size/mtime before and after the
read and fails if the opened file changes during that operation. This is a
scope-integrity improvement, not a replacement for the complete immutable
snapshot binding used by the unified orchestrator. Full-file, range-native
investigation analysis remains future work.


## Legacy CLI materialization ceiling (2026-12-13)

Legacy CLI commands that require a whole-file bytes object now share a
256 MiB input ceiling. The reader checks the opened file size before
materialization, reads at most the configured ceiling plus one byte, and
compares device/inode/size/mtime before and after the read. Oversized or
mutating inputs fail closed with a message directing users to a range-aware or
streaming workflow. This is an explicit compatibility boundary, not a claim
that all 256 MiB inputs fit within a 256 MiB process RSS budget: parser and
analysis allocations can multiply the input footprint. The unified
orchestrator retains its separate per-command budgets and mmap/range APIs.


## Process peak-RSS telemetry

The parent collects memory.peak, pids.peak, and memory/pids event counters. On supported POSIX platforms, the worker also reports process ru_maxrss as worker_peak_rss_bytes, with an explicit source/unit label (KiB on Linux; bytes on macOS/BSD). Platforms whose ru_maxrss units are not established report the metric as unavailable rather than guessing. This is a process high-water mark, not a per-command allocation total; cgroup memory.peak remains the stronger worker-group metric when available. OOM-killed workers may not return process-level telemetry; cgroup event counters identify an OOM only when those counters are available.


## Range-backed function indexing (2026-12-13)

The unified function-index and deep-function commands now pass the immutable
snapshot range reader into WholeBinaryFunctionIndexer. Function code windows,
entry stubs, bounded C-string evidence, GOT slots, and hex-view bytes are
retrieved through validated offset/length reads. Each request inherits
cooperative cancellation, snapshot identity, and per-command read/materialized
byte accounting. Discovery remains capped at 64 MiB total and 1 MiB per
function. ELF header/table metadata parsing still uses the read-only buffer
interface, and snapshot creation still copies the complete source to temporary
storage. These changes reduce secondary code-slice materialization; they do
not make every parser range-native or eliminate the initial snapshot copy.

Cached mmap access is charged against each requesting command's target-read
budget. It is not charged as a Python byte allocation because the mapped view
is file-backed; OS page residency remains governed by the worker's platform
containment mode rather than this logical counter.


### ELF parser range reads and VSA pointer-table evidence

The ELF64 x86-64 parser now obtains identification/header fields, program and section headers, dynamic entries, symbol/relocation entries, and PLT scan windows through the validated snapshot range reader. Section-name and symbol string tables remain explicitly bounded materializations under existing parser budgets. The immutable pointer-table builder continues to read only bounded aligned slots and inherits snapshot identity, cancellation, and per-command byte accounting through that same reader. The VSA engine consumes the resulting bounded evidence table; it does not receive a raw image buffer. This does not yet make every ELF consumer or every binary-format parser range-native.


## Small-target range-read accounting

A first bounded range read against a small target may populate the complete in-memory
bytes cache (up to the configured cache threshold). The resource budget therefore
charges the full source read and full retained cache allocation, in addition to the
requested range copy. Subsequent range reads served from that cache charge only the
requested range and its returned allocation. Large-target range reads continue to
charge the initial verified snapshot copy once and each returned window separately.
This keeps accounting aligned with actual materialization rather than treating a
small range request as proof that only that many source bytes were read.


## PE and Mach-O parser range reads

The unified binary-identification command passes `AnalysisState.read_target_range` into PE32/PE32+ and Mach-O parsers. Parser structure reads validate offset/length arithmetic before invoking the callback and require an exact-length result. PE section and file entropy are computed in 64 KiB windows rather than materializing section-sized byte strings. Mach-O fat slices use memoryview subranges and translate nested parser reads back to the parent snapshot; they do not copy the complete slice. Classic dyld streams remain capped at 4 MiB, symbol string-table materialization is capped at 16 MiB, and embedded entitlement XML is capped at 4 MiB. These limits are parser payload bounds, not claims that every downstream consumer is range-native.


## ELF analyzer range reads

The unified binary-identification command passes the verified snapshot range reader and cooperative cancellation callback into ELFAnalyzer. ELF identification/header fields, program and section records, dynamic entries, and symbol records are read as exact-length ranges. Interpreter strings are capped at 4 KiB, section-name tables at 4 MiB, and dynamic/symbol string tables at 16 MiB. File and section entropy are accumulated in 64 KiB windows over at most the first 16 MiB of each requested region, avoiding section-sized byte-string materialization. Bytes-only standalone construction remains supported. The analyzer still receives a length/addressable target object, and other BinaryIntelEngine operations remain whole-image consumers; snapshot creation still copies the complete source to temporary storage.


## Range-backed pattern search

AnalysisOrchestrator.smart_query passes the session's verified snapshot range reader into BinaryIntelEngine. ASCII, UTF-16LE and wildcard-hex searches operate over 64 KiB windows and retain only the pattern-sized overlap needed to detect matches spanning a window boundary. The scanner fetches exact-length match and context ranges and checks cancellation between windows; malformed or short callback results fail closed. This reduces additional whole-image scan materialization, while BinaryIntelEngine still retains the target's addressable bytes/mmap view and other dossier engines may still consume full buffers. Per-command target-read and returned-allocation accounting remains enforced by AnalysisState.read_target_range.


## Range-only function-index consumers (2026-12-13)

The unified function-index and deep-function commands now construct
WholeBinaryFunctionIndexer with an empty backing buffer, the verified logical
target size, and AnalysisState.read_target_range. The indexer validates all
offsets against the logical size and copies only requested exact-length ranges.
The VSA immutable pointer-table path follows the same model and no longer asks
for a whole-file mmap; deep call-site pointer previews are bounded 8-byte
reads. Legacy callers that supply bytes or mmap remain supported. The 512 MiB
VSA eligibility limit, 64 MiB function-discovery budget, and existing per-
function ceilings remain unchanged. This does not eliminate the initial
source-to-snapshot copy or the full-buffer dependency in binary identification
and other legacy engines.


### Range-backed binary identification

The unified `identify_binary` command now probes a bounded 64-byte prefix and passes the verified snapshot range reader plus the logical target size into ELF, PE, and Mach-O metadata parsers. Parser address-space bounds use the complete target size while fixed headers, tables, strings, and entropy samples are fetched through exact-length bounded reads. Fat Mach-O slice validation and PE extended-header probing use the same logical-size/range contract. Bytes-based standalone APIs remain compatible. This removes the orchestrator's unconditional whole-target buffer request for metadata identification; it does not remove the initial verified source-to-snapshot copy, nor does it make non-ELF/PE/Mach-O legacy format handlers range-native.


### Bounded standalone intelligence dossier

`BinaryIntelEngine.get_range_backed_dossier()` provides a separate, explicitly scoped dossier for range-backed targets. It accepts a verified target digest, caps string-scan bytes (maximum 16 MiB) and per-category evidence counts, and reports exact scan coverage and omitted specialist-engine work. It never represents an incomplete prefix as the complete artifact. The legacy `get_full_dossier()` rejects prefix-plus-range instances instead of silently producing truncated size/hash/whole-image specialist results; callers with complete bytes retain the existing rich dossier behavior.

The standalone CLI `dossier` path now snapshots its source to a private `TemporaryFile` using bounded 1 MiB reads while computing SHA-256. It compares device, inode, size, modification time and change time before/after the copy, and rejects a changed or over-limit source. The range callback enforces integer, non-negative, overflow-safe bounds and exact-length reads. The CLI keeps only a 64-byte probe prefix plus the bounded string-scan allocation in memory; the default snapshot ceiling is 8 GiB. This is disk-backed staging, not zero-copy source access, and it consumes temporary storage proportional to target size.


### Range-backed ZIP/APK triage

Archive triage now exposes `triage_container_range(read_range, target_size)` for ZIP/APK inputs. A seekable read-only facade services ZIP central-directory and member reads directly from the verified snapshot range API. Member decompression remains chunked and subject to existing per-member, aggregate-uncompressed, entry-count, and compression-ratio budgets. No archive-wide byte buffer is created. Other container formats remain explicitly unsupported by this range entry point and return incomplete-coverage metadata; they do not silently fall back to whole-image reads.


## Windows Job Object qualification

On Windows, isolated capability workers use a Job Object configured with per-process and aggregate job memory ceilings, per-process and aggregate user CPU-time ceilings, an active-process ceiling, and kill-on-close. The adapter attaches the spawned worker before releasing its parent-controlled start gate; attachment failure prevents worker execution.

Worker resource snapshots expose the effective configured process-memory limit, job-memory limit, active-process limit, limit flags, and peak process/job memory. These are configuration and peak-use observations, not a guarantee that every Windows resource metric is available after forced termination.

The dedicated `windows-worker-containment` CI job runs on `windows-latest` and exercises real process assignment, effective-limit inspection, explicit job termination, and kill-on-close cleanup. Commit `591b17b84625caabbb6b616b1feb18652995af8a` passed this gate in [Hardened CI run 49150616453](https://github.com/Midnight-Abyss/9R0JE6T-R10T/actions/runs/49150616453): 4 tests passed and 5 Linux-only tests were skipped. This qualifies the tested Job Object behaviors on the hosted Windows Server 2025 runner; it does not establish Windows file-growth containment, every Windows native-adapter path, or behavior on all Windows editions and policies.


Windows cleanup is deliberately two-layered: the adapter explicitly invokes `TerminateJobObject` during close, then closes the handle while `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` remains configured. This makes worker-descendant termination an explicit cleanup action rather than relying solely on final-handle semantics.


## Windows worker temporary-scratch growth guard

On Windows, each isolated capability worker receives a private temporary directory, and the parent polls regular-file sizes while the worker is active. The worker is terminated through its Job Object after the observed total exceeds `WorkerLimits.file_bytes`; the parent also checks the directory after the worker exits to catch fast writes. Telemetry reports `worker_file_growth_enforcement=windows_temp_scratch_polling`, the configured ceiling, and the largest observed total.

This is best-effort containment for writes routed through the worker's redirected temporary directory. Polling can observe an overrun after it occurs, and explicit writes to arbitrary absolute paths are outside this guard. It must not be described as a hard Windows filesystem quota. POSIX workers continue to use `RLIMIT_FSIZE`, which limits individual file sizes rather than aggregate directory usage.

## Native adapter process isolation (2026-12-14)

Built-in native FFI operations are dispatched through the existing isolated
capability-worker runtime by default. The parent sends a small operation name
and bounded byte/scalar arguments; the worker loads and validates the selected
native backend, invokes the ABI, and returns only JSON-safe values. The parent
checks type and domain bounds before returning a native result to callers.
Raw pointers, `ctypes` objects, and library handles never cross the IPC
boundary.

The native benchmark operation runs a bounded batch inside one worker so its
reported primitive timings exclude process startup. The parent-side elapsed
worker time remains available separately in native worker metrics.

The isolated operation set is entropy, FLIRT CRC-16, FNV-1a-64, micro-visor,
P-Code decompilation, and the optional Rust intent classifier. Worker CPU,
wall, memory, input, output, process and platform containment settings are
bounded. If the process exits without a result, times out, is cancelled, or
otherwise fails, native execution is quarantined for the remainder of the
parent process and the API uses its Python fallback where available. This
avoids repeatedly invoking a potentially unstable native library.

`MORROW_NATIVE_ISOLATION=0` disables the process boundary for development and
tests only; it is unsafe for hostile or untrusted native artifacts. Direct
calls to the low-level `ensure_compiled()` and `_validate_abi()` developer
interfaces still load/invoke the library in the calling process; production
runtime paths and release C-fallback validation use the isolated worker. The
worker shares the parent's OS identity and is not a filesystem, network, token,
or kernel sandbox. Windows temporary-scratch polling remains best-effort rather
than a hard filesystem quota, and non-cgroup POSIX memory enforcement remains
an address-space limit rather than an RSS guarantee.