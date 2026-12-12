# Runtime resource model and large-target I/O

This document records current implementation behavior and its limits. It is not a guarantee of hard isolation on every host platform.

## Resource isolation and large-target I/O

The analysis orchestrator enforces command-level cooperative budgets for CPU
time, wall time, serialized output, fact count, and recovered instruction count.
Built-in capabilities on POSIX additionally run in isolated worker processes.
The parent process validates the returned JSON envelope and output size before
publishing any facts. Worker timeout, cancellation, resource exhaustion, and
failure are distinct outcomes; incomplete worker facts are discarded.

Worker defaults are 120 seconds of CPU time, 150 seconds of wall time, 1 GiB
of additional address-space allowance above the worker's inherited baseline,
16 MiB of serialized output, and 64 MiB of file growth. The orchestrator
configures the worker CPU and wall limits from the active command budget and
uses the configured command output ceiling. OS limits are applied with
RLIMIT_CPU, RLIMIT_AS, and RLIMIT_FSIZE; these are process limits, not
cgroup/container guarantees. In particular, RLIMIT_AS limits virtual address
space rather than physical resident memory.

The current POSIX worker uses fork. Forking a multithreaded host process can
deadlock or interact poorly with native libraries, so this implementation
should not yet be treated as safe for every GUI or embedded runtime. Windows
and non-POSIX environments use the cooperative execution path. Custom or
injected commands also remain in-process unless explicitly registered for
isolation, preserving callback and caller-owned state semantics. A spawn-based
worker transport and stronger platform-specific memory containment remain
future work.

For target I/O, Morrow creates a private, SHA-256-verified snapshot. Small
targets (up to 256 MiB) use the in-memory cache. Large targets use aligned,
short-lived mmap windows for bounded range reads; each requested range is
copied out and its mapping is closed immediately. Chunk iteration does not
retain a full-file mapping. Legacy whole-buffer consumers can explicitly
promote the verified snapshot to a full-file mapping. This bounds mapped
working memory, but the snapshot is still a complete temporary-file copy of
the source. Parsers and adapters that require whole-buffer inputs have not all
been migrated to range-based access.
