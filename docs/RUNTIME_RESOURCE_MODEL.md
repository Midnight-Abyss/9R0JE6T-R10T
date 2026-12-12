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
of additional address-space allowance above the worker's fresh-process baseline,
64 MiB of serialized input, 16 MiB of serialized output, and 64 MiB of file growth. The orchestrator
configures the worker CPU and wall limits from the active command budget and
uses the configured command output ceiling. OS limits are applied with
RLIMIT_CPU, RLIMIT_AS, and RLIMIT_FSIZE; these are process limits, not
cgroup/container guarantees. In particular, RLIMIT_AS limits virtual address
space rather than physical resident memory.

The POSIX worker uses the multiprocessing spawn start method. Each capability
runs in a fresh interpreter; the parent preflights serialized input size, and
the child receives a detached analysis-state snapshot rather than inherited
threads, callbacks, mmap handles, or open snapshot files. The worker reopens
and revalidates target bytes against the expected size and SHA-256. IPC is
bounded in both directions, and the parent alone validates and publishes facts.
There is no silent fallback to fork: non-importable or non-serializable runners
fail closed. Windows and non-POSIX environments retain the cooperative path
until equivalent OS resource enforcement is implemented. Custom or injected
commands remain in-process by default to preserve callback and caller-owned
state semantics.

For target I/O, Morrow creates a private, SHA-256-verified snapshot. Small
targets (up to 256 MiB) use the in-memory cache. Large targets use aligned,
short-lived mmap windows for bounded range reads; each requested range is
copied out and its mapping is closed immediately. Chunk iteration does not
retain a full-file mapping. Legacy whole-buffer consumers can explicitly
promote the verified snapshot to a full-file mapping. This bounds mapped
working memory, but the snapshot is still a complete temporary-file copy of
the source. Parsers and adapters that require whole-buffer inputs have not all
been migrated to range-based access.
