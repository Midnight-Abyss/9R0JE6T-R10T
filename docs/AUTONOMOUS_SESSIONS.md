# Autonomous investigation sessions

This document describes local persistence, safe resume, replay classification, and bounded failure recovery.

## Autonomous session persistence and resume

The unified static investigation controller persists sessions locally in
SQLite/WAL at ~/.local/share/morrow/sessions.sqlite3 by default. Set
MORROW_SESSION_DB to choose another local database. Checkpoints are SHA-256
verified and session events are hash-chained. Session records and checkpoint
history can be loaded by a new controller instance.

Partial investigations can resume at the last completed command boundary. The
resume path revalidates the canonical target path, SHA-256, and size, then
rebuilds the current command registry and static-only policy; executable
callables are never deserialized. A schema-v2 checkpoint is bound to the
normalized intent, capability-registry digest, execution-policy digest, tenant,
and allowed-root scope. Resume is rejected when any binding differs. Legacy
schema-v1 sessions remain readable for history but cannot be resumed because
they do not carry the complete binding set. The writer and reader both enforce
the embedded schema, bounded finite-JSON payload, and checkpoint integrity.

Before dispatch, Morrow persists a command-intent event containing an attempt
identifier, replay classification, and descriptor digest. After the runner
returns, it persists the result checkpoint and then the matching outcome event.
On restart, an in-flight command is reconciled against that journal and the
latest result checkpoint. Only a command whose current descriptor and explicit
safe_repeat_read_only policy match the recorded intent may be repeated.
Unknown/custom command behavior remains reconcile_required and blocks
automatic replay; a completed state checkpoint with a missing outcome event is
closed from the durable result without rerunning the command.

Morrow does not claim exactly-once execution or hard cancellation in the middle
of an in-process command. The replay classification is part of the capability
digest, and an invalid event chain or changed command descriptor fails closed.

The controller API is available directly:

~~~python
from reverse_forge.investigation_controller import UnifiedInvestigationController

controller = UnifiedInvestigationController()
partial = controller.run(
    intent="Perform static vulnerability research",
    target="/path/to/authorized-target",
    max_steps=1,
)
session_id = partial["unified_investigation"]["session"]["session_id"]

# A fresh controller instance can load and resume the same session.
controller = UnifiedInvestigationController()
history = controller.load_session(session_id)
completed = controller.resume(
    session_id,
    intent="Perform static vulnerability research",
    target="/path/to/authorized-target",
    max_steps=100,
)
~~~

Each report includes per-capability execution status. A catalog entry without
an adapter is marked implemented_but_unwired; a policy denial is
blocked_by_policy; a skipped command is not_run; and failures are reported as
failed. Catalog presence is never treated as proof that an operation ran.


### Failure isolation and bounded recovery

A failed command is recorded with its exception class and quarantined; Morrow
does not blindly retry unknown failures. Commands depending on missing output
facts remain blocked, while independent commands continue to collect evidence.
The default failure budget is three failed commands and can be configured from
one to ten using max_command_failures on the controller/runtime API. Reaching
the budget stops the run with command_failure_budget_exhausted. A report with
both successful and failed commands is partial, not failed, and can be resumed
from its last checkpoint.
