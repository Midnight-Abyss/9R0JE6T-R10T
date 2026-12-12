# Local learning and adaptive planning

Morrow learning is local, advisory, and separated from authoritative analysis evidence. This document records the current ledger, promotion safeguards, and cross-binary retrieval behavior.

## Local learning and offline operation

Morrow's adaptive learning store is local-only and uses Python's standard-library SQLite implementation. By default it is stored at ~/.local/share/morrow/learning.sqlite3; set the MORROW_LEARNING_DB environment variable to select another local path. No model endpoint, remote database, telemetry service, or network connection is used by this learning path.

The store keeps two distinct ledgers:

- **Command execution history:** successful/failed static commands, evidence-yield counts, target hash, objective, format, architecture, and report hash. A command's success is an execution-reliability signal—not proof that its analysis is correct. Ranking adjustments are bounded to ±3, remain neutral until at least three distinct target binaries have contributed, and each binary contributes one aggregate sample so repeated runs of one file cannot dominate.
- **Validated pattern observations:** only Phase-F supported/refuted candidates with clean validation, verified target integrity, resolved evidence IDs, and at least two independent support/refutation sources are retained. Similar evidence feature signatures are clustered into a promoted pattern only after the same disposition appears across at least three distinct target binaries. Conflicting dispositions with similar signatures block promotion.

The learning database is advisory and integrity-checkable. It does not rewrite prior reports, mutate the evidence graph, execute target binaries, or elevate unsupported hypotheses. It is separate from .rfdb analyst project files and the batch artifact corpus.

## Cross-binary pattern reuse

Validated Phase-F observations are converted into deterministic technical feature sets from their claims and resolved evidence descriptions. Addresses and function-local names are not used as matching features. A feature cluster is promoted only when similar signatures with a consistent finding disposition appear across at least three distinct binaries; conflicting dispositions with similar signatures block reuse.

During adaptive planning, Morrow compares current facts and observations against promoted signatures using deterministic feature clustering and an overlap coefficient that tolerates broad fact corpora. A match can add at most four points to relevant static analysis commands and is recorded in the planner decision trace with its similarity and training-binary count. The current target is excluded from its own retrieval results. Matching is advisory: it does not create evidence, change a finding disposition, infer a vulnerability, or bypass normal command dependencies and static-only policy. Feature signatures have independent integrity hashes and retrieval fails closed if the store is corrupted.

## Source-family independence and oracle evaluation

The local learning ledger is schema v3. Pattern observations now carry a
hash-protected source-family identity. When a corpus harness can establish that
multiple compiler, optimization, or stripping variants came from one source
family, they count as one independent family for promotion. When lineage is
unknown, Morrow conservatively treats the exact target hash as its family; it
does not infer lineage from filenames or compiler metadata. Holdout matching can
exclude the entire current source family, not just the exact binary hash.

Pattern evaluation is separate from pattern promotion. A caller may record
explicit oracle-attested outcomes (true_positive, false_positive,
false_negative, true_negative, or unknown) with a stable oracle-report digest. A
true-negative label is rejected unless coverage is explicitly complete.
Precision, recall, and false-positive rate aggregate once per source family;
repeated builds cannot multiply a label, and conflicting labels within a family
collapse to unknown. Unknowns are visible but excluded from denominators. Duplicate
(pattern, target, oracle-report) evaluations are idempotent. Evaluation metrics
are descriptive and advisory: they do not rewrite findings, silently suppress
analysis, or promote unvalidated claims.

The ledger remains local/offline. Source-family lineage and evaluation rows are
integrity checked. Existing schema-v2 databases migrate conservatively by
assigning each legacy target its own source family; no historical relationship
is guessed. Source-family digests and the oracle-attested flag are caller-supplied
trust assertions, not cryptographic proof of lineage or oracle authenticity.
The ground-truth fixture emits a source-file digest so its build variants can be
grouped reproducibly. Negative outcomes (false negatives and true negatives)
require complete coverage. Five or more distinct-family oracle predictions with
precision below 0.5 remove only the pattern's planner priority bonus; they do not
suppress analysis. Static analysis remains read-only and target binaries are
never executed.
