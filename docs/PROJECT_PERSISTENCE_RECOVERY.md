# Project persistence recovery

## Objective

Make analyst annotations portable, target-specific, and recoverable across workbench sessions without allowing a project to be applied to a different binary.

## Findings from reconnaissance

- The .rfdb store accepted arbitrary symbol strings and weakly validated addresses.
- save_project wrote directly to the destination, so interruption could leave a truncated project.
- The server held one class-level project database for every target. Switching binaries could leak symbol renames and comments across targets.
- Annotation requests silently failed in the UI because the backend required a verified bearer token while the UI sent no authorization header.
- The annotation API supplied a synthetic default address when the client omitted one.
- No workbench controls exposed .rfdb export/import or bookmarks.
- The GUI launcher silently selected /bin/ls when no target was provided.

## Implemented in this phase

### RFDB data model

- Introduced an explicit current RFDB schema version while retaining the repository's prior 8.0.0-omniscient format as a legacy import version.
- Added strict 64-bit address normalization, SHA-256 validation, identifier validation, and bounded annotation/bookmark fields.
- Added from_dict so API imports and disk loads share the same validation path.
- Added atomic save using a temporary file, flush/fsync, and os.replace.
- Added explicit binary binding and SHA-256 match enforcement.

### Workbench API and UI

- Added GET /api/project/export?path=... and GET /api/project/state.
- Added authenticated POST /api/project/import?path=...; imports require a verified bearer token, a modifying RBAC role, and an exact target SHA-256 match.
- Added per-binary in-memory RFDB workspaces keyed by SHA-256 to prevent annotations from bleeding across loaded targets.
- Annotation writes now require an explicit address and target path; rename, comment, and bookmark operations are authenticated.
- Added UI actions for exporting/importing .rfdb files and adding bookmarks.
- Rename/comment UI now waits for server confirmation before updating visible analyst state.
- Removed the GUI launcher's implicit /bin/ls target fallback.

## Security and data semantics

- Import is intentionally fail-closed on target hash mismatch.
- A project stores analyst metadata, not the binary itself.
- The server's in-memory project cache is process-local. Export the .rfdb file to retain work across server restarts.
- Import and annotation mutations remain behind the existing verified bearer-token and RBAC checks. No auth or HIL boundary was relaxed.
- Project files are untrusted input. Schema validation is applied before imported annotations replace the active in-memory project.

## Regression coverage added

- tests/test_project_workspace_db.py: round-trip persistence, hash mismatch, malformed addresses/names, schema rejection, bookmark validation, and atomic-save output.
- tests/test_project_persistence_contract.py: authenticated/hash-bound API contracts, UI export/import/bookmark hooks, server-confirmed annotation updates, and no implicit /bin/ls fallback.

## Validation status

Tests have been added but have **not** been run in a clean local environment or confirmed by CI. Browser-level import/export, authenticated annotation flow, and multi-target switching still require runtime validation.
