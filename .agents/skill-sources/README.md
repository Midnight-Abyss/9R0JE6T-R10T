# Bundled agent engineering skills

These are project-scoped Agent Skills for Codex-compatible clients. They do not install global agent settings or hooks.

| Bundle | Upstream | Revision | Installed scope |
|---|---|---|---|
| gstack | https://github.com/garrytan/gstack | beea6d41d9c3f5e0e3c0c3be8487d89be72acfaa (version 1.110.1.0) | Official Codex render, core workflow plus upgrade |
| pstack | https://github.com/backnotprop/pstack | c1a4e9f5775f9230341c4863b8cbf2be90d668d8 | All skills from the standalone Agent Skills mirror |
| astack | https://github.com/vahaah/astack | e4c4553701ac6d4499b11221c360086b7e0bfbb6 (Agent Skills release 0.4.0) | All 43 skills from dist/agentskills/skills |
| mstack | https://github.com/manjunani/mstack | 745710cbaec0e3c3319a661c61a8e9e92447e09f (release 0.4.0, 2026-12-10) | 19 project-scoped skills from core and dev |

The source README, license and relevant host notes are retained beside this file. Skills are copied as regular files; no path points into the temporary build directory.

## Codex compatibility notes

- gstack's Codex render is installed; its hooks are registered only where upstream setup explicitly supports them. The bundled Morrow copy does not claim interception is active unless Codex hook configuration is verified.
- pstack uses the maintained standalone Agent Skills mirror, which adapts Cursor-specific instructions and ships Codex agents/openai.yaml metadata.
- astack is the vahaah/Alex Vakhitov 0.4.0 plugin snapshot already used by this project; it is distinct from other similarly named astack projects.
- mstack is the manjunani engineering-workflow pack. Its core and dev skills are installed for Codex. Upstream documents the copy-based install but states end-to-end Codex agent behavior was not tested by its maintainer; its command-interception guard is Claude Code-only.
- All skills are advisory instructions unless the host runtime enforces a corresponding hook. They do not replace the project's test suite or safety contract.

## Deliberately omitted optional binaries

The gstack Codex runtime source is retained, but the following optional prebuilt binaries are not bundled because together they add roughly half a gigabyte and are not needed for Morrow's static-analysis workflows:
- Browser binaries used by interactive browser QA.
- Design-rendering binary.
- PDF-generation binary.
- Global-discovery binary.

The related optional documentation remains. Those capabilities require a separate upstream install/build. Core review, planning, QA guidance, shipping guidance, and safety skill instructions remain present. No gstack Codex hooks were registered, so skill instructions are advisory and do not automatically intercept tool calls.
