# Bundled agent engineering skills

These are project-scoped Agent Skills for Codex-compatible clients. They do not install global agent settings or hooks.

| Bundle | Upstream | Revision | Installed scope |
|---|---|---|---|
| gstack | https://github.com/garrytan/gstack | beea6d41d9c3f5e0e3c0c3be8487d89be72acfaa (version 1.110.1.0) | Official Codex render, core workflow plus upgrade |
| pstack | https://github.com/backnotprop/pstack | c1a4e9f5775f9230341c4863b8cbf2be90d668d8 | All skills from the standalone Agent Skills mirror |
| astack | https://github.com/vahaah/astack | e4c4553701ac6d4499b11221c360086b7e0bfbb6 (Agent Skills release 0.4.0) | All 43 skills from dist/agentskills/skills |

The source README, license and relevant host notes are retained beside this file. Skills are copied as regular files; no path points into the temporary build directory.

## mstack

Not installed. Two plausible code-workflow repositories were identified:
- https://github.com/romerma/mstack is a Claude Code plugin.
- https://github.com/mholtzscher/skills/tree/main/mstack targets OpenCode V2.

Neither advertises Codex support. Do not treat either as a supported Codex installation without selecting a host or supplying the intended repository.

## Deliberately omitted optional binaries

The gstack Codex runtime source is retained, but the following optional prebuilt binaries are not bundled because together they add roughly half a gigabyte and are not needed for Morrow's static-analysis workflows:
- Browser binaries used by interactive browser QA.
- Design-rendering binary.
- PDF-generation binary.
- Global-discovery binary.

The related optional documentation remains. Those capabilities require a separate upstream install/build. Core review, planning, QA guidance, shipping guidance, and safety skill instructions remain present. No gstack Codex hooks were registered, so skill instructions are advisory and do not automatically intercept tool calls.
