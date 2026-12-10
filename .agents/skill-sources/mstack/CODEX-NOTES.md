# mstack Codex installation notes

- Source: https://github.com/manjunani/mstack
- Revision: 745710cbaec0e3c3319a661c61a8e9e92447e09f
- Installed pack selection: core and dev (19 skills).
- Destination: project-local .agents/skills/mstack-*.
- Installation method: upstream tools/install_skills.py --agent project --packs core dev.
- The upstream installer was reviewed before execution. It copies only selected skill folders, rewrites each copied SKILL.md frontmatter name with the mstack- prefix, and refuses existing destinations unless --force is supplied.
- The source README says Codex execution has not been tested end-to-end by the maintainer. Treat these skills as workflow guidance plus their local Python checks, and independently validate each tool invocation.
- The command-interception guard is Claude Code-only and is not installed for Codex.
- Morrow's AGENTS.md safety and authorization rules take precedence over any generic skill instructions.
