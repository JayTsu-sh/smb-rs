# SMB client

Read [CLAUDE.md](CLAUDE.md) for build commands, crate boundaries and coding rules. Check the worktree for existing changes before editing.

- For transport or session changes, test network classification separately from operation outcome. A timeout alone does not prove disconnection. Preserve uncertain effects of sent requests through the public error API.
- For public API changes, check affected callers and tests. When integrating with data-mover, verify the revision actually used by its SMB backend.
- Run the affected crate tests. Read [the integration test guide](crates/smb/tests/README.md) before server tests. Report which checks used a real share and which could not run.
