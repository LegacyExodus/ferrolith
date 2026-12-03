# ADR-0004: The scanner never runs the target and confines itself

- **Status:** Accepted for v0.1
- **Context:** LegacyExodus's git calls ran repository-configured `core.fsmonitor` programs (#245). One `.gitignore` line aborted an analysis and another made it exponential (AUD-12). A security tool must be the safest program on the machine.

## Decision

1. **No subprocesses, no git binary, no build tools, no network code** in engine crates. A CI check fails on process-spawning or socket APIs outside `fx-mcp`'s stdio and an explicit allow-list.
2. Read the working tree only. Ignore rules use a linear-time matcher with limits. Git metadata is optional and read-only (`gix`, later), never executed.
3. **Self-confinement.** On Linux, Landlock restricts the target to read-only and only the output folder to writes; seccomp denies `execve` and network sockets **[K]**. Windows and macOS confinement follow later.
4. Every parser has fuzz targets and deterministic limits on size, depth and node count. Skips are listed with reasons.
5. Secrets are reported by location and fingerprint, never stored or printed.
6. Repository text returned to agents is marked untrusted, and no MCP tool writes or executes in v0.1.

## Consequences

- Features that need git history (blame, churn) wait for read-only `gix` and must pass the hostile-repo suite.
- Confinement differs by OS until v1.0, and the report says which protections were active.
