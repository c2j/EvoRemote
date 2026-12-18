# EvoRemote

EvoRemote is being implemented in gated phases. The current code is foundational protocol modeling only; it does not run a Controller, Runner, container, or task migration.

## Current implementation

- `evoremote-protocol`: versioned wire types for requests, task/attempt identities, owner epochs, event cursors, approvals, API errors, portability gates, and a conservative migration state graph.
- `evoremote-controller`: file-backed Controller core with tenant checks, atomic snapshots, idempotency replay/conflict detection, CAS state transitions, audit events, and commit/abort boundary guards. It is not an HTTP service or distributed consensus implementation yet.
- `EvoBuddy/crates/eb-handoff` (worktree branch `devin/evoremote-impl`): manifest metadata and full SHA-256/path validation groundwork. It is not yet an archive writer or safe unpacker.
- `docs/04-p0-portability-experiment.md`: current OpenCode P0 evidence. Native cross-directory and Linux recovery remain unproven; remote migration must remain disabled until the stage gate passes.

## Verify

```sh
cargo test --workspace
```

## Phase status

P0 portability is blocked on non-empty session export/import/recovery evidence and a Linux image run. A successful ACP handshake or empty-session load is not sufficient. See the design and experiment documents under `docs/`.
