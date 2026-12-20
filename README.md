# airlockd

`airlockd` is a Linux daemon and offline verifier (`airlock-verify`) written in Go. It lets an isolated Linux host emit small, signed status receipts that prove narrow facts about its local state without exposing raw files or logs.

## What it does

1. Reads local Linux state directly: `/proc/<pid>`, cgroup v2 limits, local files, and read-only SQLite databases.
2. Emits tri-state observations (`TRUE`, `FALSE`, `UNOBSERVABLE`) with source path, SHA-256 digest, and UTC read timestamp.
3. Commits each observation with a 128-bit `crypto/rand` salt and signs the serialized payload with Ed25519.
4. Supports selective disclosure. You hand a verifier only the claims they need. Undisclosed claims reveal no keys, values, or file paths.
5. Verifies receipts offline via `airlock-verify` against an out-of-band Ed25519 public key, checking cryptographic validity separately from policy rules.

## Guarantees and limits

- **No silent fallbacks:** Missing files, permission errors (`EACCES`), locked SQLite databases, deleted running binaries, and mid-probe PID restarts return `UNOBSERVABLE`. They never default to `0` or `FALSE`.
- **Userspace trust boundary:** Userspace on a standard VM cannot prove the host OS or kernel is untampered. Every receipt carries `trust_tier: "userspace_self_report"`. This is not hardware attestation and does not replace a security audit.
- **Minimal footprint:** Pure Go standard library and standard crypto. Static binaries with no extra services.

## Structure

```text
types.go   # TriState, SourceRef, Observation
probe.go   # Linux /proc, executable fingerprinting, and cgroup v2 collector
state.go   # Read-only local file and SQLite reader with provenance
bundle.go  # Salted selective-disclosure commitments and Ed25519 signing
```

## Status

Work in progress. Built test-first against real Linux processes, file permissions, cgroups, and files.
