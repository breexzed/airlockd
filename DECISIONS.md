# Design Decisions (`airlockd`)

Key architectural decisions only: what was chosen, why, and what was traded off.

## Session 1: Core Spine, Public Surface & Layer 1 Probe

### Fail-loud `TriState` JSON validation over silent defaults
- **Decision:** Model outcomes as a typed string `TriState` (`TRUE`, `FALSE`, `UNOBSERVABLE`) whose `MarshalJSON` and `UnmarshalJSON` return errors on `""`, `null`, wrong casing, whitespace, or unknown values instead of silently normalizing unset values to `UNOBSERVABLE` or `FALSE`.
- **Why:** Go zero-initializes unset fields (`""` / `false`). Failing loud separates programmer bugs (forgetting to set `State`) from genuine runtime unobservability on output, and rejects malformed or tampered receipts on input.
- **Tradeoff:** Unset `State` fields cause hard marshal errors instead of silent fallback. Intentional under the glass-box rule.

### Commit full provenance (`Sources` and `Reason`) inside salted claim hashes
- **Decision:** Hash `(salt, key, state, value, reason, sources)` with length-prefixed framing for each `Disclosure` commitment rather than hashing only `(key, value, salt)`.
- **Why:** Makes source paths, digests, timestamps, and failure reasons tamper-evident when a claim is disclosed, while keeping internal paths and keys completely opaque for undisclosed claims.
- **Tradeoff:** Disclosing a claim also reveals its `SourceRef` provenance, and signer/verifier must share exact length-prefixed encoding.

### Flat root package (`package airlock`), standalone `airlockd` public identity
- **Decision:** Keep the core library flat at repo root (`types.go`, `probe.go`, `state.go`, `bundle.go` in `package airlock`, binaries later under `cmd/airlockd` and `cmd/airlock-verify`), keep the repo/module named `airlockd`, and keep all public docs and `AGENTS.md` vendor-neutral and decoupled from any single downstream system.
- **Why:** Keeps the codebase linearly readable in one sitting without premature `pkg/` or `internal/` layers, follows native Linux daemon naming (`airlockd` + `airlock-verify`), and keeps the tool general-purpose for any isolated Linux host.
- **Tradeoff:** Repo/module name (`airlockd`) differs slightly from the Go package name (`airlock`).

### Bracketed `starttime`, dual-`Readlink` exe hashing, and self-reexec Linux tests
- **Decision:** Bracket `/proc/<pid>` reads with before/after field-22 `starttime` checks anchored on the last `)`, stream-hash `/proc/<pid>/exe` with `os.Readlink` checked both before and after (failing closed on ` (deleted)`), and test weird process names (`my (odd) bin`) and deleted binaries by copying and spawning `os.Executable()` itself.
- **Why:** Catches PID recycling and mid-hash binary unlinks without loading large executables into RAM, handles spaces and parentheses in `comm`, and keeps real-kernel tests independent of external binaries like `/bin/sleep` on minimal microVMs.
- **Tradeoff:** Extra syscalls per probe and disk/page-cache I/O when hashing large binaries, traded for closing TOCTOU gaps and zero mocked kernel tests.

---

## Session 2: Layer 1 Hardening & Layer 2 SQLite Boundary

### Distinguish `ENOENT` subclasses by failure domain in `probe.go`
- **Decision:** Replace the single `"enoent"` reason in `probe.go` with three domain-specific reasons: `pid_not_found` (Step 1 `/proc/<pid>/stat` missing), `pid_exited_mid_probe` (PID existed at Step 1 and vanished before the probe finished), and `exe_not_available` (`/proc/<pid>/exe` returned `ENOENT` while `/proc/<pid>/stat` still exists, such as a kernel thread or zombie).
- **Why:** A raw Linux `ENOENT` collapses three distinct operational causes into one string, making downstream checks and 2 a.m. debugging harder.
- **Tradeoff:** Distinguishing `exe_not_available` from `pid_exited_mid_probe` performs an extra `os.Stat` on `/proc/<pid>/stat` after `Readlink` fails. That introduces a tiny TOCTOU window, which is acceptable because both paths already fail closed to `UNOBSERVABLE`.

### Explicit `"not_exposed"` value for absent cgroup v2 limit files
- **Decision:** Set `MemoryMax` / `CPUMax` to `CgroupLimitNotExposed` (`"not_exposed"`) instead of `""` when `memory.max` or `cpu.max` returns `ENOENT` on an otherwise observable process.
- **Why:** Prevents conflated absence where `""` hides whether the snapshot failed or the kernel simply did not expose that controller file. Also avoids hardcoding a `"root_cgroup"` label, because undelegated/disabled controllers in child cgroups produce the same `ENOENT`.
- **Tradeoff:** Downstream callers must treat `"not_exposed"` as a reserved non-limit string alongside `"max"`.

### Pure Go stdlib for read-only SQLite inspection in `state.go`
- **Decision:** Inspect SQLite databases in Layer 2 (`state.go`) with pure Go standard library primitives (`O_RDONLY` single-FD read, Linux `fcntl(F_GETLK)` byte-range lock probe, sidecar journal/WAL checks, 100-byte SQLite 3 binary header parse, and SHA-256) rather than adding `modernc.org/sqlite`.
- **Why:** Keeps `airlockd` zero-dependency and schema-agnostic, physically guarantees `airlockd` cannot create `-wal`/`-shm` sidecars, and avoids the SQLite driver trap where `mode=ro` touches `-shm` on WAL databases while `immutable=1` disables lock checks and risks silent torn reads.
- **Tradeoff:** `airlockd` cannot execute arbitrary SQL `SELECT` queries against application tables. This aligns with keeping external state inspection format-agnostic.

### Snapshot `<db>` and `<db>-wal` together on WAL-mode SQLite databases
- **Decision:** When `<db>-wal` exists on disk, bracket-read both `<db>` and `<db>-wal` strictly `O_RDONLY`, record both files in `Sources` (with `WALSize` and `WALSHA256` on `SQLiteSnapshot`), and probe `<db>-shm` bytes `120..122` (`WAL_WRITE_LOCK` / `WAL_CKPT_LOCK` / `WAL_RECOVER_LOCK`) read-only if `-shm` exists. Still fail closed on hot rollback journals (`<db>-journal`), active write locks, or mid-read mutations.
- **Why:** Healthy live services in WAL mode keep a non-empty `<db>-wal` between checkpoints. Failing closed on any non-empty `-wal` would make live WAL services report `UNOBSERVABLE` most of the time; observing both files honestly gives complete provenance without assuming anything about checkpoint state or mutating the host.
- **Tradeoff:** Adds WAL/SHM read-only checks to `state.go` and means downstream verifiers see two `Sources` for a WAL database (`<db>` and `<db>-wal`) rather than one.

### Separate permission-gated discovery/disclosure from cryptographic `Select` in `bundle.go`
- **Decision:** Keep cryptographic selective disclosure (`Select`) pure and unaware of callers or roles, and place a thin, auth-agnostic `DisclosurePolicy` allowlist gate (`PermittedKeys`, `Disclose`) in front of it. `Disclose` validates `requested_keys` against `policy.AllowedKeys` before inspecting the signed bundle (returning `disclosure_denied` for any unauthorized key regardless of whether it exists), rejects ambiguous requests (both `all_permitted` and `requested_keys` set, or neither), and calls `Select` only after authorization passes.
- **Why:** Selective disclosure alone only hides claim values. Without an allowlist gate in front of discovery and requests, a host either forces verifiers to blindly guess key names or advertises all internal observation keys (leaking what processes and files exist on the host), and different error codes (`not_found` vs `denied`) would act as an existence oracle for unauthorized keys.
- **Tradeoff:** Adds a small policy struct and request-validation layer on top of `Select`, while keeping auth identity resolution outside `airlockd` (the caller/daemon supplies the `DisclosurePolicy`). Separately, `Payload.Commitments` still exposes the total number of commitments in a signed snapshot (cardinality, not keys, values, or paths); hiding count would require decoy commitments later.
