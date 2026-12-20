# AGENTS.md - airlockd

## Project Goal
`airlockd` is a lightweight Linux boundary daemon and offline verifier (`airlock-verify`) written in pure Go for isolated Linux hosts and single-tenant VMs.

Its core job is **epistemic minimalism**: letting an isolated host emit small, signed, freshness-timestamped status receipts that prove one narrow fact to a peer or auditor without exposing raw files or requiring manual log pulls.

---

## Non-Negotiable Invariants

1. **No result is better than a wrong one (`svcstat` rule).**
   - Enforce tri-state semantics everywhere: `TRUE`, `FALSE`, `UNOBSERVABLE`.
   - Never default a failed read, `ENOENT`, `EACCES`, locked DB, or mid-read race to `0`, `""`, `FALSE`, or `TRUE`.
   - Never emit a compliance pass when a required input is `UNOBSERVABLE`.

2. **Honest trust boundaries.**
   - Userspace on a standard VM without hardware attestation (vTPM, SEV-SNP, TDX) cannot prove the host OS is untampered.
   - Every local receipt must carry `trust_tier: "userspace_self_report"`. Never label local observations as tamper-proof attestation.

3. **Provenance at the core.**
   - Every derived claim must trace back to the exact raw source it came from (kernel path or file path, content digest, read timestamp) while keeping raw contents sealed inside the host.

4. **Observation != assertion.**
   - Name claims strictly after what was measured (e.g., `pii_firewall_config_enabled`), never a broader guarantee it cannot prove (e.g., `pii_enforced_on_all_traffic`).

5. **Never invent unknown schemas.**
   - Do not guess or hardcode parsers for proprietary application configs or external log formats. Keep external file and log inspection format-agnostic (existence, readability, byte size, mtime, SHA-256) behind clean, replaceable seams.

6. **Anchor on stable Linux primitives.**
   - Depend only on Linux `/proc`, cgroup v2, `systemd`, local filesystem/SQLite, and local log paths.
   - Stay decoupled from application-specific auth providers, cloud control planes, and external backup storage.

7. **Operational and code minimalism.**
   - Pure Go standard library + minimal crypto; static binaries with zero extra services to babysit.
   - Keep code flat, linear, and readable top-to-bottom. Do not invent `pkg/`, `internal/interfaces/`, or abstract factory layers unless a real invariant requires one home.

---

## Domain Gotchas (Always Enforce)

- **Linux `/proc` & cgroups:**
  - Bracket every process probe by reading PID `starttime` (field 22 of `/proc/<pid>/stat`) before and after all other reads; return `UNOBSERVABLE` if it changes.
  - Parse `/proc/<pid>/stat` by finding the **last `)`** first. Process names (`(comm)`) can contain spaces or parentheses.
  - Check `readlink /proc/<pid>/exe`; if it ends with ` (deleted)`, fail closed instead of hashing a stale path on disk.
  - Support cgroup v2 (`0::<path>` under `/sys/fs/cgroup`) and handle non-integer values like `"max"`.

- **Local files & SQLite:**
  - Read a file once into memory, hash those exact bytes, and parse only those bytes.
  - Missing log or config files must return `UNOBSERVABLE`, never `0` or `"clean"`.
  - Open SQLite strictly read-only without creating `-wal`/`-shm` sidecars; if locked or mid-rebuild, return `UNOBSERVABLE`.

- **Selective disclosure & signing:**
  - Use a flat, deterministically ordered list of salted SHA-256 commitments (`crypto/rand`, 128-bit random salt per claim, never `math/rand`) rather than bare hashes or unnecessary Merkle trees.
  - Sign exact serialized/encoded payload bytes (JWS-style) with `crypto/ed25519` so verification never relies on re-serializing JSON structs.
  - Include `trust_tier`, `issued_at`, `expires_at`, and `node_key_id` in the signed payload.

- **Offline verification:**
  - Require the expected host Ed25519 public key out-of-band. Never trust a key embedded inside the receipt.
  - Reject both expired receipts and unreasonably future-dated `issued_at` timestamps.
  - Re-hash every disclosed claim with its salt against the signed commitment list.
  - Keep cryptographic validity separate from policy checks (required claims) in code and exit codes, and explicitly print what the proof does *not* guarantee.

---

## Explicit Non-Goals
- No root/host-compromise protection claims on standard VMs.
- No hosted notary or external web oracle (`airlock-tlsn` / TLSNotary) in the core binary. If an optional Unix-socket extension is ever built later, it must enforce `Accept-Encoding: identity` and whole-object disclosure schemas to prevent half-truths.
- Not a replacement for formal security audits.

---

## Verification Standard
Mocked unit tests are not proof of correctness. Always verify against real Linux processes, real file permissions (`chmod 000`, `ENOENT`), replaced/deleted running binaries, and deliberate mid-probe process restarts.
