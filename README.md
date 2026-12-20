# airlockd

`airlockd` is a Linux daemon and offline verifier (`airlock-verify`) written in Go. It lets an isolated Linux host emit small, signed status receipts that prove narrow facts about its local state without exposing raw files or logs.

Pure Go standard library. Zero third-party dependencies.

## How it works

1. **Measure:** The host reads real Linux state (`/proc/<pid>`, cgroup v2 limits, local files, and read-only SQLite databases).
2. **Seal and scope:** Each observation is committed with a 128-bit `crypto/rand` salt and signed once with Ed25519. Caller views (`peer`, `auditor`, etc.) allowlist which claim keys each caller can discover or request.
3. **Verify offline:** Recipients check the signature, freshness window, commitments, and required policy claims using `airlock-verify` and an out-of-band Ed25519 public key.

## Guarantees and limits

- **Tri-state honesty:** Every check returns `TRUE`, `FALSE`, or `UNOBSERVABLE`. Missing files, `EACCES`, locked SQLite databases, deleted running binaries, unexposed cgroup limits, and mid-read races return `UNOBSERVABLE`, never `0` or `FALSE`.
- **Userspace trust boundary:** Userspace on a standard VM cannot prove host OS or kernel integrity. Every receipt carries `trust_tier: "userspace_self_report"`, and `airlock-verify` always prints that limitation.
- **Read-only inspection:** Files are bracket-read over a single file descriptor. SQLite inspection uses `O_RDONLY`, Linux `fcntl(F_GETLK)`, and 100-byte header parsing so it cannot create `-wal` or `-shm` sidecar files.
- **No existence oracles:** Undisclosed claims leak no keys, values, or paths. Unauthorized views and unauthorized keys fail with uniform errors.

## Build and test

```bash
go test ./...
go build -o airlockd ./cmd/airlockd
go build -o airlock-verify ./cmd/airlock-verify
```

## Quickstart

### 1. Generate Ed25519 keys

```bash
./airlockd keygen --out-priv ./host.key --out-pub ./host.pub
./airlockd keygen --out-priv ./peer.key --out-pub ./peer.pub
```

### 2. Define checks and caller views (`policy.json`)

```json
{
  "node_key_id": "host-01",
  "private_key_path": "./host.key",
  "receipt_ttl": "5m",
  "checks": [
    { "key": "proc.worker.exe", "kind": "process_pidfile", "path": "/run/worker.pid" },
    { "key": "file.pii.intact", "kind": "file", "path": "/etc/app/pii.conf" },
    { "key": "db.state.readable", "kind": "sqlite", "path": "/var/lib/app/state.db" }
  ],
  "views": {
    "peer": {
      "caller_pubkey_hex": "<64-char hex from peer keygen>",
      "allowed_keys": ["proc.worker.exe"]
    },
    "auditor": {
      "allowed_keys": ["file.pii.intact", "db.state.readable"]
    }
  }
}
```

### 3. Local or air-gapped flow (`emit` -> `airlock-verify`)

```bash
./airlockd emit --config ./policy.json --view auditor --all-permitted --nonce audit-1 \
  | ./airlock-verify --pubkey ./host.pub --node-key-id host-01 --nonce audit-1 \
      --require file.pii.intact \
      --require db.state.readable
```

### 4. Networked peer flow (`serve` -> `request` -> `airlock-verify`)

Start the daemon on `host-a` (supports TCP or `unix:///path/to/airlockd.sock`):

```bash
./airlockd serve --config ./policy.json --listen 10.0.1.10:8443
```

Query it from `host-b` using `host-b`'s private key:

```bash
./airlockd request --url http://10.0.1.10:8443 --view peer --priv-key ./peer.key --discover

./airlockd request --url http://10.0.1.10:8443 --view peer --priv-key ./peer.key --key proc.worker.exe \
  | ./airlock-verify --pubkey ./host.pub --node-key-id host-01 --require proc.worker.exe
```

## Verifier exit codes

`airlock-verify` separates cryptographic validity from policy checks:

| Code | Meaning |
| :--- | :--- |
| `0` | Cryptographic check passed (and policy passed, if policy flags were set) |
| `1` | Usage error, unreadable file, bad key format, or malformed receipt JSON |
| `2` | Crypto or envelope failure (bad signature, expired, future `issued_at`, tampered claim) |
| `3` | Signature valid, but a required claim is missing, `FALSE`, `UNOBSERVABLE`, or mismatched |

## Code layout

```text
types.go             # TriState, SourceRef, Observation
probe.go             # Layer 1: /proc/<pid>, exe SHA-256, cgroup v2 collector
state.go             # Layer 2: single-FD file snapshots & read-only SQLite reader
bundle.go            # Layer 3: salted commitments, Ed25519 signing, policy gate
verify.go            # Offline crypto/freshness check & policy check
config.go            # HostConfig (checks + views) validation and check runner
cmd/airlockd/        # Host daemon and CLI (keygen, emit, serve, request)
cmd/airlock-verify/  # Strictly offline verifier CLI
DECISIONS.md         # Architectural decisions (decision, why, tradeoff)
AGENTS.md            # Invariants and Linux verification standards
```
