package airlock

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParseHostConfigValidation(t *testing.T) {
	validJSON := `{
		"node_key_id": "host-eu-01",
		"private_key_path": "/etc/airlockd/host.key",
		"receipt_ttl": "5m",
		"checks": [
			{"key": "file.cfg", "kind": "file", "path": "/etc/app/cfg"},
			{"key": "db.state", "kind": "sqlite", "path": "/var/lib/app/state.db"}
		],
		"views": {
			"auditor": {
				"allowed_keys": ["file.cfg", "db.state"]
			}
		}
	}`

	cfg, err := ParseHostConfig([]byte(validJSON))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.TTL().Minutes() != 5 {
		t.Fatalf("TTL = %v, want 5m", cfg.TTL())
	}
	pol, ok := cfg.PolicyForView("auditor")
	if !ok || len(pol.AllowedKeys) != 2 {
		t.Fatalf("unexpected auditor policy: ok=%v pol=%+v", ok, pol)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "unknown_json_field",
			raw:  `{"node_key_id":"h","private_key_path":"k","receipt_ttl":"5m","typo_field":true,"checks":[{"key":"a","kind":"file","path":"/x"}],"views":{"v":{"allowed_keys":["a"]}}}`,
		},
		{
			name: "view_key_typo_not_in_checks",
			raw:  `{"node_key_id":"h","private_key_path":"k","receipt_ttl":"5m","checks":[{"key":"file.cfg","kind":"file","path":"/x"}],"views":{"v":{"allowed_keys":["file.cfg_typo"]}}}`,
		},
		{
			name: "duplicate_check_key",
			raw:  `{"node_key_id":"h","private_key_path":"k","receipt_ttl":"5m","checks":[{"key":"a","kind":"file","path":"/x"},{"key":"a","kind":"file","path":"/y"}],"views":{"v":{"allowed_keys":["a"]}}}`,
		},
		{
			name: "invalid_ttl",
			raw:  `{"node_key_id":"h","private_key_path":"k","receipt_ttl":"-1m","checks":[{"key":"a","kind":"file","path":"/x"}],"views":{"v":{"allowed_keys":["a"]}}}`,
		},
		{
			name: "unknown_check_kind",
			raw:  `{"node_key_id":"h","private_key_path":"k","receipt_ttl":"5m","checks":[{"key":"a","kind":"http","path":"/x"}],"views":{"v":{"allowed_keys":["a"]}}}`,
		},
		{
			name: "invalid_caller_pubkey_hex",
			raw:  `{"node_key_id":"h","private_key_path":"k","receipt_ttl":"5m","checks":[{"key":"a","kind":"file","path":"/x"}],"views":{"v":{"caller_pubkey_hex":"not-hex","allowed_keys":["a"]}}}`,
		},
		{
			name: "require_memory_limit_on_file",
			raw:  `{"node_key_id":"h","private_key_path":"k","receipt_ttl":"5m","checks":[{"key":"a","kind":"file","path":"/x","require_memory_limit":true}],"views":{"v":{"allowed_keys":["a"]}}}`,
		},
		{
			name: "empty_views",
			raw:  `{"node_key_id":"h","private_key_path":"k","receipt_ttl":"5m","checks":[{"key":"a","kind":"file","path":"/x"}],"views":{}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseHostConfig([]byte(tc.raw)); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestRunChecksAgainstRealLinuxState(t *testing.T) {
	dir := t.TempDir()

	// 1. Real file + expected SHA-256 match and mismatch.
	cfgPath := filepath.Join(dir, "pii.conf")
	content := []byte("scrub_pii=true\n")
	if err := os.WriteFile(cfgPath, content, 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	sum := sha256.Sum256(content)
	goodHash := hex.EncodeToString(sum[:])

	// 2. Real SQLite DB.
	dbPath := filepath.Join(dir, "state.db")
	createRealSQLiteDB(t, dbPath)

	// 3. Real pidfile pointing to this running Go test process.
	pidPath := filepath.Join(dir, "self.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatalf("write pidfile: %v", err)
	}

	cfg := HostConfig{
		NodeKeyID:      "local-test",
		PrivateKeyPath: filepath.Join(dir, "host.key"),
		ReceiptTTL:     "5m",
		Checks: []CheckConfig{
			{Key: "file.match", Kind: CheckKindFile, Path: cfgPath, ExpectSHA256: goodHash},
			{Key: "file.mismatch", Kind: CheckKindFile, Path: cfgPath, ExpectSHA256: strings.Repeat("0", 64)},
			{Key: "file.missing", Kind: CheckKindFile, Path: filepath.Join(dir, "missing.conf")},
			{Key: "db.readable", Kind: CheckKindSQLite, Path: dbPath},
			{Key: "proc.self", Kind: CheckKindProcessPIDFile, Path: pidPath},
		},
		Views: map[string]ViewConfig{
			"all": {AllowedKeys: []string{"file.match", "file.mismatch", "file.missing", "db.readable", "proc.self"}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	obs := cfg.RunChecks()
	byKey := make(map[string]Observation, len(obs))
	for _, ob := range obs {
		byKey[ob.Key] = ob
	}

	if byKey["file.match"].State != StateTrue || byKey["file.match"].Value != goodHash {
		t.Fatalf("file.match = %+v, want TRUE", byKey["file.match"])
	}
	if byKey["file.mismatch"].State != StateFalse || byKey["file.mismatch"].Reason != "sha256_mismatch" {
		t.Fatalf("file.mismatch = %+v, want FALSE (sha256_mismatch)", byKey["file.mismatch"])
	}
	if byKey["file.missing"].State != StateUnobservable || byKey["file.missing"].Reason != "file_not_found" {
		t.Fatalf("file.missing = %+v, want UNOBSERVABLE (file_not_found)", byKey["file.missing"])
	}
	if byKey["db.readable"].State != StateTrue || byKey["db.readable"].Value != "rollback" {
		t.Fatalf("db.readable = %+v, want TRUE (rollback)", byKey["db.readable"])
	}
	if byKey["proc.self"].State != StateTrue || len(byKey["proc.self"].Value) != 64 || len(byKey["proc.self"].Sources) < 2 {
		t.Fatalf("proc.self = %+v, want TRUE with exe sha256 and pidfile+proc provenance", byKey["proc.self"])
	}
}

func TestDeriveProcessObservationMemoryLimitInvariant(t *testing.T) {
	chk := CheckConfig{Key: "proc.mem_capped", Kind: CheckKindProcessPIDFile, RequireMemoryLimit: true}

	// "not_exposed" must ALWAYS map to UNOBSERVABLE, never FALSE or "unlimited".
	notExposed := deriveProcessObservation(chk, nil, ProcessSnapshot{
		PID:       42,
		ExeSHA256: strings.Repeat("a", 64),
		MemoryMax: CgroupLimitNotExposed,
		State:     StateTrue,
	})
	if notExposed.State != StateUnobservable || notExposed.Reason != "cgroup_memory_limit_not_exposed" {
		t.Fatalf("not_exposed mapped to %+v, want UNOBSERVABLE", notExposed)
	}

	// Explicit kernel "max" means unlimited -> FALSE.
	unlimited := deriveProcessObservation(chk, nil, ProcessSnapshot{
		PID:       42,
		ExeSHA256: strings.Repeat("a", 64),
		MemoryMax: "max",
		State:     StateTrue,
	})
	if unlimited.State != StateFalse || unlimited.Reason != "memory_limit_unlimited" {
		t.Fatalf("max mapped to %+v, want FALSE", unlimited)
	}

	// Explicit byte limit -> TRUE.
	capped := deriveProcessObservation(chk, nil, ProcessSnapshot{
		PID:       42,
		ExeSHA256: strings.Repeat("a", 64),
		MemoryMax: "536870912",
		State:     StateTrue,
	})
	if capped.State != StateTrue || capped.Value != "536870912" {
		t.Fatalf("capped mapped to %+v, want TRUE (536870912)", capped)
	}
}
