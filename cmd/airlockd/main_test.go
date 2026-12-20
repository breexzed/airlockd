package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAirlockdHelpFlags(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"keygen", "--help"}, {"emit", "--help"}} {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr, time.Now)
		if code != exitOK {
			t.Fatalf("airlockd %v exit = %d, want 0 (stderr=%s)", args, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "Usage:") {
			t.Fatalf("airlockd %v missing Usage:\n%s", args, stdout.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("airlockd %v wrote unexpected stderr:\n%s", args, stderr.String())
		}
	}
}

func TestKeygenRefusesOverwriteWithoutForce(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "host.key")
	pubPath := filepath.Join(dir, "host.pub")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"keygen", "--out-priv", privPath, "--out-pub", pubPath}, &stdout, &stderr, time.Now); code != exitOK {
		t.Fatalf("first keygen exit = %d, stderr=%s", code, stderr.String())
	}

	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat priv: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("priv perm = %o, want 0600", info.Mode().Perm())
	}

	// Second call without --force must fail cleanly.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--out-priv", privPath, "--out-pub", pubPath}, &stdout, &stderr, time.Now); code != exitError {
		t.Fatalf("second keygen without --force exit = %d, want %d", code, exitError)
	}

	// With --force succeeds.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--out-priv", privPath, "--out-pub", pubPath, "--force"}, &stdout, &stderr, time.Now); code != exitOK {
		t.Fatalf("keygen with --force exit = %d, stderr=%s", code, stderr.String())
	}
}

// TestEndToEndAirlockdToAirlockVerify compiles BOTH static binaries (airlockd and airlock-verify)
// and pipes real generated receipts from airlockd emit straight into airlock-verify.
func TestEndToEndAirlockdToAirlockVerify(t *testing.T) {
	binDir := t.TempDir()
	airlockdBin := filepath.Join(binDir, "airlockd")
	verifyBin := filepath.Join(binDir, "airlock-verify")

	if out, err := exec.Command("go", "build", "-o", airlockdBin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build airlockd: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("go", "build", "-o", verifyBin, "../airlock-verify").CombinedOutput(); err != nil {
		t.Fatalf("build airlock-verify: %v\n%s", err, string(out))
	}

	workDir := t.TempDir()
	privPath := filepath.Join(workDir, "host.key")
	pubPath := filepath.Join(workDir, "host.pub")

	// 1. Generate host keypair with airlockd keygen.
	if out, err := exec.Command(airlockdBin, "keygen", "--out-priv", privPath, "--out-pub", pubPath).CombinedOutput(); err != nil {
		t.Fatalf("airlockd keygen: %v\n%s", err, string(out))
	}

	// 2. Prepare real local files + pidfile pointing to this running test process.
	piiPath := filepath.Join(workDir, "pii.conf")
	piiBytes := []byte("enabled=true\n")
	if err := os.WriteFile(piiPath, piiBytes, 0o600); err != nil {
		t.Fatalf("write pii.conf: %v", err)
	}
	piiSum := sha256.Sum256(piiBytes)
	piiHash := hex.EncodeToString(piiSum[:])

	pidPath := filepath.Join(workDir, "worker.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatalf("write pidfile: %v", err)
	}

	missingPath := filepath.Join(workDir, "does-not-exist.log")

	cfgObj := map[string]any{
		"node_key_id":      "host-alpha",
		"private_key_path": privPath,
		"receipt_ttl":      "5m",
		"checks": []map[string]any{
			{"key": "proc.worker.exe", "kind": "process_pidfile", "path": pidPath},
			{"key": "file.pii.intact", "kind": "file", "path": piiPath, "expect_sha256": piiHash},
			{"key": "file.audit.log", "kind": "file", "path": missingPath},
		},
		"views": map[string]any{
			"peer": map[string]any{
				"allowed_keys": []string{"proc.worker.exe"},
			},
			"auditor": map[string]any{
				"allowed_keys": []string{"file.pii.intact", "file.audit.log"},
			},
		},
	}
	cfgBytes, _ := json.MarshalIndent(cfgObj, "", "  ")
	cfgPath := filepath.Join(workDir, "policy.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatalf("write policy.json: %v", err)
	}

	// 3. Peer discovery sees ONLY proc.worker.exe, never file.pii.intact.
	discOut, err := exec.Command(airlockdBin, "emit", "--config", cfgPath, "--view", "peer", "--discover").CombinedOutput()
	if err != nil {
		t.Fatalf("airlockd discover: %v\n%s", err, string(discOut))
	}
	if !strings.Contains(string(discOut), "proc.worker.exe") || strings.Contains(string(discOut), "file.pii.intact") {
		t.Fatalf("unexpected peer discovery output:\n%s", string(discOut))
	}

	// 4. Peer asking for unauthorized auditor key must fail with disclosure_denied.
	denyCmd := exec.Command(airlockdBin, "emit", "--config", cfgPath, "--view", "peer", "--key", "file.pii.intact")
	denyOut, err := denyCmd.CombinedOutput()
	if err == nil || !strings.Contains(string(denyOut), "disclosure_denied") {
		t.Fatalf("expected disclosure_denied, err=%v out=%s", err, string(denyOut))
	}

	// 5. Auditor emits all permitted claims; verify offline via airlock-verify over stdin.
	emitOut, err := exec.Command(airlockdBin, "emit", "--config", cfgPath, "--view", "auditor", "--all-permitted", "--nonce", "audit-7").Output()
	if err != nil {
		t.Fatalf("airlockd emit auditor: %v", err)
	}
	if strings.Contains(string(emitOut), "proc.worker.exe") {
		t.Fatalf("auditor receipt leaked peer-only key proc.worker.exe")
	}

	// 5a. Require file.pii.intact=piiHash -> exit 0.
	vPass := exec.Command(verifyBin, "--pubkey", pubPath, "--node-key-id", "host-alpha", "--nonce", "audit-7", "--require-value", "file.pii.intact="+piiHash)
	vPass.Stdin = bytes.NewReader(emitOut)
	if out, err := vPass.CombinedOutput(); err != nil {
		t.Fatalf("airlock-verify pass case failed: %v\n%s", err, string(out))
	}

	// 5b. Require missing file.audit.log -> UNOBSERVABLE -> exit 3 (policy failure, crypto valid).
	vFail := exec.Command(verifyBin, "--pubkey", pubPath, "--require", "file.audit.log")
	vFail.Stdin = bytes.NewReader(emitOut)
	out, err := vFail.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
		t.Fatalf("expected exit 3 on UNOBSERVABLE claim, err=%v out=%s", err, string(out))
	}
	if !strings.Contains(string(out), "claim_unobservable") {
		t.Fatalf("expected claim_unobservable in verify output:\n%s", string(out))
	}
}
