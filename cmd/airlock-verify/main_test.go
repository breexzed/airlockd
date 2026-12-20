package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/breexzed/airlockd"
)

func writeTestFixture(t *testing.T, usePEM bool) (pubPath, receiptPath string, otherPubPath string, issuedAt time.Time) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}

	dir := t.TempDir()
	pubPath = filepath.Join(dir, "host-a.pub")
	otherPubPath = filepath.Join(dir, "other.pub")

	if usePEM {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatalf("marshal pkix: %v", err)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		if err := os.WriteFile(pubPath, pemBytes, 0o600); err != nil {
			t.Fatalf("write pem pubkey: %v", err)
		}
	} else {
		if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o600); err != nil {
			t.Fatalf("write hex pubkey: %v", err)
		}
	}
	if err := os.WriteFile(otherPubPath, []byte(hex.EncodeToString(otherPub)+"\n"), 0o600); err != nil {
		t.Fatalf("write other pubkey: %v", err)
	}

	issuedAt = time.Date(2026, 12, 20, 21, 0, 0, 0, time.UTC)
	obs := []airlock.Observation{
		{
			Key:   "proc.worker.exe_sha256",
			State: airlock.StateTrue,
			Value: "deadbeef",
			Sources: []airlock.SourceRef{
				{Path: "/proc/100/exe", SHA256: "deadbeef", ObservedAt: issuedAt},
			},
		},
		{
			Key:    "proc.worker.memory_limit",
			State:  airlock.StateUnobservable,
			Reason: "not_exposed",
		},
		{
			Key:   "sqlite.header_valid",
			State: airlock.StateTrue,
			Value: "wal",
		},
	}

	full, err := airlock.SignReceipt(priv, obs, airlock.SignOptions{
		NodeKeyID: "host-a",
		IssuedAt:  issuedAt,
		ExpiresAt: issuedAt.Add(10 * time.Minute),
		Nonce:     "nonce-abc",
	})
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	// Select 2 of 3 claims so undisclosed_count == 1.
	presented, err := full.Select("proc.worker.exe_sha256", "proc.worker.memory_limit")
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	wire, err := json.MarshalIndent(presented, "", "  ")
	if err != nil {
		t.Fatalf("marshal receipt: %v", err)
	}

	receiptPath = filepath.Join(dir, "receipt.json")
	if err := os.WriteFile(receiptPath, wire, 0o600); err != nil {
		t.Fatalf("write receipt: %v", err)
	}
	return pubPath, receiptPath, otherPubPath, issuedAt
}

func TestHelpFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--help"}, strings.NewReader(""), &stdout, &stderr, time.Now)
	if code != exitOK {
		t.Fatalf("help exit code = %d, want %d (stderr=%s)", code, exitOK, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"Usage:", "Flags:", "Exit codes:", "Examples:", "--pubkey", "--require", "--require-value"} {
		if !strings.Contains(out, want) {
			t.Fatalf("help output missing %q:\n%s", want, out)
		}
	}
}

func TestRunCryptoOnlyAndPolicyExitCodes(t *testing.T) {
	pubPath, receiptPath, otherPubPath, issuedAt := writeTestFixture(t, false)
	nowFn := func() time.Time { return issuedAt.Add(2 * time.Minute) }

	// 1. Crypto-only verification (no --require* flags): exit 0, must NOT claim policy pass.
	var stdout, stderr bytes.Buffer
	code := run([]string{"--pubkey", pubPath, "--receipt", receiptPath, "--node-key-id", "host-a", "--nonce", "nonce-abc"}, strings.NewReader(""), &stdout, &stderr, nowFn)
	if code != exitOK {
		t.Fatalf("crypto-only exit = %d, want 0 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "policy: NONE SPECIFIED (crypto-only verification)") {
		t.Fatalf("expected explicit crypto-only notice, got:\n%s", stdout.String())
	}
	if !strings.Contains(stdout.String(), airlock.UserspaceTrustNotice) {
		t.Fatalf("missing UserspaceTrustNotice in output:\n%s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "2 disclosed, 1 undisclosed") {
		t.Fatalf("missing disclosed/undisclosed count:\n%s", stdout.String())
	}

	// 2. Policy pass with --require and --require-value: exit 0.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--pubkey", pubPath,
		"--receipt", receiptPath,
		"--require", "proc.worker.exe_sha256",
		"--require-value", "proc.worker.exe_sha256=deadbeef",
	}, strings.NewReader(""), &stdout, &stderr, nowFn)
	if code != exitOK {
		t.Fatalf("policy-pass exit = %d, want 0 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "policy: PASS") {
		t.Fatalf("expected policy: PASS, got:\n%s", stdout.String())
	}

	// 3. Policy failure on UNOBSERVABLE claim + undisclosed claim: exit 3 (NOT 2).
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--pubkey", pubPath,
		"--receipt", receiptPath,
		"--require", "proc.worker.memory_limit",
		"--require", "sqlite.header_valid",
	}, strings.NewReader(""), &stdout, &stderr, nowFn)
	if code != exitPolicy {
		t.Fatalf("policy-fail exit = %d, want %d (stdout=%s stderr=%s)", code, exitPolicy, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "crypto: PASS") || !strings.Contains(stdout.String(), "policy: FAIL") {
		t.Fatalf("expected crypto PASS + policy FAIL, got:\n%s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "claim_unobservable") || !strings.Contains(stdout.String(), "missing_disclosure") {
		t.Fatalf("expected failure reasons in output:\n%s", stdout.String())
	}

	// 4. Wrong out-of-band public key: exit 2 (crypto failure).
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--pubkey", otherPubPath, "--receipt", receiptPath}, strings.NewReader(""), &stdout, &stderr, nowFn)
	if code != exitCrypto {
		t.Fatalf("wrong pubkey exit = %d, want %d", code, exitCrypto)
	}

	// 5. Expired receipt: exit 2 (crypto failure).
	stdout.Reset()
	stderr.Reset()
	expiredNow := func() time.Time { return issuedAt.Add(15 * time.Minute) }
	code = run([]string{"--pubkey", pubPath, "--receipt", receiptPath}, strings.NewReader(""), &stdout, &stderr, expiredNow)
	if code != exitCrypto {
		t.Fatalf("expired exit = %d, want %d", code, exitCrypto)
	}

	// 6. Usage error (missing --pubkey): exit 1.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--receipt", receiptPath}, strings.NewReader(""), &stdout, &stderr, nowFn)
	if code != exitUsage {
		t.Fatalf("missing pubkey exit = %d, want %d", code, exitUsage)
	}
}

func TestRunPEMPubKeyStdinAndJSON(t *testing.T) {
	pubPath, receiptPath, _, issuedAt := writeTestFixture(t, true)
	rawReceipt, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatalf("read receipt: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--pubkey", pubPath,
		"--require", "proc.worker.exe_sha256",
		"--json",
	}, bytes.NewReader(rawReceipt), &stdout, &stderr, func() time.Time {
		return issuedAt.Add(1 * time.Minute)
	})
	if code != exitOK {
		t.Fatalf("PEM+stdin+json exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}

	var parsed cliOutput
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal json output: %v\n%s", err, stdout.String())
	}
	if !parsed.CryptoValid || !parsed.PolicyEvaluated || parsed.PolicyPassed == nil || !*parsed.PolicyPassed {
		t.Fatalf("unexpected json output: %+v", parsed)
	}
	if parsed.TrustNotice != airlock.UserspaceTrustNotice {
		t.Fatalf("unexpected trust_notice: %q", parsed.TrustNotice)
	}
}

// TestCompiledBinaryRealExitCodes builds the real airlock-verify binary and executes it
// as an OS subprocess to verify actual process exit codes (0, 1, 2, 3) end to end.
func TestCompiledBinaryRealExitCodes(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "airlock-verify")
	build := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// Build a receipt valid right now (real wall clock).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)

	dir := t.TempDir()
	pubPath := filepath.Join(dir, "host.pub")
	otherPubPath := filepath.Join(dir, "other.pub")
	_ = os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)), 0o600)
	_ = os.WriteFile(otherPubPath, []byte(hex.EncodeToString(otherPub)), 0o600)

	now := time.Now().UTC()
	rec, err := airlock.SignReceipt(priv, []airlock.Observation{
		{Key: "ok.claim", State: airlock.StateTrue, Value: "yes"},
		{Key: "unobs.claim", State: airlock.StateUnobservable, Reason: "eacces"},
	}, airlock.SignOptions{
		NodeKeyID: "live-host",
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}
	recBytes, _ := json.Marshal(rec)
	recPath := filepath.Join(dir, "receipt.json")
	_ = os.WriteFile(recPath, recBytes, 0o600)

	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{"help", []string{"--help"}, 0},
		{"pass_policy", []string{"--pubkey", pubPath, "--receipt", recPath, "--require", "ok.claim"}, 0},
		{"usage_error", []string{"--receipt", recPath}, 1},
		{"crypto_error", []string{"--pubkey", otherPubPath, "--receipt", recPath}, 2},
		{"policy_error", []string{"--pubkey", pubPath, "--receipt", recPath, "--require", "unobs.claim"}, 3},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(binPath, tc.args...)
			out, err := cmd.CombinedOutput()
			gotCode := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("exec failed: %v", err)
				}
				gotCode = exitErr.ExitCode()
			}
			if gotCode != tc.wantCode {
				t.Fatalf("exit code = %d, want %d\noutput:\n%s", gotCode, tc.wantCode, string(out))
			}
		})
	}
}
