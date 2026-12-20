package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/breexzed/airlockd"
)

func setupServeFixture(t *testing.T) (
	handler http.Handler,
	hostPub ed25519.PublicKey,
	peerPriv ed25519.PrivateKey,
	otherPriv ed25519.PrivateKey,
	now time.Time,
) {
	t.Helper()

	hostPub, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	peerPub, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate peer key: %v", err)
	}
	_, otherPriv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}

	dir := t.TempDir()
	piiPath := filepath.Join(dir, "pii.conf")
	_ = os.WriteFile(piiPath, []byte("scrub=true\n"), 0o600)
	secretPath := filepath.Join(dir, "secret.conf")
	_ = os.WriteFile(secretPath, []byte("internal=1\n"), 0o600)

	cfg := airlock.HostConfig{
		NodeKeyID:      "host-alpha",
		PrivateKeyPath: filepath.Join(dir, "host.key"),
		ReceiptTTL:     "5m",
		Checks: []airlock.CheckConfig{
			{Key: "file.pii", Kind: airlock.CheckKindFile, Path: piiPath},
			{Key: "file.secret", Kind: airlock.CheckKindFile, Path: secretPath},
		},
		Views: map[string]airlock.ViewConfig{
			"peer": {
				CallerPubKeyHex: hex.EncodeToString(peerPub),
				AllowedKeys:     []string{"file.pii"},
			},
			"local-only": {
				AllowedKeys: []string{"file.secret"},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	now = time.Date(2026, 12, 20, 22, 0, 0, 0, time.UTC)
	handler, err = newServeHandler(cfg, hostPriv, 60*time.Second, func() time.Time { return now })
	if err != nil {
		t.Fatalf("newServeHandler: %v", err)
	}
	return handler, hostPub, peerPriv, otherPriv, now
}

func postSigned(t *testing.T, handler http.Handler, path string, env SignedRequest) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal env: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestServeDiscoverDiscloseAndSecurityBoundaries(t *testing.T) {
	handler, hostPub, peerPriv, otherPriv, now := setupServeFixture(t)

	// 1. Authorized /discover sees ONLY file.pii, never file.secret.
	discEnv, err := SignCallerRequest(peerPriv, CallerRequest{
		View:      "peer",
		Action:    "discover",
		Timestamp: now,
		Nonce:     "n-discover-1",
	})
	if err != nil {
		t.Fatalf("SignCallerRequest: %v", err)
	}
	res := postSigned(t, handler, "/discover", discEnv)
	if res.Code != http.StatusOK {
		t.Fatalf("/discover status = %d, want 200 (body=%s)", res.Code, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), "file.pii") || strings.Contains(res.Body.String(), "file.secret") {
		t.Fatalf("unexpected /discover body: %s", res.Body.String())
	}

	// 2. Replaying the exact same signed request / nonce must fail with 403 replayed_nonce.
	replayRes := postSigned(t, handler, "/discover", discEnv)
	if replayRes.Code != http.StatusForbidden || !strings.Contains(replayRes.Body.String(), "replayed_nonce") {
		t.Fatalf("replay status=%d body=%s, want 403 replayed_nonce", replayRes.Code, replayRes.Body.String())
	}

	// 3. Authorized /disclose returns a valid Receipt embedding the caller's nonce.
	discloseEnv, err := SignCallerRequest(peerPriv, CallerRequest{
		View:          "peer",
		Action:        "disclose",
		RequestedKeys: []string{"file.pii"},
		Timestamp:     now,
		Nonce:         "n-disclose-1",
	})
	if err != nil {
		t.Fatalf("SignCallerRequest: %v", err)
	}
	res = postSigned(t, handler, "/disclose", discloseEnv)
	if res.Code != http.StatusOK {
		t.Fatalf("/disclose status = %d, want 200 (body=%s)", res.Code, res.Body.String())
	}
	var receipt airlock.Receipt
	if err := json.Unmarshal(res.Body.Bytes(), &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	verified, err := airlock.VerifyReceipt(receipt, hostPub, airlock.VerifyOptions{
		ExpectedNodeKeyID: "host-alpha",
		ExpectedNonce:     "n-disclose-1",
		Now:               now.Add(5 * time.Second),
	})
	if err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	if verified.UndisclosedCount != 1 || len(verified.Disclosed) != 1 {
		t.Fatalf("unexpected counts: disclosed=%d undisclosed=%d", len(verified.Disclosed), verified.UndisclosedCount)
	}

	// 4. Unauthorized key request -> 403 disclosure_denied (no existence oracle).
	for i, badKey := range []string{"file.secret", "does.not.exist"} {
		denyEnv, _ := SignCallerRequest(peerPriv, CallerRequest{
			View:          "peer",
			Action:        "disclose",
			RequestedKeys: []string{badKey},
			Timestamp:     now,
			Nonce:         "n-deny-" + strconv.Itoa(i),
		})
		denyRes := postSigned(t, handler, "/disclose", denyEnv)
		if denyRes.Code != http.StatusForbidden || !strings.Contains(denyRes.Body.String(), "disclosure_denied") {
			t.Fatalf("key %q status=%d body=%s, want 403 disclosure_denied", badKey, denyRes.Code, denyRes.Body.String())
		}
	}

	// 5. No view-existence oracle: unknown view, local-only view (no pubkey), and wrong caller key
	// must all return identical 403 unauthorized.
	wrongKeyEnv, _ := SignCallerRequest(otherPriv, CallerRequest{
		View: "peer", Action: "discover", Timestamp: now, Nonce: "n-bad-1",
	})
	unknownViewEnv, _ := SignCallerRequest(peerPriv, CallerRequest{
		View: "ghost-view", Action: "discover", Timestamp: now, Nonce: "n-bad-2",
	})
	localOnlyViewEnv, _ := SignCallerRequest(peerPriv, CallerRequest{
		View: "local-only", Action: "discover", Timestamp: now, Nonce: "n-bad-3",
	})
	for name, env := range map[string]SignedRequest{
		"wrong_key":       wrongKeyEnv,
		"unknown_view":    unknownViewEnv,
		"local_only_view": localOnlyViewEnv,
	} {
		r := postSigned(t, handler, "/discover", env)
		if r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), `"unauthorized"`) {
			t.Fatalf("%s: status=%d body=%s, want 403 unauthorized", name, r.Code, r.Body.String())
		}
	}

	// 6. Stale timestamp (-2m) and future timestamp (+2m) must fail with 403 stale_request.
	for name, ts := range map[string]time.Time{"stale": now.Add(-2 * time.Minute), "future": now.Add(2 * time.Minute)} {
		staleEnv, _ := SignCallerRequest(peerPriv, CallerRequest{
			View: "peer", Action: "discover", Timestamp: ts, Nonce: "n-" + name,
		})
		r := postSigned(t, handler, "/discover", staleEnv)
		if r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "stale_request") {
			t.Fatalf("%s: status=%d body=%s, want 403 stale_request", name, r.Code, r.Body.String())
		}
	}

	// 7. Action mismatch (signed for discover, sent to /disclose) must fail with 400 action_mismatch.
	mismatchEnv, _ := SignCallerRequest(peerPriv, CallerRequest{
		View: "peer", Action: "discover", Timestamp: now, Nonce: "n-mismatch",
	})
	mismatchRes := postSigned(t, handler, "/disclose", mismatchEnv)
	if mismatchRes.Code != http.StatusBadRequest || !strings.Contains(mismatchRes.Body.String(), "action_mismatch") {
		t.Fatalf("mismatch status=%d body=%s, want 400 action_mismatch", mismatchRes.Code, mismatchRes.Body.String())
	}
}

func TestServeHelpAndRequestHelp(t *testing.T) {
	for _, args := range [][]string{{"serve", "--help"}, {"request", "--help"}} {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr, time.Now)
		if code != exitOK {
			t.Fatalf("airlockd %v exit=%d, want 0 (stderr=%s)", args, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "Usage:") || stderr.Len() != 0 {
			t.Fatalf("unexpected help output for %v: stdout=%q stderr=%q", args, stdout.String(), stderr.String())
		}
	}
}

// TestCompiledServeRequestToVerify runs the real compiled airlockd serve daemon over a
// real Linux Unix socket, queries it with compiled airlockd request, and pipes the signed
// receipt straight into compiled airlock-verify.
func TestCompiledServeRequestToVerify(t *testing.T) {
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
	hostPrivPath := filepath.Join(workDir, "host.key")
	hostPubPath := filepath.Join(workDir, "host.pub")
	peerPrivPath := filepath.Join(workDir, "peer.key")
	peerPubPath := filepath.Join(workDir, "peer.pub")

	if out, err := exec.Command(airlockdBin, "keygen", "--out-priv", hostPrivPath, "--out-pub", hostPubPath).CombinedOutput(); err != nil {
		t.Fatalf("host keygen: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(airlockdBin, "keygen", "--out-priv", peerPrivPath, "--out-pub", peerPubPath).CombinedOutput(); err != nil {
		t.Fatalf("peer keygen: %v\n%s", err, string(out))
	}

	// Read peer public key PEM and convert to hex for HostConfig.views.peer.caller_pubkey_hex.
	peerPubPEM, err := os.ReadFile(peerPubPath)
	if err != nil {
		t.Fatalf("read peer pub: %v", err)
	}
	block, _ := pem.Decode(peerPubPEM)
	parsedPub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse peer pub: %v", err)
	}
	peerPubHex := hex.EncodeToString(parsedPub.(ed25519.PublicKey))

	cfgFilePath := filepath.Join(workDir, "app.conf")
	cfgContent := []byte("firewall=on\n")
	_ = os.WriteFile(cfgFilePath, cfgContent, 0o600)
	sum := sha256.Sum256(cfgContent)
	wantHash := hex.EncodeToString(sum[:])

	policyPath := filepath.Join(workDir, "policy.json")
	policyObj := map[string]any{
		"node_key_id":      "host-alpha",
		"private_key_path": hostPrivPath,
		"receipt_ttl":      "5m",
		"checks": []map[string]any{
			{"key": "file.firewall", "kind": "file", "path": cfgFilePath, "expect_sha256": wantHash},
			{"key": "file.private", "kind": "file", "path": hostPubPath},
		},
		"views": map[string]any{
			"peer": map[string]any{
				"caller_pubkey_hex": peerPubHex,
				"allowed_keys":      []string{"file.firewall"},
			},
		},
	}
	policyBytes, _ := json.MarshalIndent(policyObj, "", "  ")
	_ = os.WriteFile(policyPath, policyBytes, 0o600)

	sockPath := filepath.Join(workDir, "airlockd.sock")
	listenURL := "unix://" + sockPath

	srvCmd := exec.Command(airlockdBin, "serve", "--config", policyPath, "--listen", listenURL)
	stdoutPipe, err := srvCmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start airlockd serve: %v", err)
	}
	t.Cleanup(func() {
		if srvCmd.Process != nil {
			_ = srvCmd.Process.Signal(syscall.SIGTERM)
		}
		_ = srvCmd.Wait()
	})

	// Wait for deterministic startup line ("airlockd listening on ...").
	line, err := bufio.NewReader(stdoutPipe).ReadString('\n')
	if err != nil || !strings.Contains(line, "airlockd listening on") {
		t.Fatalf("server did not start cleanly (line=%q err=%v)", line, err)
	}

	// 1. Live signed /discover via compiled airlockd request.
	discOut, err := exec.Command(airlockdBin, "request", "--url", listenURL, "--view", "peer", "--priv-key", peerPrivPath, "--discover").CombinedOutput()
	if err != nil {
		t.Fatalf("airlockd request --discover: %v\n%s", err, string(discOut))
	}
	if !strings.Contains(string(discOut), "file.firewall") || strings.Contains(string(discOut), "file.private") {
		t.Fatalf("unexpected discover output:\n%s", string(discOut))
	}

	// 2. Live signed /disclose -> pipe straight into compiled airlock-verify.
	recOut, err := exec.Command(airlockdBin, "request", "--url", listenURL, "--view", "peer", "--priv-key", peerPrivPath, "--key", "file.firewall", "--nonce", "live-nonce-1").Output()
	if err != nil {
		t.Fatalf("airlockd request --key: %v", err)
	}

	verifyCmd := exec.Command(verifyBin, "--pubkey", hostPubPath, "--node-key-id", "host-alpha", "--nonce", "live-nonce-1", "--require-value", "file.firewall="+wantHash)
	verifyCmd.Stdin = bytes.NewReader(recOut)
	if vOut, err := verifyCmd.CombinedOutput(); err != nil {
		t.Fatalf("airlock-verify failed: %v\n%s", err, string(vOut))
	}
}
