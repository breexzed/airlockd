package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/breexzed/airlockd"
)

const (
	exitOK     = 0
	exitUsage  = 1
	exitCrypto = 2
	exitPolicy = 3

	maxReceiptBytes = 10 << 20 // 10 MiB safety cap for offline receipt input
)

type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error {
	if v == "" {
		return errors.New("claim key cannot be empty")
	}
	*l = append(*l, v)
	return nil
}

type keyValueMap map[string]string

func (m *keyValueMap) String() string {
	if len(*m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(*m))
	for k := range *m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+(*m)[k])
	}
	return strings.Join(parts, ",")
}

func (m *keyValueMap) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("expected key=value, got %q", v)
	}
	if *m == nil {
		*m = make(map[string]string)
	}
	if prev, exists := (*m)[k]; exists && prev != val {
		return fmt.Errorf("conflicting values for required key %q", k)
	}
	(*m)[k] = val
	return nil
}

type cliOutput struct {
	CryptoValid     bool                           `json:"crypto_valid"`
	PolicyEvaluated bool                           `json:"policy_evaluated"`
	PolicyPassed    *bool                          `json:"policy_passed,omitempty"`
	NodeKeyID       string                         `json:"node_key_id,omitempty"`
	TrustTier       string                         `json:"trust_tier,omitempty"`
	IssuedAt        *time.Time                     `json:"issued_at,omitempty"`
	ExpiresAt       *time.Time                     `json:"expires_at,omitempty"`
	Nonce           string                         `json:"nonce,omitempty"`
	Disclosed       map[string]airlock.Observation `json:"disclosed,omitempty"`
	Undisclosed     int                            `json:"undisclosed_count,omitempty"`
	PolicyFailures  []airlock.PolicyFailure        `json:"policy_failures,omitempty"`
	TrustNotice     string                         `json:"trust_notice,omitempty"`
	Error           string                         `json:"error,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, time.Now))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, nowFn func() time.Time) int {
	fs := flag.NewFlagSet("airlock-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		pubkeyPath  string
		receiptPath string
		nodeKeyID   string
		nonce       string
		maxSkew     time.Duration
		reqTrue     stringList
		reqValues   keyValueMap
		jsonOut     bool
	)

	fs.StringVar(&pubkeyPath, "pubkey", "", "path to out-of-band Ed25519 public key (PEM PUBLIC KEY or 64-char hex) [required]")
	fs.StringVar(&receiptPath, "receipt", "-", "path to receipt JSON file, or '-' to read from stdin")
	fs.StringVar(&nodeKeyID, "node-key-id", "", "require Payload.node_key_id to match this value")
	fs.StringVar(&nonce, "nonce", "", "require Payload.nonce to match this anti-replay challenge")
	fs.DurationVar(&maxSkew, "max-skew", airlock.DefaultMaxFutureSkew, "maximum allowed future clock skew on issued_at")
	fs.Var(&reqTrue, "require", "require this disclosed claim key to have state TRUE (repeatable)")
	fs.Var(&reqValues, "require-value", "require this disclosed claim key=value with state TRUE (repeatable)")
	fs.BoolVar(&jsonOut, "json", false, "emit verification result as JSON")

	// Suppress FlagSet's internal Usage call so --help writes once to stdout
	// and flag errors write once to stderr.
	fs.Usage = func() {}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeUsage(fs, stdout)
			return exitOK
		}
		fmt.Fprintln(stderr)
		writeUsage(fs, stderr)
		return exitUsage
	}

	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments: %v\n\n", fs.Args())
		writeUsage(fs, stderr)
		return exitUsage
	}
	if pubkeyPath == "" {
		fmt.Fprintln(stderr, "error: --pubkey is required")
		fmt.Fprintln(stderr)
		writeUsage(fs, stderr)
		return exitUsage
	}

	pub, err := loadEd25519PublicKey(pubkeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load public key %q: %v\n", pubkeyPath, err)
		return exitUsage
	}

	receipt, err := loadReceipt(receiptPath, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error: load receipt: %v\n", err)
		return exitUsage
	}

	// Phase 1: Offline cryptographic, freshness, and commitment verification.
	verified, err := airlock.VerifyReceipt(receipt, pub, airlock.VerifyOptions{
		ExpectedNodeKeyID: nodeKeyID,
		ExpectedNonce:     nonce,
		Now:               nowFn().UTC(),
		MaxFutureSkew:     maxSkew,
	})
	if err != nil {
		out := cliOutput{
			CryptoValid: false,
			Error:       err.Error(),
		}
		writeResult(stdout, stderr, jsonOut, out, exitCrypto)
		return exitCrypto
	}

	issuedAt := verified.Payload.IssuedAt.UTC()
	expiresAt := verified.Payload.ExpiresAt.UTC()
	out := cliOutput{
		CryptoValid: true,
		NodeKeyID:   verified.Payload.NodeKeyID,
		TrustTier:   verified.Payload.TrustTier,
		IssuedAt:    &issuedAt,
		ExpiresAt:   &expiresAt,
		Nonce:       verified.Payload.Nonce,
		Disclosed:   verified.Disclosed,
		Undisclosed: verified.UndisclosedCount,
		TrustNotice: verified.TrustNotice,
	}

	// Phase 2: Policy checks only run when at least one --require* flag was given.
	if len(reqTrue) == 0 && len(reqValues) == 0 {
		writeResult(stdout, stderr, jsonOut, out, exitOK)
		return exitOK
	}

	polRes := airlock.CheckPolicy(verified, airlock.VerifyPolicy{
		RequiredTrue:   reqTrue,
		RequiredValues: reqValues,
	})
	out.PolicyEvaluated = true
	passed := polRes.Passed
	out.PolicyPassed = &passed
	out.PolicyFailures = polRes.Failures

	code := exitOK
	if !polRes.Passed {
		code = exitPolicy
	}
	writeResult(stdout, stderr, jsonOut, out, code)
	return code
}

func writeUsage(fs *flag.FlagSet, w io.Writer) {
	fmt.Fprintln(w, "airlock-verify verifies a signed airlockd status receipt completely offline.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  airlock-verify --pubkey <file> [--receipt <file>] [options]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	prev := fs.Output()
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(prev)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Exit codes:")
	fmt.Fprintln(w, "  0  Cryptographic verification passed (and policy passed, if policy flags were set)")
	fmt.Fprintln(w, "  1  CLI usage error, unreadable file, invalid key format, or malformed receipt JSON")
	fmt.Fprintln(w, "  2  Cryptographic or envelope verification failed (bad signature, expired, tampered)")
	fmt.Fprintln(w, "  3  Signature valid, but one or more required policy claims failed")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Examples:")
	fmt.Fprintln(w, "  # Verify signature, freshness, and commitments only (no policy rules):")
	fmt.Fprintln(w, "  airlock-verify --pubkey host-a.pub --receipt receipt.json")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  # Verify receipt from stdin and require specific claims to be TRUE:")
	fmt.Fprintln(w, "  cat receipt.json | airlock-verify --pubkey host-a.pub \\")
	fmt.Fprintln(w, "    --node-key-id host-a --require proc.worker.exe_sha256 \\")
	fmt.Fprintln(w, "    --require-value sqlite.header_valid=wal")
}

func writeResult(stdout, stderr io.Writer, jsonOut bool, out cliOutput, code int) {
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}

	if !out.CryptoValid {
		fmt.Fprintf(stderr, "crypto: FAIL (%s)\n", out.Error)
		return
	}

	fmt.Fprintln(stdout, "crypto: PASS")
	switch {
	case !out.PolicyEvaluated:
		fmt.Fprintln(stdout, "policy: NONE SPECIFIED (crypto-only verification)")
	case out.PolicyPassed != nil && *out.PolicyPassed:
		fmt.Fprintln(stdout, "policy: PASS")
	default:
		fmt.Fprintln(stdout, "policy: FAIL")
		for _, f := range out.PolicyFailures {
			if f.Detail != "" {
				fmt.Fprintf(stdout, "  - %s: %s (%s)\n", f.Key, f.Reason, f.Detail)
			} else {
				fmt.Fprintf(stdout, "  - %s: %s\n", f.Key, f.Reason)
			}
		}
	}

	fmt.Fprintf(stdout, "node_key_id: %s\n", out.NodeKeyID)
	fmt.Fprintf(stdout, "trust_tier: %s\n", out.TrustTier)
	if out.IssuedAt != nil && out.ExpiresAt != nil {
		fmt.Fprintf(stdout, "valid_window: %s -> %s\n", out.IssuedAt.Format(time.RFC3339), out.ExpiresAt.Format(time.RFC3339))
	}
	if out.Nonce != "" {
		fmt.Fprintf(stdout, "nonce: %s\n", out.Nonce)
	}
	fmt.Fprintf(stdout, "claims: %d disclosed, %d undisclosed\n", len(out.Disclosed), out.Undisclosed)

	keys := make([]string, 0, len(out.Disclosed))
	for k := range out.Disclosed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		obs := out.Disclosed[k]
		line := fmt.Sprintf("  - %s = %s", obs.Key, obs.State)
		if obs.Value != "" {
			line += fmt.Sprintf(" (value=%q)", obs.Value)
		}
		if obs.Reason != "" {
			line += fmt.Sprintf(" (reason=%q)", obs.Reason)
		}
		line += fmt.Sprintf(" [sources=%d]", len(obs.Sources))
		fmt.Fprintln(stdout, line)
	}

	fmt.Fprintf(stdout, "notice: %s\n", out.TrustNotice)
	_ = code
}

// loadEd25519PublicKey loads an out-of-band Ed25519 public key from either a
// PKIX PEM ("PUBLIC KEY") file or a 64-character hex string.
func loadEd25519PublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("public key file is empty")
	}

	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		block, rest := pem.Decode(trimmed)
		if block == nil {
			return nil, errors.New("malformed PEM block")
		}
		if len(bytes.TrimSpace(rest)) > 0 {
			return nil, errors.New("unexpected trailing data after PEM block")
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("unexpected PEM type %q (want PUBLIC KEY)", block.Type)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKIX public key: %w", err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("PEM key is not an Ed25519 public key")
		}
		return pub, nil
	}

	decoded, err := hex.DecodeString(string(trimmed))
	if err != nil {
		return nil, fmt.Errorf("expected PEM PUBLIC KEY or 64-char hex key: %w", err)
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length %d bytes (want %d)", len(decoded), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(decoded), nil
}

func loadReceipt(path string, stdin io.Reader) (airlock.Receipt, error) {
	var raw []byte
	var err error

	if path == "" || path == "-" {
		raw, err = io.ReadAll(io.LimitReader(stdin, maxReceiptBytes+1))
		if err != nil {
			return airlock.Receipt{}, fmt.Errorf("read stdin: %w", err)
		}
	} else {
		info, statErr := os.Stat(path)
		if statErr != nil {
			return airlock.Receipt{}, statErr
		}
		if info.Size() > maxReceiptBytes {
			return airlock.Receipt{}, fmt.Errorf("receipt exceeds %d byte limit", maxReceiptBytes)
		}
		raw, err = os.ReadFile(path)
		if err != nil {
			return airlock.Receipt{}, err
		}
	}

	if len(raw) > maxReceiptBytes {
		return airlock.Receipt{}, fmt.Errorf("receipt exceeds %d byte limit", maxReceiptBytes)
	}

	var receipt airlock.Receipt
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil {
		return airlock.Receipt{}, fmt.Errorf("decode receipt JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return airlock.Receipt{}, errors.New("trailing data after receipt JSON")
	}
	return receipt, nil
}
