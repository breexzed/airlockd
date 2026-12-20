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
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/breexzed/airlockd"
)

const (
	exitOK    = 0
	exitUsage = 1
	exitError = 2
)

type keyList []string

func (l *keyList) String() string { return strings.Join(*l, ",") }
func (l *keyList) Set(v string) error {
	if v == "" {
		return errors.New("key cannot be empty")
	}
	*l = append(*l, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now))
}

func run(args []string, stdout, stderr io.Writer, nowFn func() time.Time) int {
	if len(args) == 0 {
		writeRootUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "-h", "--help", "help":
		writeRootUsage(stdout)
		return exitOK
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "emit":
		return runEmit(args[1:], stdout, stderr, nowFn)
	case "serve":
		return runServe(args[1:], stdout, stderr, nowFn)
	case "request":
		return runRequest(args[1:], stdout, stderr, nowFn)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", args[0])
		writeRootUsage(stderr)
		return exitUsage
	}
}

func writeRootUsage(w io.Writer) {
	fmt.Fprintln(w, "airlockd measures local Linux host state and emits signed selective-disclosure receipts.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  airlockd <subcommand> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  keygen   Generate an Ed25519 host keypair (PEM, 0600 private / 0644 public)")
	fmt.Fprintln(w, "  emit     Run configured checks and emit a view-scoped signed receipt to stdout")
	fmt.Fprintln(w, "  serve    Run networked HTTP/Unix-socket daemon with Ed25519 caller authentication")
	fmt.Fprintln(w, "  request  Send a signed discover or disclose request to a running airlockd server")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run 'airlockd <subcommand> --help' for subcommand flags and examples.")
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlockd keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}

	var (
		privPath string
		pubPath  string
		force    bool
	)
	fs.StringVar(&privPath, "out-priv", "", "output path for Ed25519 private key PEM (0600) [required]")
	fs.StringVar(&pubPath, "out-pub", "", "output path for Ed25519 public key PEM (0644) [required]")
	fs.BoolVar(&force, "force", false, "overwrite existing key files if present")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeKeygenUsage(fs, stdout)
			return exitOK
		}
		fmt.Fprintln(stderr)
		writeKeygenUsage(fs, stderr)
		return exitUsage
	}
	if fs.NArg() > 0 || privPath == "" || pubPath == "" {
		fmt.Fprintln(stderr, "error: --out-priv and --out-pub are required")
		fmt.Fprintln(stderr)
		writeKeygenUsage(fs, stderr)
		return exitUsage
	}

	if !force {
		for _, p := range []string{privPath, pubPath} {
			if _, err := os.Stat(p); err == nil {
				fmt.Fprintf(stderr, "error: %q already exists (pass --force to overwrite)\n", p)
				return exitError
			}
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintf(stderr, "error: generate Ed25519 keypair: %v\n", err)
		return exitError
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		fmt.Fprintf(stderr, "error: marshal private key: %v\n", err)
		return exitError
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		fmt.Fprintf(stderr, "error: marshal public key: %v\n", err)
		return exitError
	}

	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	if err := writeKeyFile(privPath, privPEM, 0o600); err != nil {
		fmt.Fprintf(stderr, "error: write private key %q: %v\n", privPath, err)
		return exitError
	}
	if err := writeKeyFile(pubPath, pubPEM, 0o644); err != nil {
		fmt.Fprintf(stderr, "error: write public key %q: %v\n", pubPath, err)
		return exitError
	}

	fmt.Fprintf(stdout, "private_key: %s (0600)\n", privPath)
	fmt.Fprintf(stdout, "public_key: %s (0644)\n", pubPath)
	fmt.Fprintf(stdout, "public_key_hex: %s\n", hex.EncodeToString(pub))
	return exitOK
}

func writeKeygenUsage(fs *flag.FlagSet, w io.Writer) {
	fmt.Fprintln(w, "airlockd keygen generates an Ed25519 host keypair in PKCS#8/PKIX PEM format.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  airlockd keygen --out-priv <path> --out-pub <path> [--force]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	prev := fs.Output()
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(prev)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Example:")
	fmt.Fprintln(w, "  airlockd keygen --out-priv /etc/airlockd/host.key --out-pub /etc/airlockd/host.pub")
}

func runEmit(args []string, stdout, stderr io.Writer, nowFn func() time.Time) int {
	fs := flag.NewFlagSet("airlockd emit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}

	var (
		configPath   string
		viewName     string
		allPermitted bool
		keys         keyList
		nonce        string
		discover     bool
	)

	fs.StringVar(&configPath, "config", "", "path to host JSON config file [required]")
	fs.StringVar(&viewName, "view", "", "named view from config.views to scope disclosure [required]")
	fs.BoolVar(&allPermitted, "all-permitted", false, "disclose all check keys allowed by --view")
	fs.Var(&keys, "key", "disclose one specific allowed check key (repeatable)")
	fs.StringVar(&nonce, "nonce", "", "optional anti-replay challenge embedded in signed payload")
	fs.BoolVar(&discover, "discover", false, "print permitted keys for --view as JSON without emitting a receipt")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeEmitUsage(fs, stdout)
			return exitOK
		}
		fmt.Fprintln(stderr)
		writeEmitUsage(fs, stderr)
		return exitUsage
	}
	if fs.NArg() > 0 || configPath == "" || viewName == "" {
		fmt.Fprintln(stderr, "error: --config and --view are required")
		fmt.Fprintln(stderr)
		writeEmitUsage(fs, stderr)
		return exitUsage
	}

	if discover && (allPermitted || len(keys) > 0) {
		fmt.Fprintln(stderr, "error: --discover cannot be combined with --all-permitted or --key")
		return exitUsage
	}
	if !discover && !allPermitted && len(keys) == 0 {
		fmt.Fprintln(stderr, "error: specify --all-permitted, at least one --key, or --discover")
		fmt.Fprintln(stderr)
		writeEmitUsage(fs, stderr)
		return exitUsage
	}
	if allPermitted && len(keys) > 0 {
		fmt.Fprintln(stderr, "error: cannot set both --all-permitted and --key")
		return exitUsage
	}

	cfg, err := airlock.LoadHostConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load config %q: %v\n", configPath, err)
		return exitError
	}

	policy, ok := cfg.PolicyForView(viewName)
	if !ok {
		fmt.Fprintf(stderr, "error: unknown view %q\n", viewName)
		return exitError
	}

	priv, err := loadEd25519PrivateKey(cfg.PrivateKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load private key %q: %v\n", cfg.PrivateKeyPath, err)
		return exitError
	}

	obs := cfg.RunChecks()
	now := nowFn().UTC()
	full, err := airlock.SignReceipt(priv, obs, airlock.SignOptions{
		NodeKeyID: cfg.NodeKeyID,
		IssuedAt:  now,
		ExpiresAt: now.Add(cfg.TTL()),
		Nonce:     nonce,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: sign receipt: %v\n", err)
		return exitError
	}

	if discover {
		permitted := full.PermittedKeys(policy)
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"view":           viewName,
			"permitted_keys": permitted,
		})
		return exitOK
	}

	presented, err := full.Disclose(airlock.DisclosureRequest{
		AllPermitted:  allPermitted,
		RequestedKeys: keys,
		Nonce:         nonce,
	}, policy)
	if err != nil {
		fmt.Fprintf(stderr, "error: disclose: %v\n", err)
		return exitError
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(presented); err != nil {
		fmt.Fprintf(stderr, "error: encode receipt: %v\n", err)
		return exitError
	}
	return exitOK
}

func writeEmitUsage(fs *flag.FlagSet, w io.Writer) {
	fmt.Fprintln(w, "airlockd emit runs configured local checks and writes a view-scoped signed receipt to stdout.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  airlockd emit --config <file> --view <name> (--all-permitted | --key <k>... | --discover) [--nonce <n>]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	prev := fs.Output()
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(prev)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Examples:")
	fmt.Fprintln(w, "  # Emit all claims permitted for the auditor view:")
	fmt.Fprintln(w, "  airlockd emit --config /etc/airlockd/policy.json --view auditor --all-permitted > receipt.json")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  # Emit one specific claim for a peer view with an anti-replay nonce:")
	fmt.Fprintln(w, "  airlockd emit --config /etc/airlockd/policy.json --view peer --key proc.worker.exe_sha256 --nonce req-42")
}

func writeKeyFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}

// loadEd25519PrivateKey loads an Ed25519 private key from PKCS#8 PEM ("PRIVATE KEY")
// or a 128-character hex string.
func loadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("private key file is empty")
	}

	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		block, rest := pem.Decode(trimmed)
		if block == nil {
			return nil, errors.New("malformed PEM block")
		}
		if len(bytes.TrimSpace(rest)) > 0 {
			return nil, errors.New("unexpected trailing data after PEM block")
		}
		if block.Type != "PRIVATE KEY" {
			return nil, fmt.Errorf("unexpected PEM type %q (want PRIVATE KEY)", block.Type)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok || len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("PEM key is not an Ed25519 private key")
		}
		return priv, nil
	}

	decoded, err := hex.DecodeString(string(trimmed))
	if err != nil {
		return nil, fmt.Errorf("expected PEM PRIVATE KEY or 128-char hex key: %w", err)
	}
	if len(decoded) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d bytes (want %d)", len(decoded), ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(decoded), nil
}
