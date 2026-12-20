package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/breexzed/airlockd"
)

const (
	maxRequestBytes     = 64 << 10 // 64 KiB cap on signed caller requests
	defaultRequestSkew  = 60 * time.Second
	maxNonceLength      = 128
	maxReplayCacheItems = 10000
)

// SignedRequest is the JWS-style wire envelope sent to airlockd serve.
// View selects which pinned caller public key verifies Signature over exact Payload bytes
// BEFORE any Payload JSON is decoded.
type SignedRequest struct {
	View      string `json:"view"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// CallerRequest is the signed JSON body inside SignedRequest.Payload.
type CallerRequest struct {
	View          string    `json:"view"`
	Action        string    `json:"action"` // "discover" | "disclose"
	AllPermitted  bool      `json:"all_permitted,omitempty"`
	RequestedKeys []string  `json:"requested_keys,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
	Nonce         string    `json:"nonce"`
}

// SignCallerRequest serializes and Ed25519-signs a CallerRequest for airlockd serve.
func SignCallerRequest(priv ed25519.PrivateKey, req CallerRequest) (SignedRequest, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedRequest{}, fmt.Errorf("invalid ed25519 private key length %d", len(priv))
	}
	if req.View == "" || req.Action == "" || req.Nonce == "" {
		return SignedRequest{}, errors.New("view, action, and nonce are required")
	}
	if req.Timestamp.IsZero() {
		req.Timestamp = time.Now().UTC()
	} else {
		req.Timestamp = req.Timestamp.UTC()
	}

	raw, err := json.Marshal(req)
	if err != nil {
		return SignedRequest{}, fmt.Errorf("marshal caller request: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	sig := ed25519.Sign(priv, []byte(encoded))
	return SignedRequest{
		View:      req.View,
		Payload:   encoded,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}

type nonceCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
	ttl     time.Duration
}

func newNonceCache(ttl time.Duration) *nonceCache {
	return &nonceCache{
		entries: make(map[string]time.Time),
		ttl:     ttl,
	}
}

// CheckAndMark rejects replayed nonces and prunes expired ones.
// Returns ("replayed_nonce") on replay, ("replay_cache_full") if flooded, or "" on success.
func (c *nonceCache) CheckAndMark(key string, now time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, exp := range c.entries {
		if !now.Before(exp) {
			delete(c.entries, k)
		}
	}
	if _, exists := c.entries[key]; exists {
		return "replayed_nonce"
	}
	if len(c.entries) >= maxReplayCacheItems {
		return "replay_cache_full"
	}
	c.entries[key] = now.Add(c.ttl)
	return ""
}

type serveDaemon struct {
	cfg        airlock.HostConfig
	hostPriv   ed25519.PrivateKey
	callerKeys map[string]ed25519.PublicKey
	nonces     *nonceCache
	skew       time.Duration
	nowFn      func() time.Time
}

func newServeHandler(cfg airlock.HostConfig, hostPriv ed25519.PrivateKey, skew time.Duration, nowFn func() time.Time) (http.Handler, error) {
	callerKeys := make(map[string]ed25519.PublicKey)
	for name, view := range cfg.Views {
		if view.CallerPubKeyHex == "" {
			continue
		}
		raw, err := hex.DecodeString(view.CallerPubKeyHex)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("view %q: invalid caller_pubkey_hex", name)
		}
		callerKeys[name] = ed25519.PublicKey(raw)
	}
	if len(callerKeys) == 0 {
		return nil, errors.New("serve requires at least one view with caller_pubkey_hex configured")
	}
	if skew <= 0 {
		skew = defaultRequestSkew
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	d := &serveDaemon{
		cfg:        cfg,
		hostPriv:   hostPriv,
		callerKeys: callerKeys,
		nonces:     newNonceCache(2 * skew),
		skew:       skew,
		nowFn:      nowFn,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/discover", func(w http.ResponseWriter, r *http.Request) {
		d.handleEndpoint(w, r, "discover")
	})
	mux.HandleFunc("/disclose", func(w http.ResponseWriter, r *http.Request) {
		d.handleEndpoint(w, r, "disclose")
	})
	return mux, nil
}

func (d *serveDaemon) handleEndpoint(w http.ResponseWriter, r *http.Request, expectedAction string) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}

	var env SignedRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed_request")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "malformed_request")
		return
	}
	if env.View == "" || env.Payload == "" || env.Signature == "" {
		writeJSONError(w, http.StatusForbidden, "unauthorized")
		return
	}

	// Authenticate view + Ed25519 signature BEFORE decoding Payload JSON.
	// Unknown view and invalid signature return the exact same 403 error (no view oracle).
	callerPub, ok := d.callerKeys[env.View]
	if !ok {
		writeJSONError(w, http.StatusForbidden, "unauthorized")
		return
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		writeJSONError(w, http.StatusForbidden, "unauthorized")
		return
	}
	if !ed25519.Verify(callerPub, []byte(env.Payload), sigBytes) {
		writeJSONError(w, http.StatusForbidden, "unauthorized")
		return
	}

	// Signature is verified; now decode Payload strictly.
	payloadBytes, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed_payload")
		return
	}
	var req CallerRequest
	pdec := json.NewDecoder(bytes.NewReader(payloadBytes))
	pdec.DisallowUnknownFields()
	if err := pdec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed_payload")
		return
	}
	if err := pdec.Decode(&struct{}{}); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "malformed_payload")
		return
	}

	if req.View != env.View {
		writeJSONError(w, http.StatusForbidden, "unauthorized")
		return
	}
	if req.Action != expectedAction {
		writeJSONError(w, http.StatusBadRequest, "action_mismatch")
		return
	}
	if req.Nonce == "" || len(req.Nonce) > maxNonceLength {
		writeJSONError(w, http.StatusBadRequest, "invalid_nonce")
		return
	}

	now := d.nowFn().UTC()
	if req.Timestamp.IsZero() || req.Timestamp.Before(now.Add(-d.skew)) || req.Timestamp.After(now.Add(d.skew)) {
		writeJSONError(w, http.StatusForbidden, "stale_request")
		return
	}

	if reason := d.nonces.CheckAndMark(req.View+"\x00"+req.Nonce, now); reason != "" {
		status := http.StatusForbidden
		if reason == "replay_cache_full" {
			status = http.StatusServiceUnavailable
		}
		writeJSONError(w, status, reason)
		return
	}

	policy, ok := d.cfg.PolicyForView(req.View)
	if !ok {
		writeJSONError(w, http.StatusForbidden, "unauthorized")
		return
	}

	obs := d.cfg.RunChecks()
	full, err := airlock.SignReceipt(d.hostPriv, obs, airlock.SignOptions{
		NodeKeyID: d.cfg.NodeKeyID,
		IssuedAt:  now,
		ExpiresAt: now.Add(d.cfg.TTL()),
		Nonce:     req.Nonce,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "sign_failed")
		return
	}

	if expectedAction == "discover" {
		if req.AllPermitted || len(req.RequestedKeys) > 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"view":           req.View,
			"permitted_keys": full.PermittedKeys(policy),
		})
		return
	}

	presented, err := full.Disclose(airlock.DisclosureRequest{
		AllPermitted:  req.AllPermitted,
		RequestedKeys: req.RequestedKeys,
		Nonce:         req.Nonce,
	}, policy)
	if err != nil {
		switch {
		case errors.Is(err, airlock.ErrDisclosureDenied):
			writeJSONError(w, http.StatusForbidden, "disclosure_denied")
		case errors.Is(err, airlock.ErrInvalidRequest):
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
		case errors.Is(err, airlock.ErrKeyNotFound):
			writeJSONError(w, http.StatusNotFound, "key_not_found")
		default:
			writeJSONError(w, http.StatusInternalServerError, "disclose_failed")
		}
		return
	}

	writeJSON(w, http.StatusOK, presented)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func runServe(args []string, stdout, stderr io.Writer, nowFn func() time.Time) int {
	fs := flag.NewFlagSet("airlockd serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}

	var (
		configPath string
		listenAddr string
		skew       time.Duration
	)
	fs.StringVar(&configPath, "config", "", "path to host JSON config file [required]")
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:8443", "listen address (host:port or unix:///path/to/airlockd.sock)")
	fs.DurationVar(&skew, "request-skew", defaultRequestSkew, "maximum allowed +/- timestamp skew on signed caller requests")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeServeUsage(fs, stdout)
			return exitOK
		}
		fmt.Fprintln(stderr)
		writeServeUsage(fs, stderr)
		return exitUsage
	}
	if fs.NArg() > 0 || configPath == "" || listenAddr == "" {
		fmt.Fprintln(stderr, "error: --config and --listen are required")
		fmt.Fprintln(stderr)
		writeServeUsage(fs, stderr)
		return exitUsage
	}

	cfg, err := airlock.LoadHostConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load config %q: %v\n", configPath, err)
		return exitError
	}
	priv, err := loadEd25519PrivateKey(cfg.PrivateKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load private key %q: %v\n", cfg.PrivateKeyPath, err)
		return exitError
	}
	handler, err := newServeHandler(cfg, priv, skew, nowFn)
	if err != nil {
		fmt.Fprintf(stderr, "error: init server: %v\n", err)
		return exitError
	}

	var ln net.Listener
	var unixSockPath string
	if strings.HasPrefix(listenAddr, "unix://") {
		unixSockPath = strings.TrimPrefix(listenAddr, "unix://")
		if unixSockPath == "" {
			fmt.Fprintln(stderr, "error: unix:// socket path cannot be empty")
			return exitUsage
		}
		_ = os.Remove(unixSockPath)
		ln, err = net.Listen("unix", unixSockPath)
		if err == nil {
			_ = os.Chmod(unixSockPath, 0o660)
		}
	} else {
		ln, err = net.Listen("tcp", listenAddr)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: listen %q: %v\n", listenAddr, err)
		return exitError
	}
	if unixSockPath != "" {
		defer os.Remove(unixSockPath)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	fmt.Fprintf(stdout, "airlockd listening on %s (node_key_id=%s)\n", listenAddr, cfg.NodeKeyID)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "error: serve: %v\n", err)
		return exitError
	}
	return exitOK
}

func writeServeUsage(fs *flag.FlagSet, w io.Writer) {
	fmt.Fprintln(w, "airlockd serve runs the networked daemon serving signed POST /discover and POST /disclose requests.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  airlockd serve --config <file> [--listen <addr>] [--request-skew <dur>]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	prev := fs.Output()
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(prev)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Examples:")
	fmt.Fprintln(w, "  airlockd serve --config /etc/airlockd/policy.json --listen 10.0.1.10:8443")
	fmt.Fprintln(w, "  airlockd serve --config /etc/airlockd/policy.json --listen unix:///run/airlockd.sock")
}

func runRequest(args []string, stdout, stderr io.Writer, nowFn func() time.Time) int {
	fs := flag.NewFlagSet("airlockd request", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}

	var (
		targetURL    string
		viewName     string
		privPath     string
		discover     bool
		allPermitted bool
		keys         keyList
		nonce        string
		timeout      time.Duration
	)
	fs.StringVar(&targetURL, "url", "", "base URL of airlockd server (http://host:port or unix:///path/to/sock) [required]")
	fs.StringVar(&viewName, "view", "", "view name registered on the target host [required]")
	fs.StringVar(&privPath, "priv-key", "", "caller Ed25519 private key file (PEM or 128-char hex) [required]")
	fs.BoolVar(&discover, "discover", false, "call POST /discover to list permitted keys for --view")
	fs.BoolVar(&allPermitted, "all-permitted", false, "call POST /disclose requesting all permitted keys")
	fs.Var(&keys, "key", "call POST /disclose requesting one specific key (repeatable)")
	fs.StringVar(&nonce, "nonce", "", "anti-replay nonce (auto-generated 128-bit hex if omitted)")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "HTTP request timeout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeRequestUsage(fs, stdout)
			return exitOK
		}
		fmt.Fprintln(stderr)
		writeRequestUsage(fs, stderr)
		return exitUsage
	}
	if fs.NArg() > 0 || targetURL == "" || viewName == "" || privPath == "" {
		fmt.Fprintln(stderr, "error: --url, --view, and --priv-key are required")
		fmt.Fprintln(stderr)
		writeRequestUsage(fs, stderr)
		return exitUsage
	}
	if discover && (allPermitted || len(keys) > 0) {
		fmt.Fprintln(stderr, "error: --discover cannot be combined with --all-permitted or --key")
		return exitUsage
	}
	if !discover && !allPermitted && len(keys) == 0 {
		fmt.Fprintln(stderr, "error: specify --discover, --all-permitted, or at least one --key")
		return exitUsage
	}
	if allPermitted && len(keys) > 0 {
		fmt.Fprintln(stderr, "error: cannot set both --all-permitted and --key")
		return exitUsage
	}

	priv, err := loadEd25519PrivateKey(privPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load caller private key %q: %v\n", privPath, err)
		return exitError
	}

	if nonce == "" {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			fmt.Fprintf(stderr, "error: generate nonce: %v\n", err)
			return exitError
		}
		nonce = hex.EncodeToString(buf[:])
	}

	action := "disclose"
	endpoint := "/disclose"
	if discover {
		action = "discover"
		endpoint = "/discover"
	}

	signed, err := SignCallerRequest(priv, CallerRequest{
		View:          viewName,
		Action:        action,
		AllPermitted:  allPermitted,
		RequestedKeys: keys,
		Timestamp:     nowFn().UTC(),
		Nonce:         nonce,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: sign request: %v\n", err)
		return exitError
	}
	bodyBytes, err := json.Marshal(signed)
	if err != nil {
		fmt.Fprintf(stderr, "error: encode request: %v\n", err)
		return exitError
	}

	client := &http.Client{Timeout: timeout}
	reqURL := strings.TrimRight(targetURL, "/") + endpoint
	if strings.HasPrefix(targetURL, "unix://") {
		sockPath := strings.TrimPrefix(targetURL, "unix://")
		client.Transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		}
		reqURL = "http://airlockd.unix" + endpoint
	}

	resp, err := client.Post(reqURL, "application/json", bytes.NewReader(bodyBytes))
	if err != nil {
		fmt.Fprintf(stderr, "error: request failed: %v\n", err)
		return exitError
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, (10<<20)+1))
	if err != nil {
		fmt.Fprintf(stderr, "error: read response: %v\n", err)
		return exitError
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "error: server returned HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(respBody)))
		return exitError
	}

	_, _ = stdout.Write(respBody)
	return exitOK
}

func writeRequestUsage(fs *flag.FlagSet, w io.Writer) {
	fmt.Fprintln(w, "airlockd request sends an Ed25519-signed discover or disclose request to a running airlockd server.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  airlockd request --url <url> --view <name> --priv-key <file> (--discover | --all-permitted | --key <k>...) [--nonce <n>]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	prev := fs.Output()
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(prev)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Example:")
	fmt.Fprintln(w, "  airlockd request --url http://10.0.1.10:8443 --view peer --priv-key peer.key --key proc.worker.exe \\")
	fmt.Fprintln(w, "    | airlock-verify --pubkey host-a.pub --require proc.worker.exe")
}
