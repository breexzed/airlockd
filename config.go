package airlock

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	CheckKindFile           = "file"
	CheckKindSQLite         = "sqlite"
	CheckKindProcessPIDFile = "process_pidfile"
)

// HostConfig defines what checks a host runs and which caller views may discover or
// request each check key. Checks not listed in a view remain sealed by default.
type HostConfig struct {
	NodeKeyID      string                `json:"node_key_id"`
	PrivateKeyPath string                `json:"private_key_path"`
	ReceiptTTL     string                `json:"receipt_ttl"`
	Checks         []CheckConfig         `json:"checks"`
	Views          map[string]ViewConfig `json:"views"`

	parsedTTL time.Duration
}

// CheckConfig declares one narrow host observation.
type CheckConfig struct {
	Key                string `json:"key"`
	Kind               string `json:"kind"` // "file" | "sqlite" | "process_pidfile"
	Path               string `json:"path"`
	ExpectSHA256       string `json:"expect_sha256,omitempty"`
	RequireMemoryLimit bool   `json:"require_memory_limit,omitempty"`
}

// ViewConfig binds a named caller scope (e.g. "peer", "auditor") to its allowlist
// and optional pinned Ed25519 caller public key (required for networked serve mode).
type ViewConfig struct {
	CallerPubKeyHex string   `json:"caller_pubkey_hex,omitempty"`
	AllowedKeys     []string `json:"allowed_keys"`
}

// LoadHostConfig reads and strictly validates a JSON host configuration file.
func LoadHostConfig(path string) (HostConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return HostConfig{}, err
	}
	return ParseHostConfig(raw)
}

// ParseHostConfig decodes JSON with DisallowUnknownFields and validates all invariants.
func ParseHostConfig(raw []byte) (HostConfig, error) {
	var cfg HostConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return HostConfig{}, fmt.Errorf("decode host config: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return HostConfig{}, errors.New("decode host config: trailing data after JSON object")
	}
	if err := cfg.Validate(); err != nil {
		return HostConfig{}, err
	}
	return cfg, nil
}

// Validate checks all config fields and cross-references view allowlists against checks.
func (c *HostConfig) Validate() error {
	if c.NodeKeyID == "" {
		return errors.New("node_key_id is required")
	}
	if c.PrivateKeyPath == "" {
		return errors.New("private_key_path is required")
	}
	ttl, err := time.ParseDuration(c.ReceiptTTL)
	if err != nil || ttl <= 0 {
		return fmt.Errorf("receipt_ttl %q must be a positive duration (e.g. 5m)", c.ReceiptTTL)
	}
	c.parsedTTL = ttl

	if len(c.Checks) == 0 {
		return errors.New("at least one check is required")
	}

	checkKeys := make(map[string]struct{}, len(c.Checks))
	for i, chk := range c.Checks {
		if chk.Key == "" {
			return fmt.Errorf("checks[%d]: key is required", i)
		}
		if _, dup := checkKeys[chk.Key]; dup {
			return fmt.Errorf("checks[%d]: duplicate check key %q", i, chk.Key)
		}
		if chk.Path == "" {
			return fmt.Errorf("checks[%d] (%s): path is required", i, chk.Key)
		}

		switch chk.Kind {
		case CheckKindFile:
			if chk.RequireMemoryLimit {
				return fmt.Errorf("checks[%d] (%s): require_memory_limit is only valid for %s", i, chk.Key, CheckKindProcessPIDFile)
			}
			if chk.ExpectSHA256 != "" {
				if err := validateSHA256Hex(chk.ExpectSHA256); err != nil {
					return fmt.Errorf("checks[%d] (%s): expect_sha256: %w", i, chk.Key, err)
				}
			}
		case CheckKindSQLite:
			if chk.ExpectSHA256 != "" {
				return fmt.Errorf("checks[%d] (%s): expect_sha256 is not supported for %s", i, chk.Key, CheckKindSQLite)
			}
			if chk.RequireMemoryLimit {
				return fmt.Errorf("checks[%d] (%s): require_memory_limit is only valid for %s", i, chk.Key, CheckKindProcessPIDFile)
			}
		case CheckKindProcessPIDFile:
			if chk.ExpectSHA256 != "" {
				if err := validateSHA256Hex(chk.ExpectSHA256); err != nil {
					return fmt.Errorf("checks[%d] (%s): expect_sha256: %w", i, chk.Key, err)
				}
			}
		default:
			return fmt.Errorf("checks[%d] (%s): unsupported kind %q", i, chk.Key, chk.Kind)
		}

		checkKeys[chk.Key] = struct{}{}
	}

	if len(c.Views) == 0 {
		return errors.New("at least one view is required")
	}
	for viewName, view := range c.Views {
		if viewName == "" {
			return errors.New("view name cannot be empty")
		}
		if len(view.AllowedKeys) == 0 {
			return fmt.Errorf("view %q: allowed_keys cannot be empty", viewName)
		}
		if view.CallerPubKeyHex != "" {
			decoded, err := hex.DecodeString(view.CallerPubKeyHex)
			if err != nil || len(decoded) != ed25519.PublicKeySize {
				return fmt.Errorf("view %q: caller_pubkey_hex must be 64-char hex Ed25519 public key", viewName)
			}
		}

		seen := make(map[string]struct{}, len(view.AllowedKeys))
		for _, k := range view.AllowedKeys {
			if k == "" {
				return fmt.Errorf("view %q: allowed_keys contains empty key", viewName)
			}
			if _, dup := seen[k]; dup {
				return fmt.Errorf("view %q: duplicate key %q in allowed_keys", viewName, k)
			}
			if _, ok := checkKeys[k]; !ok {
				return fmt.Errorf("view %q: allowed key %q does not match any declared check", viewName, k)
			}
			seen[k] = struct{}{}
		}
	}

	return nil
}

// TTL returns the validated receipt lifetime.
func (c HostConfig) TTL() time.Duration {
	if c.parsedTTL > 0 {
		return c.parsedTTL
	}
	d, _ := time.ParseDuration(c.ReceiptTTL)
	return d
}

// PolicyForView returns the DisclosurePolicy for a named view, if defined.
func (c HostConfig) PolicyForView(name string) (DisclosurePolicy, bool) {
	v, ok := c.Views[name]
	if !ok {
		return DisclosurePolicy{}, false
	}
	keys := append([]string(nil), v.AllowedKeys...)
	return DisclosurePolicy{AllowedKeys: keys}, true
}

// RunChecks executes all configured checks against real local Linux state and returns
// narrow tri-state Observations with provenance.
func (c HostConfig) RunChecks() []Observation {
	out := make([]Observation, 0, len(c.Checks))
	for _, chk := range c.Checks {
		out = append(out, runOneCheck(chk))
	}
	return out
}

func runOneCheck(chk CheckConfig) Observation {
	switch chk.Kind {
	case CheckKindFile:
		return runFileCheck(chk)
	case CheckKindSQLite:
		return runSQLiteCheck(chk)
	case CheckKindProcessPIDFile:
		return runProcessPIDFileCheck(chk)
	default:
		return Observation{Key: chk.Key, State: StateUnobservable, Reason: "unsupported_check_kind"}
	}
}

func runFileCheck(chk CheckConfig) Observation {
	snap := InspectFile(chk.Path)
	if snap.State != StateTrue {
		return Observation{
			Key:     chk.Key,
			State:   StateUnobservable,
			Reason:  snap.Reason,
			Sources: snap.Sources,
		}
	}
	if chk.ExpectSHA256 != "" && !strings.EqualFold(snap.SHA256, chk.ExpectSHA256) {
		return Observation{
			Key:     chk.Key,
			State:   StateFalse,
			Value:   snap.SHA256,
			Reason:  "sha256_mismatch",
			Sources: snap.Sources,
		}
	}
	return Observation{
		Key:     chk.Key,
		State:   StateTrue,
		Value:   snap.SHA256,
		Sources: snap.Sources,
	}
}

func runSQLiteCheck(chk CheckConfig) Observation {
	snap := InspectSQLite(chk.Path)
	if snap.State != StateTrue {
		return Observation{
			Key:     chk.Key,
			State:   StateUnobservable,
			Reason:  snap.Reason,
			Sources: snap.Sources,
		}
	}
	return Observation{
		Key:     chk.Key,
		State:   StateTrue,
		Value:   snap.FormatVersion,
		Sources: snap.Sources,
	}
}

func runProcessPIDFileCheck(chk CheckConfig) Observation {
	pidSnap, raw := inspectFile(chk.Path, nil)
	if pidSnap.State != StateTrue {
		return Observation{
			Key:     chk.Key,
			State:   StateUnobservable,
			Reason:  pidSnap.Reason,
			Sources: pidSnap.Sources,
		}
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return Observation{
			Key:     chk.Key,
			State:   StateUnobservable,
			Reason:  "invalid_pidfile",
			Sources: pidSnap.Sources,
		}
	}

	procSnap := ProbeProcess(pid)
	return deriveProcessObservation(chk, pidSnap.Sources, procSnap)
}

// deriveProcessObservation converts a raw ProcessSnapshot into a narrow tri-state Observation.
// Enforces the invariant that "not_exposed" on MemoryMax always maps to UNOBSERVABLE,
// never FALSE or "unlimited".
func deriveProcessObservation(chk CheckConfig, pidSources []SourceRef, snap ProcessSnapshot) Observation {
	sources := make([]SourceRef, 0, len(pidSources)+len(snap.Sources))
	sources = append(sources, pidSources...)
	sources = append(sources, snap.Sources...)

	if snap.State != StateTrue {
		return Observation{
			Key:     chk.Key,
			State:   StateUnobservable,
			Reason:  snap.Reason,
			Sources: sources,
		}
	}

	if chk.RequireMemoryLimit {
		if snap.MemoryMax == "" || snap.MemoryMax == CgroupLimitNotExposed {
			return Observation{
				Key:     chk.Key,
				State:   StateUnobservable,
				Reason:  "cgroup_memory_limit_not_exposed",
				Sources: sources,
			}
		}
		if snap.MemoryMax == "max" {
			return Observation{
				Key:     chk.Key,
				State:   StateFalse,
				Value:   snap.MemoryMax,
				Reason:  "memory_limit_unlimited",
				Sources: sources,
			}
		}
	}

	if chk.ExpectSHA256 != "" && !strings.EqualFold(snap.ExeSHA256, chk.ExpectSHA256) {
		return Observation{
			Key:     chk.Key,
			State:   StateFalse,
			Value:   snap.ExeSHA256,
			Reason:  "exe_sha256_mismatch",
			Sources: sources,
		}
	}

	value := snap.ExeSHA256
	if chk.RequireMemoryLimit && chk.ExpectSHA256 == "" {
		value = snap.MemoryMax
	}
	return Observation{
		Key:     chk.Key,
		State:   StateTrue,
		Value:   value,
		Sources: sources,
	}
}

func validateSHA256Hex(s string) error {
	if len(s) != 64 {
		return fmt.Errorf("expected 64-char hex digest, got length %d", len(s))
	}
	if _, err := hex.DecodeString(s); err != nil {
		return fmt.Errorf("invalid hex: %w", err)
	}
	return nil
}
