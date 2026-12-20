package airlock

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"sort"
	"time"
)

const (
	// TrustTierUserspaceSelfReport honestly marks local userspace observations on a standard VM.
	TrustTierUserspaceSelfReport = "userspace_self_report"

	saltBytes = 16 // 128-bit crypto/rand salt per observation
)

var (
	ErrDisclosureDenied = errors.New("disclosure_denied")
	ErrInvalidRequest   = errors.New("invalid_disclosure_request")
	ErrKeyNotFound      = errors.New("key_not_found")
)

// Payload is the signed envelope body. It contains only opaque salted commitments,
// never claim keys, values, or internal file paths.
type Payload struct {
	TrustTier   string    `json:"trust_tier"`
	NodeKeyID   string    `json:"node_key_id"`
	IssuedAt    time.Time `json:"issued_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Nonce       string    `json:"nonce,omitempty"`
	Commitments []string  `json:"commitments"`
}

// Disclosure pairs one Observation with the 128-bit random salt used to commit it.
type Disclosure struct {
	Salt        string      `json:"salt"`
	Observation Observation `json:"observation"`
}

// Receipt is a JWS-style Ed25519-signed status receipt with selective disclosures.
// Payload and Signature are base64url (no padding) so verifiers check the exact signed bytes.
type Receipt struct {
	Payload     string       `json:"payload"`
	Signature   string       `json:"signature"`
	Disclosures []Disclosure `json:"disclosures"`
}

// SignOptions configures metadata for SignReceipt.
type SignOptions struct {
	NodeKeyID string
	IssuedAt  time.Time // defaults to time.Now().UTC() if zero
	ExpiresAt time.Time // required; must be after IssuedAt
	Nonce     string    // optional anti-replay challenge
}

// DisclosurePolicy is an auth-agnostic allowlist of keys a caller/view may discover or request.
type DisclosurePolicy struct {
	AllowedKeys []string `json:"allowed_keys"`
}

// DisclosureRequest asks a host for either all permitted keys or a specific subset.
type DisclosureRequest struct {
	RequestedKeys []string `json:"requested_keys,omitempty"`
	AllPermitted  bool     `json:"all_permitted,omitempty"`
	Nonce         string   `json:"nonce,omitempty"`
}

// SignReceipt commits every Observation with a fresh 128-bit crypto/rand salt, sorts the
// commitments deterministically, and signs the exact encoded Payload bytes with Ed25519.
func SignReceipt(priv ed25519.PrivateKey, obs []Observation, opts SignOptions) (Receipt, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Receipt{}, fmt.Errorf("invalid ed25519 private key length %d", len(priv))
	}
	if opts.NodeKeyID == "" {
		return Receipt{}, errors.New("node_key_id is required")
	}

	issuedAt := opts.IssuedAt.UTC()
	if issuedAt.IsZero() {
		issuedAt = time.Now().UTC()
	}
	expiresAt := opts.ExpiresAt.UTC()
	if expiresAt.IsZero() || !expiresAt.After(issuedAt) {
		return Receipt{}, errors.New("expires_at must be after issued_at")
	}
	if len(obs) == 0 {
		return Receipt{}, errors.New("at least one observation is required")
	}

	seenKeys := make(map[string]struct{}, len(obs))
	disclosures := make([]Disclosure, 0, len(obs))
	commitments := make([]string, 0, len(obs))

	for i, ob := range obs {
		if ob.Key == "" {
			return Receipt{}, fmt.Errorf("observation[%d] has empty key", i)
		}
		if _, dup := seenKeys[ob.Key]; dup {
			return Receipt{}, fmt.Errorf("duplicate observation key %q", ob.Key)
		}
		if !ob.State.Valid() {
			return Receipt{}, fmt.Errorf("observation %q has invalid TriState %q", ob.Key, ob.State)
		}
		seenKeys[ob.Key] = struct{}{}

		salt, err := randomSaltHex()
		if err != nil {
			return Receipt{}, fmt.Errorf("generate salt: %w", err)
		}
		disclosures = append(disclosures, Disclosure{Salt: salt, Observation: ob})
		commitments = append(commitments, commitObservation(salt, ob))
	}

	// Deterministic ordering hides original collection order.
	sort.Strings(commitments)

	payloadBytes, err := json.Marshal(Payload{
		TrustTier:   TrustTierUserspaceSelfReport,
		NodeKeyID:   opts.NodeKeyID,
		IssuedAt:    issuedAt,
		ExpiresAt:   expiresAt,
		Nonce:       opts.Nonce,
		Commitments: commitments,
	})
	if err != nil {
		return Receipt{}, fmt.Errorf("marshal payload: %w", err)
	}

	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := ed25519.Sign(priv, []byte(encodedPayload))

	return Receipt{
		Payload:     encodedPayload,
		Signature:   base64.RawURLEncoding.EncodeToString(sig),
		Disclosures: disclosures,
	}, nil
}

// Select returns a presented Receipt containing only the requested keys, preserving
// the exact signed Payload and Signature. It is purely cryptographic and policy-unaware.
func (r Receipt) Select(keys ...string) (Receipt, error) {
	if len(keys) == 0 {
		return Receipt{}, fmt.Errorf("%w: at least one key is required", ErrInvalidRequest)
	}

	byKey := make(map[string]Disclosure, len(r.Disclosures))
	for _, d := range r.Disclosures {
		byKey[d.Observation.Key] = d
	}

	seen := make(map[string]struct{}, len(keys))
	selected := make([]Disclosure, 0, len(keys))
	for _, k := range keys {
		if k == "" {
			return Receipt{}, fmt.Errorf("%w: empty key", ErrInvalidRequest)
		}
		if _, dup := seen[k]; dup {
			return Receipt{}, fmt.Errorf("%w: duplicate key %q", ErrInvalidRequest, k)
		}
		seen[k] = struct{}{}

		d, ok := byKey[k]
		if !ok {
			return Receipt{}, fmt.Errorf("%w: %q", ErrKeyNotFound, k)
		}
		selected = append(selected, d)
	}

	return Receipt{
		Payload:     r.Payload,
		Signature:   r.Signature,
		Disclosures: selected,
	}, nil
}

func allowedKeySet(policy DisclosurePolicy) map[string]struct{} {
	allowed := make(map[string]struct{}, len(policy.AllowedKeys))
	for _, k := range policy.AllowedKeys {
		if k != "" {
			allowed[k] = struct{}{}
		}
	}
	return allowed
}

// PermittedKeys returns the sorted list of keys present in this receipt that are also
// allowed by policy, enabling permission-gated discovery without leaking other keys.
func (r Receipt) PermittedKeys(policy DisclosurePolicy) []string {
	allowed := allowedKeySet(policy)

	var visible []string
	seen := make(map[string]struct{}, len(r.Disclosures))
	for _, d := range r.Disclosures {
		k := d.Observation.Key
		if _, ok := allowed[k]; ok {
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				visible = append(visible, k)
			}
		}
	}
	sort.Strings(visible)
	return visible
}

// Disclose enforces policy before calling Select. Unauthorized requested keys always
// return ErrDisclosureDenied before inspecting the receipt, preventing existence oracles.
func (r Receipt) Disclose(req DisclosureRequest, policy DisclosurePolicy) (Receipt, error) {
	if req.AllPermitted && len(req.RequestedKeys) > 0 {
		return Receipt{}, fmt.Errorf("%w: cannot set both all_permitted and requested_keys", ErrInvalidRequest)
	}
	if !req.AllPermitted && len(req.RequestedKeys) == 0 {
		return Receipt{}, fmt.Errorf("%w: must set either all_permitted or requested_keys", ErrInvalidRequest)
	}

	allowed := allowedKeySet(policy)

	if req.AllPermitted {
		if len(allowed) == 0 {
			return Receipt{}, fmt.Errorf("%w: no keys permitted by policy", ErrDisclosureDenied)
		}
		keys := r.PermittedKeys(policy)
		if len(keys) == 0 {
			return Receipt{}, fmt.Errorf("%w: none of the permitted keys are present in receipt", ErrKeyNotFound)
		}
		return r.Select(keys...)
	}

	// Authorize every requested key BEFORE touching r.Disclosures (no existence oracle).
	seen := make(map[string]struct{}, len(req.RequestedKeys))
	for _, k := range req.RequestedKeys {
		if k == "" {
			return Receipt{}, fmt.Errorf("%w: empty key", ErrInvalidRequest)
		}
		if _, dup := seen[k]; dup {
			return Receipt{}, fmt.Errorf("%w: duplicate key %q", ErrInvalidRequest, k)
		}
		seen[k] = struct{}{}
		if _, ok := allowed[k]; !ok {
			return Receipt{}, fmt.Errorf("%w: %q", ErrDisclosureDenied, k)
		}
	}

	return r.Select(req.RequestedKeys...)
}

// commitObservation hashes (salt, key, state, value, reason, sources) with unambiguous
// length-prefixed framing into a hex-encoded SHA-256 commitment.
func commitObservation(salt string, obs Observation) string {
	h := sha256.New()
	writeFramedString(h, salt)
	writeFramedString(h, obs.Key)
	writeFramedString(h, string(obs.State))
	writeFramedString(h, obs.Value)
	writeFramedString(h, obs.Reason)

	writeUint32(h, uint32(len(obs.Sources)))
	for _, src := range obs.Sources {
		writeFramedString(h, src.Path)
		writeFramedString(h, src.SHA256)
		writeFramedString(h, src.ObservedAt.UTC().Format(time.RFC3339Nano))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeFramedString(h hash.Hash, s string) {
	writeUint32(h, uint32(len(s)))
	_, _ = h.Write([]byte(s))
}

func writeUint32(h hash.Hash, n uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], n)
	_, _ = h.Write(buf[:])
}

func randomSaltHex() (string, error) {
	var buf [saltBytes]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}
