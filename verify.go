package airlock

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"
)

const (
	// DefaultMaxFutureSkew is the default allowed clock skew for future-dated issued_at timestamps.
	DefaultMaxFutureSkew = 2 * time.Minute

	// UserspaceTrustNotice explicitly states what userspace_self_report does NOT guarantee.
	UserspaceTrustNotice = "trust_tier=userspace_self_report proves only what host userspace signed with this key; it does not prove host OS or kernel integrity on a standard VM."
)

var (
	ErrInvalidPublicKey    = errors.New("invalid_public_key")
	ErrInvalidSignature    = errors.New("invalid_signature")
	ErrInvalidPayload      = errors.New("invalid_payload")
	ErrNodeKeyMismatch     = errors.New("node_key_id_mismatch")
	ErrNonceMismatch       = errors.New("nonce_mismatch")
	ErrInvalidTimeWindow   = errors.New("invalid_time_window")
	ErrReceiptExpired      = errors.New("receipt_expired")
	ErrFutureIssuedAt      = errors.New("future_issued_at")
	ErrDuplicateDisclosure = errors.New("duplicate_disclosure_key")
	ErrCommitmentMismatch  = errors.New("commitment_mismatch")
)

// VerifyOptions configures offline cryptographic and freshness verification.
type VerifyOptions struct {
	ExpectedNodeKeyID string        // optional; if set, Payload.NodeKeyID must match
	ExpectedNonce     string        // optional; if set, Payload.Nonce must match
	Now               time.Time     // defaults to time.Now().UTC() if zero
	MaxFutureSkew     time.Duration // defaults to DefaultMaxFutureSkew (2m) if zero
}

// VerifiedReceipt is the output of Phase 1 (cryptographic + envelope verification).
// It proves signature, freshness, and commitment integrity, independent of policy rules.
type VerifiedReceipt struct {
	Payload          Payload                `json:"payload"`
	Disclosed        map[string]Observation `json:"disclosed"`
	UndisclosedCount int                    `json:"undisclosed_count"`
	TrustNotice      string                 `json:"trust_notice"`
}

// VerifyPolicy defines Phase 2 required-claim checks against a VerifiedReceipt.
type VerifyPolicy struct {
	RequiredTrue   []string          `json:"required_true,omitempty"`
	RequiredValues map[string]string `json:"required_values,omitempty"`
}

// PolicyFailure describes one unmet policy requirement.
type PolicyFailure struct {
	Key    string `json:"key"`
	Reason string `json:"reason"` // missing_disclosure | claim_unobservable | claim_false | value_mismatch
	Detail string `json:"detail,omitempty"`
}

// PolicyResult is the output of Phase 2 (policy verification).
type PolicyResult struct {
	Passed   bool            `json:"passed"`
	Failures []PolicyFailure `json:"failures,omitempty"`
}

// VerifyReceipt performs Phase 1 offline verification against an out-of-band Ed25519 public key.
// Signature verification runs on exact encoded payload bytes before any JSON decoding.
func VerifyReceipt(receipt Receipt, pub ed25519.PublicKey, opts VerifyOptions) (VerifiedReceipt, error) {
	if len(pub) != ed25519.PublicKeySize {
		return VerifiedReceipt{}, fmt.Errorf("%w: length %d", ErrInvalidPublicKey, len(pub))
	}
	if opts.MaxFutureSkew < 0 {
		return VerifiedReceipt{}, fmt.Errorf("%w: negative max_future_skew", ErrInvalidTimeWindow)
	}
	if receipt.Payload == "" || receipt.Signature == "" {
		return VerifiedReceipt{}, fmt.Errorf("%w: missing payload or signature", ErrInvalidSignature)
	}

	// 1. Verify Ed25519 signature over exact encoded payload bytes BEFORE parsing JSON.
	sigBytes, err := base64.RawURLEncoding.DecodeString(receipt.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return VerifiedReceipt{}, fmt.Errorf("%w: malformed signature encoding", ErrInvalidSignature)
	}
	if !ed25519.Verify(pub, []byte(receipt.Payload), sigBytes) {
		return VerifiedReceipt{}, ErrInvalidSignature
	}

	// 2. Decode Payload strictly with DisallowUnknownFields and no trailing tokens.
	payloadBytes, err := base64.RawURLEncoding.DecodeString(receipt.Payload)
	if err != nil {
		return VerifiedReceipt{}, fmt.Errorf("%w: malformed payload encoding", ErrInvalidPayload)
	}
	var payload Payload
	dec := json.NewDecoder(bytes.NewReader(payloadBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return VerifiedReceipt{}, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return VerifiedReceipt{}, fmt.Errorf("%w: trailing payload data", ErrInvalidPayload)
	}

	// 3. Validate trust tier, key ID, and optional nonce.
	if payload.TrustTier != TrustTierUserspaceSelfReport {
		return VerifiedReceipt{}, fmt.Errorf("%w: unsupported trust_tier %q", ErrInvalidPayload, payload.TrustTier)
	}
	if payload.NodeKeyID == "" {
		return VerifiedReceipt{}, fmt.Errorf("%w: empty node_key_id", ErrInvalidPayload)
	}
	if opts.ExpectedNodeKeyID != "" && payload.NodeKeyID != opts.ExpectedNodeKeyID {
		return VerifiedReceipt{}, fmt.Errorf("%w: got %q, want %q", ErrNodeKeyMismatch, payload.NodeKeyID, opts.ExpectedNodeKeyID)
	}
	if opts.ExpectedNonce != "" && payload.Nonce != opts.ExpectedNonce {
		return VerifiedReceipt{}, fmt.Errorf("%w: got %q, want %q", ErrNonceMismatch, payload.Nonce, opts.ExpectedNonce)
	}

	// 4. Validate freshness window (reject invalid window, expired, and future-dated issued_at).
	if payload.IssuedAt.IsZero() || payload.ExpiresAt.IsZero() || !payload.ExpiresAt.After(payload.IssuedAt) {
		return VerifiedReceipt{}, ErrInvalidTimeWindow
	}
	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxSkew := opts.MaxFutureSkew
	if maxSkew == 0 {
		maxSkew = DefaultMaxFutureSkew
	}
	if now.After(payload.ExpiresAt) {
		return VerifiedReceipt{}, fmt.Errorf("%w: expired at %s (now %s)", ErrReceiptExpired, payload.ExpiresAt.UTC().Format(time.RFC3339), now.Format(time.RFC3339))
	}
	if payload.IssuedAt.After(now.Add(maxSkew)) {
		return VerifiedReceipt{}, fmt.Errorf("%w: issued_at %s exceeds now + %s", ErrFutureIssuedAt, payload.IssuedAt.UTC().Format(time.RFC3339), maxSkew)
	}

	// 5. Re-hash every disclosed (salt, Observation) against the signed commitment set.
	commitSet := make(map[string]bool, len(payload.Commitments))
	for _, c := range payload.Commitments {
		if c == "" || commitSet[c] {
			return VerifiedReceipt{}, fmt.Errorf("%w: empty or duplicate commitment", ErrInvalidPayload)
		}
		commitSet[c] = true
	}

	usedCommit := make(map[string]bool, len(receipt.Disclosures))
	disclosed := make(map[string]Observation, len(receipt.Disclosures))
	for _, d := range receipt.Disclosures {
		if len(d.Salt) != saltBytes*2 {
			return VerifiedReceipt{}, fmt.Errorf("%w: invalid salt length for %q", ErrCommitmentMismatch, d.Observation.Key)
		}
		if _, err := hex.DecodeString(d.Salt); err != nil {
			return VerifiedReceipt{}, fmt.Errorf("%w: invalid salt hex for %q", ErrCommitmentMismatch, d.Observation.Key)
		}
		if d.Observation.Key == "" || !d.Observation.State.Valid() {
			return VerifiedReceipt{}, fmt.Errorf("%w: invalid observation %q", ErrCommitmentMismatch, d.Observation.Key)
		}
		if _, dup := disclosed[d.Observation.Key]; dup {
			return VerifiedReceipt{}, fmt.Errorf("%w: %q", ErrDuplicateDisclosure, d.Observation.Key)
		}

		recomputed := commitObservation(d.Salt, d.Observation)
		if !commitSet[recomputed] || usedCommit[recomputed] {
			return VerifiedReceipt{}, fmt.Errorf("%w: key %q does not match any signed commitment", ErrCommitmentMismatch, d.Observation.Key)
		}
		usedCommit[recomputed] = true
		disclosed[d.Observation.Key] = d.Observation
	}

	return VerifiedReceipt{
		Payload:          payload,
		Disclosed:        disclosed,
		UndisclosedCount: len(payload.Commitments) - len(disclosed),
		TrustNotice:      UserspaceTrustNotice,
	}, nil
}

// CheckPolicy performs Phase 2 policy verification on an already-verified receipt.
// Never passes if any required claim is missing, FALSE, or UNOBSERVABLE.
func CheckPolicy(verified VerifiedReceipt, policy VerifyPolicy) PolicyResult {
	var failures []PolicyFailure
	failedKeys := make(map[string]bool)

	checkTrue := func(key string) (Observation, bool) {
		obs, ok := verified.Disclosed[key]
		if !ok {
			failures = append(failures, PolicyFailure{Key: key, Reason: "missing_disclosure"})
			failedKeys[key] = true
			return Observation{}, false
		}
		switch obs.State {
		case StateTrue:
			return obs, true
		case StateUnobservable:
			failures = append(failures, PolicyFailure{Key: key, Reason: "claim_unobservable", Detail: obs.Reason})
			failedKeys[key] = true
			return obs, false
		case StateFalse:
			failures = append(failures, PolicyFailure{Key: key, Reason: "claim_false", Detail: obs.Reason})
			failedKeys[key] = true
			return obs, false
		default:
			failures = append(failures, PolicyFailure{Key: key, Reason: "invalid_state"})
			failedKeys[key] = true
			return obs, false
		}
	}

	for _, key := range policy.RequiredTrue {
		if failedKeys[key] {
			continue
		}
		checkTrue(key)
	}

	valKeys := make([]string, 0, len(policy.RequiredValues))
	for k := range policy.RequiredValues {
		valKeys = append(valKeys, k)
	}
	sort.Strings(valKeys)

	for _, key := range valKeys {
		if failedKeys[key] {
			continue
		}
		obs, ok := checkTrue(key)
		if !ok {
			continue
		}
		want := policy.RequiredValues[key]
		if obs.Value != want {
			failures = append(failures, PolicyFailure{
				Key:    key,
				Reason: "value_mismatch",
				Detail: fmt.Sprintf("got %q, want %q", obs.Value, want),
			})
		}
	}

	return PolicyResult{
		Passed:   len(failures) == 0,
		Failures: failures,
	}
}
