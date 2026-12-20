package airlock

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func testKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return pub, priv
}

func sampleObservations() []Observation {
	now := time.Date(2026, 12, 20, 12, 0, 0, 123456789, time.UTC)
	return []Observation{
		{
			Key:   "proc.exe_sha256",
			State: StateTrue,
			Value: "aaaa1111",
			Sources: []SourceRef{
				{Path: "/proc/42/exe", SHA256: "aaaa1111", ObservedAt: now},
			},
		},
		{
			Key:   "sqlite.header_valid",
			State: StateTrue,
			Value: "wal",
			Sources: []SourceRef{
				{Path: "/var/lib/app/state.db", SHA256: "bbbb2222", ObservedAt: now},
			},
		},
		{
			Key:    "config.secret_flag",
			State:  StateFalse,
			Reason: "flag_disabled",
			Sources: []SourceRef{
				{Path: "/etc/app/secret.toml", SHA256: "cccc3333", ObservedAt: now},
			},
		},
	}
}

func TestSignReceiptAndSelectiveDisclosure(t *testing.T) {
	pub, priv := testKeypair(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	full, err := SignReceipt(priv, sampleObservations(), SignOptions{
		NodeKeyID: "host-alpha-2026",
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
		Nonce:     "req-nonce-99",
	})
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	// Verify Ed25519 signature over exact encoded payload bytes.
	sigBytes, err := base64.RawURLEncoding.DecodeString(full.Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if !ed25519.Verify(pub, []byte(full.Payload), sigBytes) {
		t.Fatalf("ed25519 signature did not verify over encoded payload bytes")
	}

	// Decode payload and confirm zero claim keys, values, or file paths appear inside it.
	rawPayload, err := base64.RawURLEncoding.DecodeString(full.Payload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	payloadStr := string(rawPayload)
	for _, secret := range []string{"proc.exe_sha256", "secret.toml", "aaaa1111", "flag_disabled"} {
		if strings.Contains(payloadStr, secret) {
			t.Fatalf("signed payload leaked %q: %s", secret, payloadStr)
		}
	}

	var p Payload
	if err := json.Unmarshal(rawPayload, &p); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if p.TrustTier != TrustTierUserspaceSelfReport {
		t.Fatalf("trust_tier = %q, want %q", p.TrustTier, TrustTierUserspaceSelfReport)
	}
	if p.NodeKeyID != "host-alpha-2026" || p.Nonce != "req-nonce-99" {
		t.Fatalf("unexpected payload metadata: %+v", p)
	}
	if len(p.Commitments) != 3 || !slices.IsSorted(p.Commitments) {
		t.Fatalf("expected 3 sorted commitments, got %v", p.Commitments)
	}

	// Select only 1 claim; signature and payload must stay identical and hidden claims absent.
	presented, err := full.Select("proc.exe_sha256")
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if presented.Payload != full.Payload || presented.Signature != full.Signature {
		t.Fatalf("Select altered Payload or Signature")
	}
	if len(presented.Disclosures) != 1 || presented.Disclosures[0].Observation.Key != "proc.exe_sha256" {
		t.Fatalf("unexpected disclosures: %+v", presented.Disclosures)
	}

	// Re-hash the disclosed claim and verify it matches one of the signed commitments.
	d := presented.Disclosures[0]
	if len(d.Salt) != 32 {
		t.Fatalf("salt length = %d, want 32 hex chars (128 bits)", len(d.Salt))
	}
	recomputed := commitObservation(d.Salt, d.Observation)
	if !slices.Contains(p.Commitments, recomputed) {
		t.Fatalf("recomputed commitment %s not found in signed commitments", recomputed)
	}

	// Ensure serialized presented receipt leaks zero undisclosed keys, values, or paths.
	wire, err := json.Marshal(presented)
	if err != nil {
		t.Fatalf("marshal presented receipt: %v", err)
	}
	for _, hidden := range []string{"sqlite.header_valid", "config.secret_flag", "/etc/app/secret.toml", "bbbb2222"} {
		if strings.Contains(string(wire), hidden) {
			t.Fatalf("presented receipt leaked hidden field %q", hidden)
		}
	}
}

func TestCommitmentLengthPrefixedFraming(t *testing.T) {
	// Guard against delimiter collisions: ("a:b", "c") vs ("a", "b:c") must never hash alike.
	obs1 := Observation{Key: "a:b", State: StateTrue, Value: "c"}
	obs2 := Observation{Key: "a", State: StateTrue, Value: "b:c"}

	c1 := commitObservation("00112233445566778899aabbccddeeff", obs1)
	c2 := commitObservation("00112233445566778899aabbccddeeff", obs2)
	if c1 == c2 {
		t.Fatalf("length-prefixed framing collision: %s == %s", c1, c2)
	}

	// Changing provenance path must change commitment hash.
	obs3 := Observation{
		Key:     "k",
		State:   StateTrue,
		Value:   "v",
		Sources: []SourceRef{{Path: "/a", SHA256: "11"}},
	}
	obs4 := Observation{
		Key:     "k",
		State:   StateTrue,
		Value:   "v",
		Sources: []SourceRef{{Path: "/b", SHA256: "11"}},
	}
	if commitObservation("00112233445566778899aabbccddeeff", obs3) == commitObservation("00112233445566778899aabbccddeeff", obs4) {
		t.Fatalf("provenance path change did not alter commitment")
	}
}

func TestPermissionGatedDiscoveryAndDisclosure(t *testing.T) {
	_, priv := testKeypair(t)
	now := time.Now().UTC()
	full, err := SignReceipt(priv, sampleObservations(), SignOptions{
		NodeKeyID: "host-alpha",
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	peerPolicy := DisclosurePolicy{
		AllowedKeys: []string{"proc.exe_sha256", "sqlite.header_valid", "future.uncollected_key"},
	}

	// Discovery only returns keys present in BOTH receipt and policy.
	visible := full.PermittedKeys(peerPolicy)
	wantVisible := []string{"proc.exe_sha256", "sqlite.header_valid"}
	if !slices.Equal(visible, wantVisible) {
		t.Fatalf("PermittedKeys = %v, want %v", visible, wantVisible)
	}

	// AllPermitted discloses only the allowed keys, never config.secret_flag.
	allRec, err := full.Disclose(DisclosureRequest{AllPermitted: true}, peerPolicy)
	if err != nil {
		t.Fatalf("Disclose(AllPermitted): %v", err)
	}
	if len(allRec.Disclosures) != 2 {
		t.Fatalf("Disclose(AllPermitted) count = %d, want 2", len(allRec.Disclosures))
	}

	// Specific permitted key succeeds.
	oneRec, err := full.Disclose(DisclosureRequest{RequestedKeys: []string{"proc.exe_sha256"}}, peerPolicy)
	if err != nil {
		t.Fatalf("Disclose(one): %v", err)
	}
	if len(oneRec.Disclosures) != 1 || oneRec.Disclosures[0].Observation.Key != "proc.exe_sha256" {
		t.Fatalf("unexpected single disclosure: %+v", oneRec.Disclosures)
	}

	// No existence oracle: unauthorized existing key and unauthorized nonexistent key
	// must both fail with ErrDisclosureDenied.
	for _, unauthKey := range []string{"config.secret_flag", "totally.nonexistent.key"} {
		_, err := full.Disclose(DisclosureRequest{RequestedKeys: []string{unauthKey}}, peerPolicy)
		if !errors.Is(err, ErrDisclosureDenied) {
			t.Fatalf("Disclose(%q) err = %v, want ErrDisclosureDenied", unauthKey, err)
		}
	}

	// Permitted key that was not collected in this receipt returns ErrKeyNotFound.
	_, err = full.Disclose(DisclosureRequest{RequestedKeys: []string{"future.uncollected_key"}}, peerPolicy)
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Disclose(permitted but uncollected) err = %v, want ErrKeyNotFound", err)
	}

	// AllPermitted with empty/invalid policy returns ErrDisclosureDenied without inspecting receipt.
	for _, emptyPol := range []DisclosurePolicy{{}, {AllowedKeys: []string{""}}} {
		_, err := full.Disclose(DisclosureRequest{AllPermitted: true}, emptyPol)
		if !errors.Is(err, ErrDisclosureDenied) {
			t.Fatalf("Disclose(AllPermitted, empty policy %+v) err = %v, want ErrDisclosureDenied", emptyPol, err)
		}
	}

	// AllPermitted with non-empty policy where none of the permitted keys exist in receipt returns ErrKeyNotFound.
	_, err = full.Disclose(DisclosureRequest{AllPermitted: true}, DisclosurePolicy{
		AllowedKeys: []string{"future.uncollected_key"},
	})
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Disclose(AllPermitted, no matching keys) err = %v, want ErrKeyNotFound", err)
	}

	// Ambiguous requests must fail loudly.
	for _, badReq := range []DisclosureRequest{
		{},
		{AllPermitted: true, RequestedKeys: []string{"proc.exe_sha256"}},
		{RequestedKeys: []string{"proc.exe_sha256", "proc.exe_sha256"}},
	} {
		_, err := full.Disclose(badReq, peerPolicy)
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("Disclose(%+v) err = %v, want ErrInvalidRequest", badReq, err)
		}
	}
}

func TestSignReceiptRejectsInvalidInputs(t *testing.T) {
	_, priv := testKeypair(t)
	now := time.Now().UTC()

	// Invalid TriState must fail loudly.
	_, err := SignReceipt(priv, []Observation{{Key: "k", State: TriState("")}}, SignOptions{
		NodeKeyID: "node-1",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Minute),
	})
	if err == nil {
		t.Fatalf("expected error for unset TriState")
	}

	// Duplicate keys must fail loudly.
	_, err = SignReceipt(priv, []Observation{
		{Key: "dup", State: StateTrue},
		{Key: "dup", State: StateFalse},
	}, SignOptions{
		NodeKeyID: "node-1",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Minute),
	})
	if err == nil {
		t.Fatalf("expected error for duplicate observation keys")
	}

	// ExpiresAt <= IssuedAt must fail loudly.
	_, err = SignReceipt(priv, sampleObservations(), SignOptions{
		NodeKeyID: "node-1",
		IssuedAt:  now,
		ExpiresAt: now,
	})
	if err == nil {
		t.Fatalf("expected error when expires_at <= issued_at")
	}

	// Empty observation slice must fail loudly.
	for _, emptyObs := range [][]Observation{nil, {}} {
		if _, err := SignReceipt(priv, emptyObs, SignOptions{
			NodeKeyID: "node-1",
			IssuedAt:  now,
			ExpiresAt: now.Add(time.Minute),
		}); err == nil {
			t.Fatalf("expected error when signing empty observation slice")
		}
	}
}
