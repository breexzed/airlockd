package airlock

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVerifyReceiptFullAndPartialDisclosure(t *testing.T) {
	pub, priv := testKeypair(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	full, err := SignReceipt(priv, sampleObservations(), SignOptions{
		NodeKeyID: "host-alpha",
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
		Nonce:     "nonce-42",
	})
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	// Simulate wire JSON round-trip of a selectively disclosed receipt (1 of 3 claims).
	presented, err := full.Select("proc.exe_sha256")
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	wire, err := json.Marshal(presented)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded Receipt
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	verified, err := VerifyReceipt(decoded, pub, VerifyOptions{
		ExpectedNodeKeyID: "host-alpha",
		ExpectedNonce:     "nonce-42",
		Now:               now.Add(1 * time.Minute),
	})
	if err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	if len(verified.Disclosed) != 1 || verified.UndisclosedCount != 2 {
		t.Fatalf("got disclosed=%d undisclosed=%d, want 1 and 2", len(verified.Disclosed), verified.UndisclosedCount)
	}
	if !strings.Contains(verified.TrustNotice, "does not prove host OS or kernel integrity") {
		t.Fatalf("TrustNotice missing explicit userspace boundary warning: %q", verified.TrustNotice)
	}
}

func TestVerifyReceiptRejectsHostileInputs(t *testing.T) {
	pub, priv := testKeypair(t)
	otherPub, _ := testKeypair(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	full, err := SignReceipt(priv, sampleObservations(), SignOptions{
		NodeKeyID: "host-alpha",
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
		Nonce:     "nonce-1",
	})
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	// 1. Wrong out-of-band public key.
	if _, err := VerifyReceipt(full, otherPub, VerifyOptions{Now: now}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong pubkey err = %v, want ErrInvalidSignature", err)
	}

	// 2. Expired receipt.
	if _, err := VerifyReceipt(full, pub, VerifyOptions{Now: now.Add(6 * time.Minute)}); !errors.Is(err, ErrReceiptExpired) {
		t.Fatalf("expired err = %v, want ErrReceiptExpired", err)
	}

	// 3. Unreasonably future-dated issued_at (beyond default 2m skew).
	if _, err := VerifyReceipt(full, pub, VerifyOptions{Now: now.Add(-5 * time.Minute)}); !errors.Is(err, ErrFutureIssuedAt) {
		t.Fatalf("future issued_at err = %v, want ErrFutureIssuedAt", err)
	}

	// 4. Nonce mismatch.
	if _, err := VerifyReceipt(full, pub, VerifyOptions{Now: now, ExpectedNonce: "wrong-nonce"}); !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("nonce mismatch err = %v, want ErrNonceMismatch", err)
	}

	// 5. NodeKeyID mismatch.
	if _, err := VerifyReceipt(full, pub, VerifyOptions{Now: now, ExpectedNodeKeyID: "host-beta"}); !errors.Is(err, ErrNodeKeyMismatch) {
		t.Fatalf("node_key_id mismatch err = %v, want ErrNodeKeyMismatch", err)
	}

	// 6. Tampered disclosed value.
	tamperedVal := full
	tamperedVal.Disclosures = append([]Disclosure(nil), full.Disclosures...)
	tamperedVal.Disclosures[0].Observation.Value = "tampered-hash"
	if _, err := VerifyReceipt(tamperedVal, pub, VerifyOptions{Now: now}); !errors.Is(err, ErrCommitmentMismatch) {
		t.Fatalf("tampered value err = %v, want ErrCommitmentMismatch", err)
	}

	// 7. Tampered provenance path inside disclosed Sources.
	tamperedPath := full
	tamperedPath.Disclosures = append([]Disclosure(nil), full.Disclosures...)
	tamperedPath.Disclosures[0].Observation.Sources = []SourceRef{
		{Path: "/proc/999/exe", SHA256: "aaaa1111", ObservedAt: full.Disclosures[0].Observation.Sources[0].ObservedAt},
	}
	if _, err := VerifyReceipt(tamperedPath, pub, VerifyOptions{Now: now}); !errors.Is(err, ErrCommitmentMismatch) {
		t.Fatalf("tampered provenance path err = %v, want ErrCommitmentMismatch", err)
	}

	// 8. Stripped salt.
	strippedSalt := full
	strippedSalt.Disclosures = append([]Disclosure(nil), full.Disclosures...)
	strippedSalt.Disclosures[0].Salt = ""
	if _, err := VerifyReceipt(strippedSalt, pub, VerifyOptions{Now: now}); !errors.Is(err, ErrCommitmentMismatch) {
		t.Fatalf("stripped salt err = %v, want ErrCommitmentMismatch", err)
	}

	// 9. Duplicate disclosure keys.
	dupDisc := full
	dupDisc.Disclosures = []Disclosure{full.Disclosures[0], full.Disclosures[0]}
	if _, err := VerifyReceipt(dupDisc, pub, VerifyOptions{Now: now}); !errors.Is(err, ErrDuplicateDisclosure) {
		t.Fatalf("duplicate disclosure err = %v, want ErrDuplicateDisclosure", err)
	}
}

func TestCheckPolicySeparationAndTriState(t *testing.T) {
	pub, priv := testKeypair(t)
	now := time.Now().UTC()

	obs := []Observation{
		{Key: "proc.exe_sha256", State: StateTrue, Value: "deadbeef"},
		{Key: "proc.memory_limit_set", State: StateUnobservable, Reason: "not_exposed"},
		{Key: "config.pii_firewall_enabled", State: StateFalse, Reason: "flag_disabled"},
	}

	full, err := SignReceipt(priv, obs, SignOptions{
		NodeKeyID: "host-alpha",
		IssuedAt:  now,
		ExpiresAt: now.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}

	// Phase 1 passes cryptographically even though claims are UNOBSERVABLE / FALSE.
	verified, err := VerifyReceipt(full, pub, VerifyOptions{Now: now})
	if err != nil {
		t.Fatalf("VerifyReceipt: %v", err)
	}

	// Phase 2 passes when required claim is TRUE and pinned value matches.
	okRes := CheckPolicy(verified, VerifyPolicy{
		RequiredTrue:   []string{"proc.exe_sha256"},
		RequiredValues: map[string]string{"proc.exe_sha256": "deadbeef"},
	})
	if !okRes.Passed || len(okRes.Failures) != 0 {
		t.Fatalf("expected policy pass, got %+v", okRes)
	}

	// Phase 2 must fail on UNOBSERVABLE, FALSE, missing disclosure, and value mismatch,
	// without emitting duplicate failures when a key is repeated in RequiredTrue.
	failRes := CheckPolicy(verified, VerifyPolicy{
		RequiredTrue: []string{
			"proc.memory_limit_set",
			"proc.memory_limit_set",
			"config.pii_firewall_enabled",
			"sqlite.header_valid",
		},
		RequiredValues: map[string]string{
			"proc.exe_sha256": "wrong-hash",
		},
	})
	if failRes.Passed {
		t.Fatalf("expected policy failure, got Passed=true")
	}
	if len(failRes.Failures) != 4 {
		t.Fatalf("got %d failures (%+v), want 4", len(failRes.Failures), failRes.Failures)
	}

	wantReasons := map[string]string{
		"proc.memory_limit_set":       "claim_unobservable",
		"config.pii_firewall_enabled": "claim_false",
		"sqlite.header_valid":         "missing_disclosure",
		"proc.exe_sha256":             "value_mismatch",
	}
	for _, f := range failRes.Failures {
		if wantReasons[f.Key] != f.Reason {
			t.Fatalf("failure for %q = %q, want %q", f.Key, f.Reason, wantReasons[f.Key])
		}
	}
}
