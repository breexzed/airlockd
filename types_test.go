package airlock

import (
	"encoding/json"
	"testing"
)

func TestTriStateFailLoudJSON(t *testing.T) {
	// Valid states round-trip cleanly.
	for _, want := range []TriState{StateTrue, StateFalse, StateUnobservable} {
		data, err := json.Marshal(want)
		if err != nil {
			t.Fatalf("marshal %q: unexpected error: %v", want, err)
		}
		var got TriState
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatalf("unmarshal %s: unexpected error: %v", data, err)
		}
		if got != want {
			t.Fatalf("round-trip mismatch: got %q, want %q", got, want)
		}
	}

	// Unset ("") and bogus states must fail loudly on Marshal.
	for _, bad := range []TriState{"", "MAYBE", "true", " TRUE "} {
		if _, err := json.Marshal(bad); err == nil {
			t.Fatalf("marshal %q: expected error, got nil", bad)
		}
	}

	// Unset (""), null, and bogus JSON values must fail loudly on Unmarshal.
	for _, raw := range []string{`""`, `"MAYBE"`, `"false"`, `" TRUE "`, `null`, `123`} {
		var got TriState
		if err := json.Unmarshal([]byte(raw), &got); err == nil {
			t.Fatalf("unmarshal %s: expected error, got nil (value=%q)", raw, got)
		}
	}
}
