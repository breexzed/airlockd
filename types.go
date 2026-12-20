package airlock

import (
	"encoding/json"
	"fmt"
	"time"
)

type TriState string

const (
	StateTrue         TriState = "TRUE"
	StateFalse        TriState = "FALSE"
	StateUnobservable TriState = "UNOBSERVABLE"
)

// Valid reports whether s is one of the three allowed states.
func (s TriState) Valid() bool {
	return s == StateTrue || s == StateFalse || s == StateUnobservable
}

// MarshalJSON fails loudly if a TriState was left unset ("") or given an unknown value.
func (s TriState) MarshalJSON() ([]byte, error) {
	if !s.Valid() {
		return nil, fmt.Errorf("invalid TriState %q: must be TRUE, FALSE, or UNOBSERVABLE", s)
	}
	return json.Marshal(string(s))
}

// UnmarshalJSON rejects anything other than TRUE, FALSE, or UNOBSERVABLE.
func (s *TriState) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	candidate := TriState(raw)
	if !candidate.Valid() {
		return fmt.Errorf("invalid TriState %q: must be TRUE, FALSE, or UNOBSERVABLE", raw)
	}
	*s = candidate
	return nil
}

type SourceRef struct {
	Path       string    `json:"path"`             // e.g "/proc/1234/exe"   or   "/var/log/audit.log"
	SHA256     string    `json:"sha256,omitempty"` // hex digest of exact bytes read (empty if unreadable)
	ObservedAt time.Time `json:"observed_at"`      // UTC timestamp of the read
}

type Observation struct {
	Key     string      `json:"key"`              // narrow factual name, e.g "proc.exe_sha256"
	State   TriState    `json:"state"`            // TRUE | FALSE | UNOBSERVABLE
	Value   string      `json:"value,omitempty"`  // measured scalar when observable (never raw secrets)
	Reason  string      `json:"reason,omitempty"` // short code on UNOBSERVABLE/FALSE, e.g. "exe_deleted", "eacces"
	Sources []SourceRef `json:"sources"`          // exact raw inputs read
}
