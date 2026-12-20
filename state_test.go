package airlock

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectFileHealthy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	content := []byte("pii_firewall = true\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	snap := InspectFile(path)
	if snap.State != StateTrue {
		t.Fatalf("state = %s (reason=%q), want %s", snap.State, snap.Reason, StateTrue)
	}
	if snap.Size != int64(len(content)) {
		t.Fatalf("size = %d, want %d", snap.Size, len(content))
	}

	sum := sha256.Sum256(content)
	wantHash := hex.EncodeToString(sum[:])
	if snap.SHA256 != wantHash {
		t.Fatalf("sha256 = %s, want %s", snap.SHA256, wantHash)
	}
	if len(snap.Sources) != 1 || snap.Sources[0].Path != path || snap.Sources[0].SHA256 != wantHash {
		t.Fatalf("unexpected sources: %+v", snap.Sources)
	}
}

func TestInspectFileMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.log")
	snap := InspectFile(path)

	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "file_not_found" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "file_not_found")
	}
	if snap.SHA256 != "" || snap.Size != 0 {
		t.Fatalf("expected empty measurements on missing file, got size=%d sha256=%q", snap.Size, snap.SHA256)
	}
}

func TestInspectFilePermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses chmod 000 permission checks")
	}

	path := filepath.Join(t.TempDir(), "secret.conf")
	if err := os.WriteFile(path, []byte("sealed=true\n"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("chmod 000: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

	snap := InspectFile(path)
	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "eacces" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "eacces")
	}
}

func TestInspectFileDirectory(t *testing.T) {
	dir := t.TempDir()
	snap := InspectFile(dir)

	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "not_regular_file" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "not_regular_file")
	}
}

func TestInspectFileChangedMidRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "changing.log")
	if err := os.WriteFile(path, []byte("line-1\n"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	snap, raw := inspectFile(path, func() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString("line-2-appended-mid-read\n")
			_ = f.Close()
		}
	})

	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "file_changed_mid_read" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "file_changed_mid_read")
	}
	if raw != nil {
		t.Fatalf("expected nil bytes on mid-read mutation")
	}
}

func TestInspectFileWithParserSeam(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feature.cfg")
	if err := os.WriteFile(path, []byte("enabled=false\n"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	obs := InspectFileWith(path, "config.feature_enabled", func(raw []byte) (TriState, string, string) {
		if strings.TrimSpace(string(raw)) == "enabled=true" {
			return StateTrue, "true", ""
		}
		return StateFalse, "false", "flag_disabled"
	})
	if obs.State != StateFalse || obs.Value != "false" || obs.Reason != "flag_disabled" {
		t.Fatalf("unexpected observation: %+v", obs)
	}
	if len(obs.Sources) != 1 || obs.Sources[0].Path != path {
		t.Fatalf("expected provenance source for %s, got %+v", path, obs.Sources)
	}

	// Missing file must never invoke the parser.
	called := false
	missing := InspectFileWith(filepath.Join(t.TempDir(), "missing.cfg"), "config.feature_enabled", func([]byte) (TriState, string, string) {
		called = true
		return StateTrue, "true", ""
	})
	if called {
		t.Fatalf("parser was invoked on missing file")
	}
	if missing.State != StateUnobservable || missing.Reason != "file_not_found" {
		t.Fatalf("unexpected missing observation: %+v", missing)
	}

	// Invalid TriState from parser must fail closed.
	bad := InspectFileWith(path, "config.bad", func([]byte) (TriState, string, string) {
		return TriState(""), "", ""
	})
	if bad.State != StateUnobservable || bad.Reason != "invalid_parser_state" {
		t.Fatalf("expected invalid_parser_state, got %+v", bad)
	}
}

func requirePythonSQLite(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not found; skipping live libsqlite3 test")
	}
}

func createRealSQLiteDB(t *testing.T, dbPath string) {
	t.Helper()
	requirePythonSQLite(t)

	script := `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
conn.execute("INSERT INTO items (name) VALUES ('alpha')")
conn.commit()
conn.close()
`
	cmd := exec.Command("python3", "-c", script, dbPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("create real sqlite db: %v (%s)", err, string(out))
	}
}

func TestInspectSQLiteHealthyNoSidecars(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	createRealSQLiteDB(t, dbPath)

	snap := InspectSQLite(dbPath)
	if snap.State != StateTrue {
		t.Fatalf("state = %s (reason=%q), want %s", snap.State, snap.Reason, StateTrue)
	}
	if snap.PageSize != 4096 {
		t.Fatalf("PageSize = %d, want 4096", snap.PageSize)
	}
	if snap.PageCount < 2 {
		t.Fatalf("PageCount = %d, want >= 2", snap.PageCount)
	}
	if snap.ChangeCounter == 0 {
		t.Fatalf("ChangeCounter = 0, want > 0")
	}
	if snap.FormatVersion != "rollback" {
		t.Fatalf("FormatVersion = %q, want %q", snap.FormatVersion, "rollback")
	}
	if len(snap.SHA256) != 64 {
		t.Fatalf("SHA256 = %q, want 64-char hex", snap.SHA256)
	}

	// Verify InspectSQLite created zero -wal or -shm sidecar files.
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Stat(dbPath + suffix); !os.IsNotExist(err) {
			t.Fatalf("unexpected sidecar %s created or present (err=%v)", dbPath+suffix, err)
		}
	}
}

// TestInspectSQLiteExclusiveWriteLock holds a real libsqlite3 BEGIN EXCLUSIVE lock in a
// separate OS process, proving fcntl(F_GETLK) catches live write contention without sidecars.
func TestInspectSQLiteExclusiveWriteLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "locked.db")
	createRealSQLiteDB(t, dbPath)

	script := `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1], isolation_level=None)
conn.execute("BEGIN EXCLUSIVE")
print("LOCKED", flush=True)
sys.stdin.read()
`
	cmd := exec.Command("python3", "-c", script, dbPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start lock holder: %v", err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "LOCKED" {
		t.Fatalf("lock holder did not reach LOCKED (line=%q, err=%v)", line, err)
	}

	snap := InspectSQLite(dbPath)
	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "sqlite_locked" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "sqlite_locked")
	}

	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(dbPath + suffix); !os.IsNotExist(err) {
			t.Fatalf("unexpected sidecar %s created while inspecting locked DB", dbPath+suffix)
		}
	}
}

// TestInspectSQLiteWALSnapshot verifies that a healthy, idle WAL-mode database with
// uncheckpointed frames in <db>-wal succeeds and records both <db> and <db>-wal in Sources.
func TestInspectSQLiteWALSnapshot(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wal.db")
	createRealSQLiteDB(t, dbPath)

	script := `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("INSERT INTO items (name) VALUES ('in-wal')")
conn.commit()
print("WAL_READY", flush=True)
sys.stdin.read()
`
	cmd := exec.Command("python3", "-c", script, dbPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start wal holder: %v", err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "WAL_READY" {
		t.Fatalf("wal holder did not reach WAL_READY (line=%q, err=%v)", line, err)
	}

	snap := InspectSQLite(dbPath)
	if snap.State != StateTrue {
		t.Fatalf("state = %s (reason=%q), want %s", snap.State, snap.Reason, StateTrue)
	}
	if snap.FormatVersion != "wal" {
		t.Fatalf("FormatVersion = %q, want %q", snap.FormatVersion, "wal")
	}
	if snap.WALSize == 0 || len(snap.WALSHA256) != 64 {
		t.Fatalf("expected non-empty WAL snapshot, got WALSize=%d WALSHA256=%q", snap.WALSize, snap.WALSHA256)
	}
	if len(snap.Sources) != 2 || snap.Sources[0].Path != dbPath || snap.Sources[1].Path != dbPath+"-wal" {
		t.Fatalf("expected 2 sources (<db> and <db>-wal), got %+v", snap.Sources)
	}
}

// TestInspectSQLiteWALWriteLock verifies that an active write transaction in WAL mode
// (holding WAL_WRITE_LOCK on <db>-shm) fails closed to UNOBSERVABLE.
func TestInspectSQLiteWALWriteLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wal-locked.db")
	createRealSQLiteDB(t, dbPath)

	script := `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1], isolation_level=None)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items (name) VALUES ('mid-tx')")
print("WAL_LOCKED", flush=True)
sys.stdin.read()
`
	cmd := exec.Command("python3", "-c", script, dbPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start wal lock holder: %v", err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "WAL_LOCKED" {
		t.Fatalf("wal lock holder did not reach WAL_LOCKED (line=%q, err=%v)", line, err)
	}

	snap := InspectSQLite(dbPath)
	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "sqlite_locked" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "sqlite_locked")
	}
}

func TestInspectSQLiteInvalidHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-sqlite.db")
	if err := os.WriteFile(path, []byte("this is definitely not a sqlite database"), 0o600); err != nil {
		t.Fatalf("write fake db: %v", err)
	}

	snap := InspectSQLite(path)
	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "invalid_sqlite_header" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "invalid_sqlite_header")
	}
}

func TestInspectSQLiteWALMutatedAfterWALRead(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wal-race.db")
	createRealSQLiteDB(t, dbPath)

	walPath := dbPath + "-wal"
	if err := os.WriteFile(walPath, []byte("initial-wal-frames"), 0o600); err != nil {
		t.Fatalf("write initial wal: %v", err)
	}

	snap := inspectSQLite(dbPath, nil, func() {
		f, err := os.OpenFile(walPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString("-appended-before-closing-bracket")
			_ = f.Close()
		}
	})
	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "wal_changed_mid_read" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "wal_changed_mid_read")
	}
}

func TestInspectSQLiteWALAppearedMidRead(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wal-appeared.db")
	createRealSQLiteDB(t, dbPath)

	walPath := dbPath + "-wal"
	snap := inspectSQLite(dbPath, nil, func() {
		_ = os.WriteFile(walPath, []byte("new-wal-appeared"), 0o600)
	})
	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "wal_changed_mid_read" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "wal_changed_mid_read")
	}
}
