package airlock

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestHelperSleepProcess is a real child process target used by Linux failure-mode tests.
// It only runs when AIRLOCK_TEST_HELPER=1 is set in the environment.
func TestHelperSleepProcess(t *testing.T) {
	if os.Getenv("AIRLOCK_TEST_HELPER") != "1" {
		return
	}
	fmt.Println("READY")
	time.Sleep(30 * time.Second)
}

// spawnNamedHelper copies the compiled test binary to a new filename in a temp dir,
// runs it as a real Linux process, and waits until it prints "READY".
func spawnNamedHelper(t *testing.T, binName string) (*exec.Cmd, string) {
	t.Helper()

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	dstPath := filepath.Join(t.TempDir(), binName)
	copyExecutable(t, selfExe, dstPath)

	cmd := exec.Command(dstPath, "-test.run=^TestHelperSleepProcess$")
	cmd.Env = append(os.Environ(), "AIRLOCK_TEST_HELPER=1")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper %q: %v", binName, err)
	}

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "READY" {
		t.Fatalf("helper %q did not become ready (line=%q, err=%v)", binName, line, err)
	}
	return cmd, dstPath
}

func copyExecutable(t *testing.T, src, dst string) {
	t.Helper()

	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatalf("copy executable: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close %s: %v", dst, err)
	}
}

// TestProbeCurrentProcess probes this running Go test binary on real Linux.
// It asserts the minimum ground truth that must hold for any healthy live process.
func TestProbeCurrentProcess(t *testing.T) {
	pid := os.Getpid()
	snap := ProbeProcess(pid)

	if snap.State != StateTrue {
		t.Fatalf("ProbeProcess(%d) state = %s (reason=%q), want %s", pid, snap.State, snap.Reason, StateTrue)
	}
	if snap.PID != pid {
		t.Fatalf("PID = %d, want %d", snap.PID, pid)
	}
	if snap.Comm == "" {
		t.Fatalf("Comm is empty; expected process name from /proc/%d/stat", pid)
	}
	if snap.StartTime == 0 {
		t.Fatalf("StartTime = 0; expected non-zero boot tick from /proc/%d/stat field 22", pid)
	}
	if snap.ExePath == "" {
		t.Fatalf("ExePath is empty; expected resolved /proc/%d/exe symlink", pid)
	}
	if len(snap.ExeSHA256) != 64 {
		t.Fatalf("ExeSHA256 = %q (len %d), want 64-char hex SHA-256", snap.ExeSHA256, len(snap.ExeSHA256))
	}

	// Cross-check the binary hash directly against the real executable on disk.
	rawExe, err := os.ReadFile(snap.ExePath)
	if err != nil {
		t.Fatalf("read %s to cross-check hash: %v", snap.ExePath, err)
	}
	sum := sha256.Sum256(rawExe)
	wantHash := hex.EncodeToString(sum[:])
	if snap.ExeSHA256 != wantHash {
		t.Fatalf("ExeSHA256 = %s, want %s", snap.ExeSHA256, wantHash)
	}

	if !strings.HasPrefix(snap.CgroupPath, "/") {
		t.Fatalf("CgroupPath = %q, want absolute cgroup v2 path starting with '/'", snap.CgroupPath)
	}
	if len(snap.Sources) == 0 {
		t.Fatalf("Sources is empty; every observation must carry provenance")
	}
	for i, src := range snap.Sources {
		if src.Path == "" {
			t.Fatalf("Sources[%d].Path is empty", i)
		}
		if src.ObservedAt.IsZero() {
			t.Fatalf("Sources[%d].ObservedAt is zero", i)
		}
	}
}

// TestProbeMissingPID verifies that a nonexistent PID fails closed to UNOBSERVABLE
// rather than returning zeroed fields or FALSE.
func TestProbeMissingPID(t *testing.T) {
	snap := ProbeProcess(999999999)

	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "pid_not_found" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "pid_not_found")
	}
	if snap.StartTime != 0 || snap.ExeSHA256 != "" {
		t.Fatalf("expected empty measurements on UNOBSERVABLE, got StartTime=%d ExeSHA256=%q", snap.StartTime, snap.ExeSHA256)
	}
}

// TestProbeWeirdProcessName launches a real Linux binary whose name contains spaces
// and parentheses, proving /proc/<pid>/stat parsing anchors on the last ')'.
func TestProbeWeirdProcessName(t *testing.T) {
	const weirdName = "my (odd) bin" // 12 bytes, fits Linux 15-byte TASK_COMM_LEN
	cmd, binPath := spawnNamedHelper(t, weirdName)

	snap := ProbeProcess(cmd.Process.Pid)
	if snap.State != StateTrue {
		t.Fatalf("state = %s (reason=%q), want %s", snap.State, snap.Reason, StateTrue)
	}
	if snap.Comm != weirdName {
		t.Fatalf("Comm = %q, want %q", snap.Comm, weirdName)
	}
	if snap.ExePath != binPath {
		t.Fatalf("ExePath = %q, want %q", snap.ExePath, binPath)
	}
	if snap.StartTime == 0 {
		t.Fatalf("StartTime = 0, want non-zero")
	}
}

// TestProbeDeletedRunningBinary unlinks a live running binary on disk so the Linux kernel
// marks /proc/<pid>/exe as " (deleted)", proving ProbeProcess fails closed.
func TestProbeDeletedRunningBinary(t *testing.T) {
	cmd, binPath := spawnNamedHelper(t, "ephemeral-worker")

	if err := os.Remove(binPath); err != nil {
		t.Fatalf("remove running binary: %v", err)
	}

	snap := ProbeProcess(cmd.Process.Pid)
	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "exe_deleted" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "exe_deleted")
	}
	if snap.ExeSHA256 != "" {
		t.Fatalf("ExeSHA256 = %q, want empty on deleted binary", snap.ExeSHA256)
	}
}

// TestProbeMidProbeProcessExit kills and reaps a real running process after the opening
// starttime read, proving ProbeProcess catches mid-probe disappearance.
func TestProbeMidProbeProcessExit(t *testing.T) {
	cmd, _ := spawnNamedHelper(t, "short-lived")
	pid := cmd.Process.Pid

	snap := probeProcess(pid, "/proc", "/sys/fs/cgroup", func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "pid_exited_mid_probe" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "pid_exited_mid_probe")
	}
}

// TestProbeExeNotAvailable verifies that a still-live process with no /proc/<pid>/exe
// (such as a kernel thread or zombie) is distinguished from a vanished PID.
func TestProbeExeNotAvailable(t *testing.T) {
	procDir := t.TempDir()
	cgDir := t.TempDir()
	pidDir := filepath.Join(procDir, "2")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatalf("mkdir pidDir: %v", err)
	}
	statLine := "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0\n"
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(statLine), 0o644); err != nil {
		t.Fatalf("write stat: %v", err)
	}

	snap := probeProcess(2, procDir, cgDir, nil)
	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "exe_not_available" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "exe_not_available")
	}
}

// TestProbeCgroupLimitNotExposed verifies that missing controller limit files
// (root cgroup '/' or disabled controller) report "not_exposed" rather than "".
func TestProbeCgroupLimitNotExposed(t *testing.T) {
	procDir := t.TempDir()
	cgDir := t.TempDir()
	pidDir := filepath.Join(procDir, "5150")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatalf("mkdir pidDir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(cgDir, "app.slice"), 0o755); err != nil {
		t.Fatalf("mkdir cgDir: %v", err)
	}

	exeFile := filepath.Join(t.TempDir(), "worker")
	if err := os.WriteFile(exeFile, []byte("worker-binary"), 0o755); err != nil {
		t.Fatalf("write exeFile: %v", err)
	}
	if err := os.Symlink(exeFile, filepath.Join(pidDir, "exe")); err != nil {
		t.Fatalf("symlink exe: %v", err)
	}
	statLine := "5150 (worker) S 1 1 1 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 111111 0 0\n"
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(statLine), 0o644); err != nil {
		t.Fatalf("write stat: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::/app.slice\n"), 0o644); err != nil {
		t.Fatalf("write cgroup: %v", err)
	}
	// Expose memory.max, intentionally omit cpu.max.
	if err := os.WriteFile(filepath.Join(cgDir, "app.slice", "memory.max"), []byte("max\n"), 0o644); err != nil {
		t.Fatalf("write memory.max: %v", err)
	}

	snap := probeProcess(5150, procDir, cgDir, nil)
	if snap.State != StateTrue {
		t.Fatalf("state = %s (reason=%q), want %s", snap.State, snap.Reason, StateTrue)
	}
	if snap.MemoryMax != "max" {
		t.Fatalf("MemoryMax = %q, want %q", snap.MemoryMax, "max")
	}
	if snap.CPUMax != CgroupLimitNotExposed {
		t.Fatalf("CPUMax = %q, want %q", snap.CPUMax, CgroupLimitNotExposed)
	}
}

// TestProbeStartTimeChanged simulates PID recycling mid-probe by changing field 22
// (starttime) in stat between the opening and closing bracket reads.
func TestProbeStartTimeChanged(t *testing.T) {
	procDir := t.TempDir()
	cgDir := t.TempDir()
	pidDir := filepath.Join(procDir, "4242")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatalf("mkdir pidDir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(cgDir, "test.slice"), 0o755); err != nil {
		t.Fatalf("mkdir cgDir: %v", err)
	}

	exeFile := filepath.Join(t.TempDir(), "worker")
	if err := os.WriteFile(exeFile, []byte("real-binary-bytes"), 0o755); err != nil {
		t.Fatalf("write exeFile: %v", err)
	}
	if err := os.Symlink(exeFile, filepath.Join(pidDir, "exe")); err != nil {
		t.Fatalf("symlink exe: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::/test.slice\n"), 0o644); err != nil {
		t.Fatalf("write cgroup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "test.slice", "memory.max"), []byte("max\n"), 0o644); err != nil {
		t.Fatalf("write memory.max: %v", err)
	}

	statPath := filepath.Join(pidDir, "stat")
	statBefore := "4242 (my (odd) bin) S 1 1 1 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 111111 0 0\n"
	statAfter := "4242 (my (odd) bin) S 1 1 1 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 222222 0 0\n"
	if err := os.WriteFile(statPath, []byte(statBefore), 0o644); err != nil {
		t.Fatalf("write statBefore: %v", err)
	}

	snap := probeProcess(4242, procDir, cgDir, func() {
		_ = os.WriteFile(statPath, []byte(statAfter), 0o644)
	})

	if snap.State != StateUnobservable {
		t.Fatalf("state = %s, want %s", snap.State, StateUnobservable)
	}
	if snap.Reason != "pid_starttime_changed" {
		t.Fatalf("reason = %q, want %q", snap.Reason, "pid_starttime_changed")
	}
	if snap.ExeSHA256 != "" {
		t.Fatalf("ExeSHA256 = %q, want empty on starttime race", snap.ExeSHA256)
	}
}

func TestParseProcStatEdgeCases(t *testing.T) {
	comm, start, ok := parseProcStat([]byte("99 (a ) (b) ) c) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0\n"))
	if !ok || comm != "a ) (b) ) c" || start != 987654 {
		t.Fatalf("got (comm=%q, start=%d, ok=%v), want (\"a ) (b) ) c\", 987654, true)", comm, start, ok)
	}

	for _, bad := range []string{"", "99 () S 1 2 3", "99 (short) S 1 2", "99 (badstart) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 notanumber"} {
		if _, _, ok := parseProcStat([]byte(bad)); ok {
			t.Fatalf("parseProcStat(%q) = ok, want false", bad)
		}
	}
}
