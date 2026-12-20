package airlock

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// CgroupLimitNotExposed is set on MemoryMax or CPUMax when the process is observable
// but the kernel does not expose that controller file (root cgroup '/' or controller disabled).
const CgroupLimitNotExposed = "not_exposed"

// ProcessSnapshot holds raw, bracketed Linux /proc and cgroup v2 observations for one PID.
// If any required read fails, races (starttime changes), or points to a deleted binary,
// State is StateUnobservable and Reason explains why — never zeroed or guessed.
type ProcessSnapshot struct {
	PID        int         `json:"pid"`
	Comm       string      `json:"comm,omitempty"`
	StartTime  uint64      `json:"start_time,omitempty"`
	ExePath    string      `json:"exe_path,omitempty"`
	ExeSHA256  string      `json:"exe_sha256,omitempty"`
	CgroupPath string      `json:"cgroup_path,omitempty"`
	MemoryMax  string      `json:"memory_max,omitempty"` // numeric bytes, "max", or "not_exposed"
	CPUMax     string      `json:"cpu_max,omitempty"`    // e.g. "max 100000", or "not_exposed"
	State      TriState    `json:"state"`
	Reason     string      `json:"reason,omitempty"`
	Sources    []SourceRef `json:"sources"`
}

// ProbeProcess inspects a live Linux process via /proc/<pid> and cgroup v2.
func ProbeProcess(pid int) ProcessSnapshot {
	return probeProcess(pid, "/proc", "/sys/fs/cgroup", nil)
}

func probeProcess(pid int, procRoot, cgroupRoot string, midProbe func()) ProcessSnapshot {
	if pid <= 0 {
		return unobservableSnapshot(pid, "invalid_pid", nil)
	}

	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	statPath := filepath.Join(pidDir, "stat")
	exeLink := filepath.Join(pidDir, "exe")
	cgroupFile := filepath.Join(pidDir, "cgroup")

	var sources []SourceRef

	// 1. Opening bracket: read /proc/<pid>/stat before any other probe read.
	rawStatBefore, ref, err := readAndHashFile(statPath)
	if err != nil {
		return unobservableSnapshot(pid, reasonFromErr(err, "pid_not_found"), sources)
	}
	sources = append(sources, ref)

	comm, startBefore, ok := parseProcStat(rawStatBefore)
	if !ok {
		return unobservableSnapshot(pid, "malformed_stat", sources)
	}

	if midProbe != nil {
		midProbe()
	}

	// 2. Executable path and SHA-256 fingerprint via /proc/<pid>/exe.
	exePath, err := os.Readlink(exeLink)
	if err != nil {
		return unobservableSnapshot(pid, exeReadReason(err, statPath), sources)
	}
	if strings.HasSuffix(exePath, " (deleted)") {
		return unobservableSnapshot(pid, "exe_deleted", sources)
	}

	exeSHA256, err := streamHashFile(exeLink)
	if err != nil {
		return unobservableSnapshot(pid, exeReadReason(err, statPath), sources)
	}

	// Re-check /proc/<pid>/exe after hashing to catch an unlink/replace mid-hash.
	exePathAfter, err := os.Readlink(exeLink)
	if err != nil {
		return unobservableSnapshot(pid, exeReadReason(err, statPath), sources)
	}
	if strings.HasSuffix(exePathAfter, " (deleted)") {
		return unobservableSnapshot(pid, "exe_deleted", sources)
	}
	if exePathAfter != exePath {
		return unobservableSnapshot(pid, "exe_changed", sources)
	}
	sources = append(sources, SourceRef{
		Path:       exeLink,
		SHA256:     exeSHA256,
		ObservedAt: time.Now().UTC(),
	})

	// 3. cgroup v2 path and limits (memory.max, cpu.max).
	rawCgroup, ref, err := readAndHashFile(cgroupFile)
	if err != nil {
		return unobservableSnapshot(pid, reasonFromErr(err, "pid_exited_mid_probe"), sources)
	}
	sources = append(sources, ref)

	cgPath, ok := parseCgroupV2Path(rawCgroup)
	if !ok {
		return unobservableSnapshot(pid, "cgroup_v2_missing", sources)
	}

	var memMax, cpuMax string
	cgDir := filepath.Join(cgroupRoot, strings.TrimPrefix(cgPath, "/"))

	if val, limRef, err := readOptionalCgroupLimit(filepath.Join(cgDir, "memory.max")); err != nil {
		return unobservableSnapshot(pid, reasonFromErr(err, "cgroup_limit_missing"), sources)
	} else {
		memMax = val
		if limRef != nil {
			sources = append(sources, *limRef)
		}
	}

	if val, limRef, err := readOptionalCgroupLimit(filepath.Join(cgDir, "cpu.max")); err != nil {
		return unobservableSnapshot(pid, reasonFromErr(err, "cgroup_limit_missing"), sources)
	} else {
		cpuMax = val
		if limRef != nil {
			sources = append(sources, *limRef)
		}
	}

	// 4. Closing bracket: re-read /proc/<pid>/stat and require identical starttime.
	rawStatAfter, ref, err := readAndHashFile(statPath)
	if err != nil {
		return unobservableSnapshot(pid, reasonFromErr(err, "pid_exited_mid_probe"), sources)
	}
	sources = append(sources, ref)

	_, startAfter, ok := parseProcStat(rawStatAfter)
	if !ok {
		return unobservableSnapshot(pid, "malformed_stat", sources)
	}
	if startAfter != startBefore {
		return unobservableSnapshot(pid, "pid_starttime_changed", sources)
	}

	return ProcessSnapshot{
		PID:        pid,
		Comm:       comm,
		StartTime:  startBefore,
		ExePath:    exePath,
		ExeSHA256:  exeSHA256,
		CgroupPath: cgPath,
		MemoryMax:  memMax,
		CPUMax:     cpuMax,
		State:      StateTrue,
		Sources:    sources,
	}
}

// parseProcStat extracts (comm) and field 22 (starttime) from /proc/<pid>/stat.
// It anchors on the first '(' and last ')' because process names may contain spaces or ')'.
func parseProcStat(raw []byte) (comm string, startTime uint64, ok bool) {
	line := strings.TrimSpace(string(raw))
	openIdx := strings.IndexByte(line, '(')
	closeIdx := strings.LastIndexByte(line, ')')
	if openIdx < 0 || closeIdx <= openIdx+1 {
		return "", 0, false
	}

	comm = line[openIdx+1 : closeIdx]
	rest := strings.TrimSpace(line[closeIdx+1:])
	fields := strings.Fields(rest)

	// Field 3 (state) is fields[0]; field 22 (starttime) is fields[19].
	const startTimeIdx = 22 - 3
	if len(fields) <= startTimeIdx {
		return "", 0, false
	}

	parsed, err := strconv.ParseUint(fields[startTimeIdx], 10, 64)
	if err != nil || parsed == 0 {
		return "", 0, false
	}
	return comm, parsed, true
}

// parseCgroupV2Path extracts the unified cgroup v2 path from a "0::<path>" line.
func parseCgroupV2Path(raw []byte) (string, bool) {
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "0::") {
			p := strings.TrimSpace(strings.TrimPrefix(line, "0::"))
			if p == "" {
				return "", false
			}
			clean := filepath.Clean("/" + p)
			return clean, true
		}
	}
	return "", false
}

func readAndHashFile(path string) ([]byte, SourceRef, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, SourceRef{}, err
	}
	sum := sha256.Sum256(raw)
	return raw, SourceRef{
		Path:       path,
		SHA256:     hex.EncodeToString(sum[:]),
		ObservedAt: time.Now().UTC(),
	}, nil
}

func streamHashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readOptionalCgroupLimit reads a cgroup v2 controller file (like memory.max or cpu.max).
// Missing files (ENOENT, e.g. on root cgroup '/' or when a controller is not delegated)
// return (CgroupLimitNotExposed, nil, nil) so absence is explicit without fabricating a limit.
// Permission or read errors return an error so the caller fails closed.
func readOptionalCgroupLimit(path string) (string, *SourceRef, error) {
	raw, ref, err := readAndHashFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return CgroupLimitNotExposed, nil, nil
		}
		return "", nil, err
	}
	return strings.TrimSpace(string(raw)), &ref, nil
}

func isNotExist(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH)
}

func reasonFromErr(err error, notExistReason string) string {
	switch {
	case isNotExist(err):
		return notExistReason
	case errors.Is(err, os.ErrPermission), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "eacces"
	default:
		return "read_error"
	}
}

// exeReadReason distinguishes a process that exited mid-probe from a still-live process
// with no userspace executable (such as a kernel thread or zombie).
func exeReadReason(err error, statPath string) string {
	if isNotExist(err) {
		if _, statErr := os.Stat(statPath); statErr != nil && isNotExist(statErr) {
			return "pid_exited_mid_probe"
		}
		return "exe_not_available"
	}
	return reasonFromErr(err, "exe_not_available")
}

func unobservableSnapshot(pid int, reason string, sources []SourceRef) ProcessSnapshot {
	return ProcessSnapshot{
		PID:     pid,
		State:   StateUnobservable,
		Reason:  reason,
		Sources: sources,
	}
}
