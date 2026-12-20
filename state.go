package airlock

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"syscall"
	"time"
)

const (
	sqliteHeaderSize  = 100
	sqliteMagicHeader = "SQLite format 3\x00"

	// SQLite POSIX byte-range lock regions on Linux (os_unix.c / wal.c).
	// Main DB: PENDING_BYTE (0x40000000) + 512 bytes.
	// WAL -shm: WAL_WRITE_LOCK (120), WAL_CKPT_LOCK (121), WAL_RECOVER_LOCK (122).
	sqliteLockStart    int64 = 0x40000000
	sqliteLockLen      int64 = 512
	sqliteWALSHMLockAt int64 = 120
	sqliteWALSHMLen    int64 = 3
)

// FileSnapshot holds format-agnostic metadata and provenance for one local file read.
// Raw file bytes are never serialized into JSON; use InspectFileWith to parse the exact
// in-memory bytes read.
type FileSnapshot struct {
	Path    string      `json:"path"`
	Size    int64       `json:"size,omitempty"`
	ModTime time.Time   `json:"mod_time,omitempty"`
	SHA256  string      `json:"sha256,omitempty"`
	State   TriState    `json:"state"`
	Reason  string      `json:"reason,omitempty"`
	Sources []SourceRef `json:"sources"`
}

// SQLiteSnapshot holds read-only metadata and provenance for a local SQLite 3 database.
// Uses pure Go stdlib (O_RDONLY, fcntl F_GETLK, sidecar checks, 100-byte header parse)
// so it physically cannot create -wal or -shm sidecar files.
type SQLiteSnapshot struct {
	Path          string      `json:"path"`
	Size          int64       `json:"size,omitempty"`
	SHA256        string      `json:"sha256,omitempty"`
	WALSize       int64       `json:"wal_size,omitempty"`
	WALSHA256     string      `json:"wal_sha256,omitempty"`
	PageSize      uint32      `json:"page_size,omitempty"`
	PageCount     uint32      `json:"page_count,omitempty"`
	ChangeCounter uint32      `json:"change_counter,omitempty"`
	FormatVersion string      `json:"format_version,omitempty"` // "rollback" or "wal"
	SQLiteVersion uint32      `json:"sqlite_version,omitempty"`
	State         TriState    `json:"state"`
	Reason        string      `json:"reason,omitempty"`
	Sources       []SourceRef `json:"sources"`
}

// InspectFile reads a local regular file once via one FD, verifies it did not change
// mid-read, and returns its size, mtime, and SHA-256 provenance.
func InspectFile(path string) FileSnapshot {
	snap, _ := inspectFile(path, nil)
	return snap
}

// InspectFileWith reads path once into memory, hashes those exact bytes, and passes
// them to parse. If unreadable or mutated mid-read, parse is never called.
func InspectFileWith(path, key string, parse func(raw []byte) (state TriState, value, reason string)) Observation {
	if parse == nil {
		return Observation{Key: key, State: StateUnobservable, Reason: "nil_parser"}
	}

	snap, raw := inspectFile(path, nil)
	if snap.State != StateTrue {
		return Observation{Key: key, State: StateUnobservable, Reason: snap.Reason, Sources: snap.Sources}
	}

	state, value, reason := parse(raw)
	if !state.Valid() {
		return Observation{Key: key, State: StateUnobservable, Reason: "invalid_parser_state", Sources: snap.Sources}
	}
	return Observation{
		Key:     key,
		State:   state,
		Value:   value,
		Reason:  reason,
		Sources: snap.Sources,
	}
}

func inspectFile(path string, midRead func()) (FileSnapshot, []byte) {
	if path == "" {
		return unobservableFile(path, "invalid_path"), nil
	}

	f, err := os.Open(path)
	if err != nil {
		return unobservableFile(path, reasonFromErr(err, "file_not_found")), nil
	}
	defer f.Close()

	raw, info, reason := readFileBracketed(f, path, midRead)
	if reason != "" {
		return unobservableFile(path, reason), nil
	}

	digest, src := hashSource(path, raw)
	return FileSnapshot{
		Path:    path,
		Size:    info.Size(),
		ModTime: info.ModTime().UTC(),
		SHA256:  digest,
		State:   StateTrue,
		Sources: []SourceRef{src},
	}, raw
}

// InspectSQLite inspects a local SQLite 3 file strictly read-only. If a WAL file
// (<db>-wal) exists on disk, both <db> and <db>-wal are bracket-read and recorded in
// Sources. Active write locks, hot rollback journals, or mid-read mutations fail closed.
func InspectSQLite(path string) SQLiteSnapshot {
	return inspectSQLite(path, nil, nil)
}

func inspectSQLite(path string, midRead, afterWALRead func()) SQLiteSnapshot {
	if path == "" {
		return unobservableSQLite(path, "invalid_path")
	}
	if reason := checkHotJournal(path); reason != "" {
		return unobservableSQLite(path, reason)
	}
	if reason := checkWALSHMLock(path); reason != "" {
		return unobservableSQLite(path, reason)
	}

	f, err := os.Open(path)
	if err != nil {
		return unobservableSQLite(path, reasonFromErr(err, "file_not_found"))
	}
	defer f.Close()

	if reason := checkPOSIXWriteLock(f.Fd(), sqliteLockStart, sqliteLockLen); reason != "" {
		return unobservableSQLite(path, reason)
	}

	raw, info, reason := readFileBracketed(f, path, midRead)
	if reason != "" {
		return unobservableSQLite(path, reason)
	}

	// If <db>-wal exists, observe it honestly alongside <db> without creating any files.
	walPath := path + "-wal"
	var walSize int64
	var walDigest string
	var walSrc *SourceRef
	var walInfo os.FileInfo

	if walFile, err := os.Open(walPath); err == nil {
		walRaw, wi, walReason := readFileBracketed(walFile, walPath, nil)
		_ = walFile.Close()
		if walReason != "" {
			if walReason == "file_changed_mid_read" {
				walReason = "wal_changed_mid_read"
			}
			return unobservableSQLite(path, walReason)
		}
		d, src := hashSource(walPath, walRaw)
		walInfo = wi
		walSize = wi.Size()
		walDigest = d
		walSrc = &src
	} else if !isNotExist(err) {
		return unobservableSQLite(path, reasonFromErr(err, "file_not_found"))
	}

	if afterWALRead != nil {
		afterWALRead()
	}

	// Closing bracket: confirm no writer locked, journaled, or mutated <db> or <db>-wal mid-read.
	if reason := checkPOSIXWriteLock(f.Fd(), sqliteLockStart, sqliteLockLen); reason != "" {
		return unobservableSQLite(path, reason)
	}
	if reason := checkWALSHMLock(path); reason != "" {
		return unobservableSQLite(path, reason)
	}
	if reason := checkHotJournal(path); reason != "" {
		return unobservableSQLite(path, reason)
	}
	if afterWAL, err := f.Stat(); err != nil || afterWAL.Size() != info.Size() || !afterWAL.ModTime().Equal(info.ModTime()) {
		return unobservableSQLite(path, "file_changed_mid_read")
	}
	if walInfo != nil {
		walAfter, err := os.Stat(walPath)
		if err != nil || !os.SameFile(walInfo, walAfter) || walAfter.Size() != walInfo.Size() || !walAfter.ModTime().Equal(walInfo.ModTime()) {
			return unobservableSQLite(path, "wal_changed_mid_read")
		}
	} else {
		if _, err := os.Stat(walPath); err == nil {
			return unobservableSQLite(path, "wal_changed_mid_read")
		} else if !isNotExist(err) {
			return unobservableSQLite(path, reasonFromErr(err, "wal_changed_mid_read"))
		}
	}

	hdr, ok := parseSQLiteHeader(raw)
	if !ok {
		return unobservableSQLite(path, "invalid_sqlite_header")
	}

	digest, src := hashSource(path, raw)
	sources := []SourceRef{src}
	if walSrc != nil {
		sources = append(sources, *walSrc)
	}

	return SQLiteSnapshot{
		Path:          path,
		Size:          info.Size(),
		SHA256:        digest,
		WALSize:       walSize,
		WALSHA256:     walDigest,
		PageSize:      hdr.pageSize,
		PageCount:     hdr.pageCount,
		ChangeCounter: hdr.changeCounter,
		FormatVersion: hdr.formatVersion,
		SQLiteVersion: hdr.sqliteVersion,
		State:         StateTrue,
		Sources:       sources,
	}
}

// readFileBracketed is the shared single-FD safe read: stat before, reject non-regular
// files, read once, stat after, and confirm the path still points to the same inode.
func readFileBracketed(f *os.File, path string, midRead func()) ([]byte, os.FileInfo, string) {
	before, err := f.Stat()
	if err != nil {
		return nil, nil, reasonFromErr(err, "file_not_found")
	}
	if !before.Mode().IsRegular() {
		return nil, nil, "not_regular_file"
	}

	if midRead != nil {
		midRead()
	}

	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, reasonFromErr(err, "file_not_found")
	}

	after, err := f.Stat()
	if err != nil {
		return nil, nil, reasonFromErr(err, "file_not_found")
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || int64(len(raw)) != before.Size() {
		return nil, nil, "file_changed_mid_read"
	}

	pathAfter, err := os.Stat(path)
	if err != nil || !os.SameFile(before, pathAfter) {
		return nil, nil, "file_changed_mid_read"
	}

	return raw, after, ""
}

func hashSource(path string, raw []byte) (string, SourceRef) {
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	return digest, SourceRef{
		Path:       path,
		SHA256:     digest,
		ObservedAt: time.Now().UTC(),
	}
}

// checkPOSIXWriteLock probes a Linux POSIX byte-range lock region with F_RDLCK so it
// detects active writers (F_WRLCK) without false-failing on concurrent readers.
func checkPOSIXWriteLock(fd uintptr, start, length int64) string {
	flock := syscall.Flock_t{
		Type:   syscall.F_RDLCK,
		Whence: io.SeekStart,
		Start:  start,
		Len:    length,
	}
	if err := syscall.FcntlFlock(fd, syscall.F_GETLK, &flock); err != nil {
		return reasonFromErr(err, "lock_check_failed")
	}
	if flock.Type != syscall.F_UNLCK {
		return "sqlite_locked"
	}
	return ""
}

// checkWALSHMLock checks SQLite's WAL writer/checkpoint/recovery lock bytes on <db>-shm
// if that file already exists. Never creates <db>-shm.
func checkWALSHMLock(dbPath string) string {
	f, err := os.Open(dbPath + "-shm")
	if err != nil {
		if isNotExist(err) {
			return ""
		}
		return reasonFromErr(err, "file_not_found")
	}
	defer f.Close()
	return checkPOSIXWriteLock(f.Fd(), sqliteWALSHMLockAt, sqliteWALSHMLen)
}

// checkHotJournal fails closed if a non-empty rollback journal exists alongside <db>.
func checkHotJournal(dbPath string) string {
	info, err := os.Stat(dbPath + "-journal")
	if err == nil {
		if info.Size() > 0 {
			return "sqlite_hot_journal"
		}
		return ""
	}
	if isNotExist(err) {
		return ""
	}
	return reasonFromErr(err, "file_not_found")
}

type sqliteHeader struct {
	pageSize      uint32
	pageCount     uint32
	changeCounter uint32
	formatVersion string
	sqliteVersion uint32
}

func parseSQLiteHeader(raw []byte) (sqliteHeader, bool) {
	if len(raw) < sqliteHeaderSize || !bytes.Equal(raw[:16], []byte(sqliteMagicHeader)) {
		return sqliteHeader{}, false
	}

	rawPageSize := binary.BigEndian.Uint16(raw[16:18])
	var pageSize uint32
	switch {
	case rawPageSize == 1:
		pageSize = 65536
	case rawPageSize >= 512 && (rawPageSize&(rawPageSize-1)) == 0:
		pageSize = uint32(rawPageSize)
	default:
		return sqliteHeader{}, false
	}

	writeVer, readVer := raw[18], raw[19]
	if (writeVer != 1 && writeVer != 2) || (readVer != 1 && readVer != 2) {
		return sqliteHeader{}, false
	}
	formatVer := "rollback"
	if writeVer == 2 || readVer == 2 {
		formatVer = "wal"
	}

	return sqliteHeader{
		pageSize:      pageSize,
		changeCounter: binary.BigEndian.Uint32(raw[24:28]),
		pageCount:     binary.BigEndian.Uint32(raw[28:32]),
		formatVersion: formatVer,
		sqliteVersion: binary.BigEndian.Uint32(raw[96:100]),
	}, true
}

func unobservableFile(path, reason string) FileSnapshot {
	return FileSnapshot{Path: path, State: StateUnobservable, Reason: reason}
}

func unobservableSQLite(path, reason string) SQLiteSnapshot {
	return SQLiteSnapshot{Path: path, State: StateUnobservable, Reason: reason}
}
