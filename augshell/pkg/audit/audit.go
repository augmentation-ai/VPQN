// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package audit implements an append-only chained SHA-256 JSONL audit receipt
// ledger with symlink refusal, 0600 permissions, and deterministic tamper detection.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

var (
	ErrSymlinkRefused  = errors.New("audit: symlink path refused")
	ErrHardlinkRefused = errors.New("audit: hardlinked audit log refused")
	ErrChainTampered   = errors.New("audit: hash chain verification failed")
)

// Entry is one immutable audit receipt in the SHA-256 chain.
type Entry struct {
	Seq          uint64 `json:"seq"`
	TimestampUTC string `json:"timestamp_utc"`
	CallerNodeID string `json:"caller_node_id"`
	TargetNodeID string `json:"target_node_id"`
	Principal    string `json:"principal"`
	Scope        string `json:"scope"`
	Action       string `json:"action"`
	TargetSHA256 string `json:"target_sha256,omitempty"`
	BiometricID  string `json:"biometric_key_id,omitempty"`
	Decision     string `json:"decision"`
	Reason       string `json:"reason,omitempty"`
	PrevHash     string `json:"prev_hash"`
	Hash         string `json:"hash"`
}

type entryPayload struct {
	Seq          uint64 `json:"seq"`
	TimestampUTC string `json:"timestamp_utc"`
	CallerNodeID string `json:"caller_node_id"`
	TargetNodeID string `json:"target_node_id"`
	Principal    string `json:"principal"`
	Scope        string `json:"scope"`
	Action       string `json:"action"`
	TargetSHA256 string `json:"target_sha256,omitempty"`
	BiometricID  string `json:"biometric_key_id,omitempty"`
	Decision     string `json:"decision"`
	Reason       string `json:"reason,omitempty"`
	PrevHash     string `json:"prev_hash"`
}

func computeHash(e Entry) (string, error) {
	p := entryPayload{
		Seq:          e.Seq,
		TimestampUTC: e.TimestampUTC,
		CallerNodeID: e.CallerNodeID,
		TargetNodeID: e.TargetNodeID,
		Principal:    e.Principal,
		Scope:        e.Scope,
		Action:       e.Action,
		TargetSHA256: e.TargetSHA256,
		BiometricID:  e.BiometricID,
		Decision:     e.Decision,
		Reason:       e.Reason,
		PrevHash:     e.PrevHash,
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Logger appends chained SHA-256 audit entries to a 0600 regular file.
type Logger struct {
	mu       sync.Mutex
	path     string
	seq      uint64
	lastHash string
	nowFn    func() time.Time
}

func isValidLogPath(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return false
		}
	}
	return true
}

// Open opens or creates an audit ledger, verifying any existing chain before allowing appends.
func Open(path string, nowFn func() time.Time) (*Logger, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	if !isValidLogPath(path) {
		return nil, errors.New("audit: invalid log path")
	}
	exists := false
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return nil, errors.New("audit: target is not a regular file")
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
			return nil, ErrHardlinkRefused
		}
		exists = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	l := &Logger{
		path:     path,
		lastHash: GenesisHash,
		nowFn:    nowFn,
	}
	if exists {
		n, last, err := VerifyChain(path)
		if err != nil {
			return nil, err
		}
		l.seq = n
		l.lastHash = last
	}
	return l, nil
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// Append records one immutable receipt and flushes it to disk.
func (l *Logger) Append(e Entry) (Entry, error) {
	if l == nil || strings.TrimSpace(l.path) == "" {
		return Entry{}, errors.New("audit: logger not initialized")
	}
	if strings.TrimSpace(e.Decision) == "" {
		return Entry{}, errors.New("audit: decision is required")
	}
	for _, field := range []string{
		e.Decision, e.CallerNodeID, e.TargetNodeID, e.Principal,
		e.Scope, e.Action, e.TargetSHA256, e.BiometricID, e.Reason, e.TimestampUTC,
	} {
		if hasControlChar(field) {
			return Entry{}, errors.New("audit: entry field contains control character")
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if fi, err := os.Lstat(l.path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return Entry{}, ErrSymlinkRefused
	}
	e.Seq = l.seq + 1
	if e.TimestampUTC == "" {
		now := time.Now
		if l.nowFn != nil {
			now = l.nowFn
		}
		e.TimestampUTC = now().UTC().Format(time.RFC3339Nano)
	}
	prev := l.lastHash
	if prev == "" {
		prev = GenesisHash
	}
	e.PrevHash = prev
	h, err := computeHash(e)
	if err != nil {
		return Entry{}, err
	}
	e.Hash = h
	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return Entry{}, ErrSymlinkRefused
		}
		return Entry{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Entry{}, err
	}
	if !fi.Mode().IsRegular() {
		return Entry{}, errors.New("audit: target is not a regular file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return Entry{}, ErrHardlinkRefused
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return Entry{}, err
	}
	if err := f.Sync(); err != nil {
		return Entry{}, err
	}
	l.seq = e.Seq
	l.lastHash = e.Hash
	return e, nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("expected JSON object")
	}
	if err := scanJSONNoDup(dec, tok, 0); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return nil
}

const maxJSONDepth = 64

func scanJSONNoDup(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum %d", maxJSONDepth)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("non-string JSON key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			lk := strings.ToLower(key)
			if _, dup := seenFold[lk]; dup {
				return fmt.Errorf("duplicate JSON key (case-folded) %q", key)
			}
			seen[key] = struct{}{}
			seenFold[lk] = struct{}{}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanJSONNoDup(dec, vt, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanJSONNoDup(dec, vt, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

func validateEntryFields(e Entry) error {
	if strings.TrimSpace(e.Decision) == "" {
		return errors.New("audit: decision is required")
	}
	if e.TimestampUTC == "" {
		return errors.New("audit: timestamp_utc is required")
	}
	if _, err := time.Parse(time.RFC3339Nano, e.TimestampUTC); err != nil {
		return fmt.Errorf("audit: invalid timestamp_utc: %w", err)
	}
	for _, field := range []string{
		e.Decision, e.CallerNodeID, e.TargetNodeID, e.Principal,
		e.Scope, e.Action, e.TargetSHA256, e.BiometricID, e.Reason, e.TimestampUTC,
	} {
		if hasControlChar(field) {
			return errors.New("audit: entry field contains control character")
		}
	}
	return nil
}

// VerifyChain validates every entry's sequence, prev_hash link, and SHA-256 hash.
func VerifyChain(path string) (uint64, string, error) {
	if !isValidLogPath(path) {
		return 0, "", errors.New("audit: invalid log path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return 0, "", ErrSymlinkRefused
		}
		return 0, "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, "", err
	}
	if !fi.Mode().IsRegular() {
		return 0, "", errors.New("audit: target is not a regular file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return 0, "", ErrHardlinkRefused
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var seq uint64
	prev := GenesisHash
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if err := rejectDuplicateJSONKeys([]byte(line)); err != nil {
			return seq, prev, fmt.Errorf("%w: invalid json object at seq %d: %v", ErrChainTampered, seq+1, err)
		}
		var e Entry
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return seq, prev, fmt.Errorf("%w: malformed json at seq %d: %v", ErrChainTampered, seq+1, err)
		}
		if e.Seq != seq+1 {
			return seq, prev, fmt.Errorf("%w: seq jump got %d want %d", ErrChainTampered, e.Seq, seq+1)
		}
		if e.PrevHash != prev {
			return seq, prev, fmt.Errorf("%w: prev_hash mismatch at seq %d", ErrChainTampered, e.Seq)
		}
		want, err := computeHash(e)
		if err != nil || e.Hash != want {
			return seq, prev, fmt.Errorf("%w: hash mismatch at seq %d", ErrChainTampered, e.Seq)
		}
		if err := validateEntryFields(e); err != nil {
			return seq, prev, fmt.Errorf("%w: invalid entry at seq %d: %v", ErrChainTampered, e.Seq, err)
		}
		seq = e.Seq
		prev = e.Hash
	}
	if err := sc.Err(); err != nil {
		return seq, prev, err
	}
	return seq, prev, nil
}
