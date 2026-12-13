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

// Open opens or creates an audit ledger, verifying any existing chain before allowing appends.
func Open(path string, nowFn func() time.Time) (*Logger, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return nil, errors.New("audit: target is not a regular file")
		}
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
	if _, err := os.Stat(path); err == nil {
		n, last, err := VerifyChain(path)
		if err != nil {
			return nil, err
		}
		l.seq = n
		l.lastHash = last
	}
	return l, nil
}

// Append records one immutable receipt and flushes it to disk.
func (l *Logger) Append(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if fi, err := os.Lstat(l.path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return Entry{}, ErrSymlinkRefused
	}
	e.Seq = l.seq + 1
	if e.TimestampUTC == "" {
		e.TimestampUTC = l.nowFn().UTC().Format(time.RFC3339Nano)
	}
	e.PrevHash = l.lastHash
	h, err := computeHash(e)
	if err != nil {
		return Entry{}, err
	}
	e.Hash = h
	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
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

// VerifyChain validates every entry's sequence, prev_hash link, and SHA-256 hash.
func VerifyChain(path string) (uint64, string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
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

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var seq uint64
	prev := GenesisHash
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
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
		seq = e.Seq
		prev = e.Hash
	}
	if err := sc.Err(); err != nil {
		return seq, prev, err
	}
	return seq, prev, nil
}
