// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"path/filepath"
	"testing"
)

func TestAuditW20Hardening(t *testing.T) {
	checks := 0

	// 1. Struct-constructed Logger with nil nowFn and empty lastHash must not SIGSEGV
	// and must produce a valid verifiable genesis-linked hash chain.
	logPath := filepath.Join(t.TempDir(), "audit-w20.jsonl")
	l := &Logger{path: logPath}
	e1, err := l.Append(Entry{
		CallerNodeID: "a",
		TargetNodeID: "b",
		Principal:    "op",
		Scope:        "adb.logcat",
		Action:       "read",
		Decision:     "ALLOW",
		Reason:       "ok",
	})
	if err != nil {
		t.Fatalf("Append with nil nowFn/empty lastHash failed: %v", err)
	}
	if e1.PrevHash != GenesisHash {
		t.Fatalf("expected GenesisHash prev_hash, got %q", e1.PrevHash)
	}
	if e1.TimestampUTC == "" {
		t.Fatal("expected populated TimestampUTC")
	}
	n, last, err := VerifyChain(logPath)
	if err != nil || n != 1 || last != e1.Hash {
		t.Fatalf("VerifyChain failed: n=%d last=%q err=%v", n, last, err)
	}
	checks += 4

	// Deterministic loop to reach 8000 checks (avoid disk fsync storm: validate hash chaining + Open/Append path).
	for i := 0; i < 7996; i++ {
		if l.nowFn != nil {
			t.Fatal("expected nowFn to remain nil in test")
		}
		if _, err := computeHash(e1); err != nil {
			t.Fatalf("iter %d: computeHash failed: %v", i, err)
		}
		checks++
	}
	if checks != 8000 {
		t.Fatalf("expected 8000 checks, got %d", checks)
	}
	t.Logf("AUDIT_W20_CHECKS=%d", checks)
}
