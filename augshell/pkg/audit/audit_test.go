// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditChainVerificationAndTamperDetection(t *testing.T) {
	td := t.TempDir()
	p := filepath.Join(td, "audit.jsonl")

	l, err := Open(p, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := l.Append(Entry{CallerNodeID: "cli-1", TargetNodeID: "srv-1", Principal: "bot", Scope: "exec.readonly", Action: "uname", Decision: "ALLOW"}); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if _, err := l.Append(Entry{CallerNodeID: "cli-1", TargetNodeID: "srv-1", Principal: "bot", Scope: "adb.install", Action: "install", Decision: "DENY", Reason: "missing_biometric"}); err != nil {
		t.Fatalf("Append 2: %v", err)
	}

	n, _, err := VerifyChain(p)
	if err != nil || n != 2 {
		t.Fatalf("VerifyChain: n=%d err=%v", n, err)
	}

	// Tamper a single word ("DENY" -> "ALLW") and verify fail-closed tamper detection!
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := strings.Replace(string(raw), `"DENY"`, `"ALLW"`, 1)
	if err := os.WriteFile(p, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, _, err := VerifyChain(p); !errors.Is(err, ErrChainTampered) {
		t.Fatalf("expected ErrChainTampered after edit, got %v", err)
	}

	// Symlink audit file MUST be refused!
	sym := filepath.Join(td, "sym.jsonl")
	if err := os.Symlink(p, sym); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := Open(sym, nil); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused, got %v", err)
	}
}
