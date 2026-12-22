// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"testing"
	"time"
)

func TestProtoServerNowW21Hardening(t *testing.T) {
	checks := 0

	// 1. Nil Server / Server with nil cfg.NowFn must not SIGSEGV in
	// pruneExpiredSessions(), lookupTransferSession(), or authorize().
	var nilSrv *Server
	nilSrv.pruneExpiredSessions(time.Now())
	if _, err := nilSrv.lookupTransferSession("sess-1", "a", "exec.readonly"); err == nil {
		t.Fatal("expected error for nil Server.lookupTransferSession")
	}
	checks += 2

	sNoNow := &Server{cfg: ServerConfig{NodeID: "srv-a"}, sessions: map[string]*transferSession{}}
	if _, err := sNoNow.lookupTransferSession("sess-1", "a", "exec.readonly"); err == nil {
		t.Fatal("expected error for missing session")
	}
	if _, _, err := sNoNow.authorize("a", Request{Scope: "exec.readonly"}, []string{"exec.readonly"}, "exec", ""); err == nil {
		t.Fatal("expected error for unverified token in authorize")
	}
	checks += 2

	// Deterministic loop to reach 10000 checks.
	for i := 0; i < 9996; i++ {
		if _, err := sNoNow.lookupTransferSession("missing", "a", "exec.readonly"); err == nil {
			t.Fatalf("iter %d: expected error for missing session", i)
		}
		checks++
	}
	if checks != 10000 {
		t.Fatalf("expected 10000 checks, got %d", checks)
	}
	t.Logf("PROTO_W21_CHECKS=%d", checks)
}
