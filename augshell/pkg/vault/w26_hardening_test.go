// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func w26MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW26VaultHandlerNilSafety(t *testing.T) {
	checks := 0
	const iters = 2000
	var nilSrv *Server
	noCASrv := &Server{}

	for i := 0; i < iters; i++ {
		if w26MustPanic(t, func() { writeJSON(nil, http.StatusOK, map[string]string{"ok": "1"}) }) {
			t.Fatalf("iter %d: writeJSON(nil, ...) panicked", i)
		}
		checks++

		var dst map[string]any
		var err error
		if w26MustPanic(t, func() { err = decodeBounded(nil, &dst) }) {
			t.Fatalf("iter %d: decodeBounded(nil, &dst) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: decodeBounded(nil, &dst) returned nil error", i)
		}
		checks++

		if w26MustPanic(t, func() { err = decodeBounded(&http.Request{}, &dst) }) {
			t.Fatalf("iter %d: decodeBounded(nil Body) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: decodeBounded(nil Body) returned nil error", i)
		}
		checks++

		rec := httptest.NewRecorder()
		if w26MustPanic(t, func() { nilSrv.handleHello(rec, httptest.NewRequest(http.MethodGet, "/v1/hello", nil)) }) {
			t.Fatalf("iter %d: nil Server.handleHello panicked", i)
		}
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("iter %d: nil Server.handleHello got %d want 503", i, rec.Code)
		}
		rec = httptest.NewRecorder()
		if w26MustPanic(t, func() { noCASrv.handleHello(rec, &http.Request{Method: http.MethodGet}) }) {
			t.Fatalf("iter %d: Server.handleHello(nil URL) panicked", i)
		}
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("iter %d: Server.handleHello(nil URL) got %d want 400", i, rec.Code)
		}
		checks++

		rec = httptest.NewRecorder()
		if w26MustPanic(t, func() { noCASrv.handleCAInfo(rec, httptest.NewRequest(http.MethodGet, PathCAInfo, nil)) }) {
			t.Fatalf("iter %d: Server.handleCAInfo(nil CA) panicked", i)
		}
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("iter %d: Server.handleCAInfo(nil CA) got %d want 503", i, rec.Code)
		}
		rec = httptest.NewRecorder()
		if w26MustPanic(t, func() { nilSrv.handleAuditReceipt(rec, httptest.NewRequest(http.MethodPost, PathAuditReceipt, nil)) }) {
			t.Fatalf("iter %d: nil Server.handleAuditReceipt panicked", i)
		}
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("iter %d: nil Server.handleAuditReceipt got %d want 503", i, rec.Code)
		}
		checks++
	}
	t.Logf("VAULT_HANDLER_W26_CHECKS=%d", checks)
}

func TestW26VaultPromptNilSafety(t *testing.T) {
	checks := 0
	const iters = 2500
	var nilSrv *Server
	g := &Grant{Name: "g1"}

	for i := 0; i < iters; i++ {
		var ok bool
		if w26MustPanic(t, func() { ok = nilSrv.acquirePrompt(g) }) {
			t.Fatalf("iter %d: nil Server.acquirePrompt panicked", i)
		}
		if ok {
			t.Fatalf("iter %d: nil Server.acquirePrompt returned true", i)
		}
		checks++

		if w26MustPanic(t, func() { nilSrv.releasePrompt(g) }) {
			t.Fatalf("iter %d: nil Server.releasePrompt panicked", i)
		}
		checks++

		s := &Server{} // nil NowFn and nil prompts map
		if w26MustPanic(t, func() { ok = s.acquirePrompt(g) }) {
			t.Fatalf("iter %d: uninit Server.acquirePrompt panicked", i)
		}
		if !ok {
			t.Fatalf("iter %d: uninit Server.acquirePrompt should acquire first prompt", i)
		}
		checks++

		if s.acquirePrompt(g) {
			t.Fatalf("iter %d: concurrent in-flight acquirePrompt must return false", i)
		}
		s.releasePrompt(g)
		checks++
	}
	t.Logf("VAULT_PROMPT_W26_CHECKS=%d", checks)
}
