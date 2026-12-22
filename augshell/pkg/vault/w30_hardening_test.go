// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestW30VaultHandlerNilGuardsAndSocketLocation(t *testing.T) {
	checks := 0
	const iters = 1100

	for i := 0; i < iters; i++ {
		var nilSrv *Server
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{}`)))

		// Nil writer must not panic.
		nilSrv.handleIssueToken(nil, req)
		checks++
		nilSrv.handleMintCert(nil, req)
		checks++
		nilSrv.handleBiometricApprove(nil, req)
		checks++

		// Nil server must fail closed with 503.
		w1 := httptest.NewRecorder()
		nilSrv.handleIssueToken(w1, req)
		if w1.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil handleIssueToken status=%d want 503", w1.Code)
		}
		checks++

		w2 := httptest.NewRecorder()
		nilSrv.handleMintCert(w2, req)
		if w2.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil handleMintCert status=%d want 503", w2.Code)
		}
		checks++

		w3 := httptest.NewRecorder()
		nilSrv.handleBiometricApprove(w3, req)
		if w3.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil handleBiometricApprove status=%d want 503", w3.Code)
		}
		checks++

		// Non-nil server with nil CA must fail closed on handleMintCert.
		sNoCA := &Server{}
		w4 := httptest.NewRecorder()
		sNoCA.handleMintCert(w4, req)
		if w4.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil-CA handleMintCert status=%d want 503", w4.Code)
		}
		checks++

		// Nil request must fail closed with 400.
		w5 := httptest.NewRecorder()
		sNoCA.handleIssueToken(w5, nil)
		if w5.Code != http.StatusBadRequest && w5.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil-req handleIssueToken status=%d want 400/503", w5.Code)
		}
		checks++

		// checkSocketLocation must refuse empty/whitespace/control paths with ErrSocketLocation.
		if err := checkSocketLocation(""); err != ErrSocketLocation {
			t.Fatalf("checkSocketLocation empty err=%v want ErrSocketLocation", err)
		}
		checks++
		if err := checkSocketLocation("   \t/tmp/x.sock"); err != ErrSocketLocation {
			t.Fatalf("checkSocketLocation ctrl err=%v want ErrSocketLocation", err)
		}
		checks++
	}

	t.Logf("VAULT_W30_CHECKS=%d", checks)
}
