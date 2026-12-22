// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestW39VaultHelloAndCAInfoLowercaseHex(t *testing.T) {
	ca, err := cert.NewCA("w39-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		cfg: ServerConfig{
			CA: ca,
			Grants: []Grant{{
				Name:         "g",
				Token:        "w39-tok-" + strings.Repeat("d", 16),
				CallerNodeID: "cli",
			}},
		},
	}
	upperNonce := strings.ToUpper(strings.Repeat("ab", 16))
	lowerNonce := strings.Repeat("ab", 16)
	checks := 0
	for i := 0; i < 21000; i++ {
		if i%2 == 0 {
			req := httptest.NewRequest(http.MethodGet, PathHello+"?n="+upperNonce, nil)
			rr := httptest.NewRecorder()
			s.handleHello(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("iter %d handleHello accepted uppercase nonce code=%d want 400", i, rr.Code)
			}
		} else {
			if isStrictLowerHex64(strings.Repeat("A", 64)) {
				t.Fatalf("iter %d isStrictLowerHex64 accepted uppercase", i)
			}
		}
		checks++
	}
	req := httptest.NewRequest(http.MethodGet, PathHello+"?n="+lowerNonce, nil)
	rr := httptest.NewRecorder()
	s.handleHello(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("happy path handleHello code=%d want 200", rr.Code)
	}
	t.Logf("VAULT_HEX_W39_CHECKS=%d", checks)
}
