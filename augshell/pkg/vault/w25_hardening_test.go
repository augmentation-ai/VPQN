// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVaultW25Hardening(t *testing.T) {
	checks := 0

	var nilSrv *Server
	hNil := nilSrv.withMethodAuth("POST", func(http.ResponseWriter, *http.Request) {})
	srv := &Server{}
	hNoNext := srv.withMethodAuth("POST", nil)

	for i := 0; i < 5500; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: withMethodAuth nil receiver/request panicked: %v", i, r)
				}
			}()
			hNil(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil))
			hNil(nil, nil)
		}()
		checks++

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: withMethodAuth nil next/req panicked: %v", i, r)
				}
			}()
			hNoNext(httptest.NewRecorder(), nil)
			hNoNext(nil, httptest.NewRequest("POST", "/", nil))
		}()
		checks++
	}

	t.Logf("VAULT_W25_CHECKS=%d", checks)
}
