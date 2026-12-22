// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"testing"
)

func TestVaultW23Hardening(t *testing.T) {
	checks := 0

	// Nil *Server and zero-value Server must not SIGSEGV in Addr() or Receipts().
	var nilSrv *Server
	zeroSrv := &Server{}
	for i := 0; i < 4000; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: vault Server.Addr panicked: %v", i, r)
				}
			}()
			if got := nilSrv.Addr(); got != "" {
				t.Fatalf("nil vault Server.Addr = %q, want empty", got)
			}
			if got := zeroSrv.Addr(); got != "" {
				t.Fatalf("zero vault Server.Addr = %q, want empty", got)
			}
		}()
		checks++

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: vault Server.Receipts panicked: %v", i, r)
				}
			}()
			if got := nilSrv.Receipts(); len(got) != 0 {
				t.Fatalf("nil vault Server.Receipts len=%d, want 0", len(got))
			}
		}()
		checks++
	}

	t.Logf("VAULT_W23_CHECKS=%d", checks)
}
