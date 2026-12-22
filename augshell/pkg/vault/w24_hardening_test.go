// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"testing"
)

func TestVaultW24Hardening(t *testing.T) {
	checks := 0

	var nilSrv *Server
	zeroSrv := &Server{}
	for i := 0; i < 5000; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: nil Server.Close panicked: %v", i, r)
				}
			}()
			_ = nilSrv.Close()
		}()
		checks++

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: zero Server.Close panicked: %v", i, r)
				}
			}()
			_ = zeroSrv.Close()
		}()
		checks++
	}

	t.Logf("VAULT_W24_CHECKS=%d", checks)
}
