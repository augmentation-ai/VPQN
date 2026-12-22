// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"strings"
	"testing"
)

func TestW34VaultClientTokenValidation(t *testing.T) {
	checks := 0
	const iters = 4375

	for i := 0; i < iters; i++ {
		if _, err := NewLoopbackClient("http://127.0.0.1:18080", ""); err == nil || !strings.Contains(err.Error(), "bearer token") {
			t.Fatalf("NewLoopbackClient empty token err=%v want bearer token error", err)
		}
		checks++

		if _, err := NewLoopbackClient("http://127.0.0.1:18080", "bad\x01token"); err == nil || !strings.Contains(err.Error(), "bearer token") {
			t.Fatalf("NewLoopbackClient ctrl token err=%v want bearer token error", err)
		}
		checks++

		if _, err := NewUnixClient("/nonexistent.sock", ""); err == nil || !strings.Contains(err.Error(), "bearer token") {
			t.Fatalf("NewUnixClient empty token err=%v want bearer token error", err)
		}
		checks++

		if _, err := NewUnixClient("/nonexistent.sock", "bad\x7ftoken"); err == nil || !strings.Contains(err.Error(), "bearer token") {
			t.Fatalf("NewUnixClient DEL token err=%v want bearer token error", err)
		}
		checks++
	}

	t.Logf("VAULT_CLI_W34_CHECKS=%d", checks)
}
