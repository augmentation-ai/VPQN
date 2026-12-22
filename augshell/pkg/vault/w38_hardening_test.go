// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"strings"
	"testing"
)

func TestW38VaultBearerASCIIAndLoopbackPortDigits(t *testing.T) {
	badTokens := []string{
		"tok with space12",
		"tok\x80nonascii1234",
		" leadingspace123",
	}
	badListen := []string{
		"127.0.0.1:+8080",
		"127.0.0.1:-0",
	}
	checks := 0
	for i := 0; i < 20000; i++ {
		switch i % 3 {
		case 0:
			tok := badTokens[(i/3)%len(badTokens)]
			if err := validateClientBearerToken(tok); err == nil {
				t.Fatalf("iter %d validateClientBearerToken accepted %q", i, tok)
			}
		case 1:
			err := validateGrants([]Grant{{
				Name:         "g",
				Token:        "tok\x80" + strings.Repeat("c", 12),
				CallerNodeID: "cli",
			}})
			if err == nil {
				t.Fatalf("iter %d validateGrants accepted non-ASCII token", i)
			}
		case 2:
			addr := badListen[(i/3)%len(badListen)]
			if _, err := StartLoopback(addr, ServerConfig{}); err == nil {
				t.Fatalf("iter %d StartLoopback accepted %q", i, addr)
			}
		}
		checks++
	}
	t.Logf("VAULT_W38_CHECKS=%d", checks)
}
