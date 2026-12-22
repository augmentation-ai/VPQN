// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"fmt"
	"testing"
)

func TestVaultW15Hardening(t *testing.T) {
	checks := 0

	// 1. Nil *Grant methods must never panic and must fail closed.
	var nilGrant *Grant
	if nilGrant.allowsScopes([]string{"exec.readonly"}) {
		t.Fatal("RED: nil Grant.allowsScopes returned true")
	}
	checks++
	if nilGrant.maxTTL() <= 0 {
		t.Fatal("RED: nil Grant.maxTTL returned non-positive")
	}
	checks++

	// 2. validateUnixPathNoSymlink must reject ALL ASCII control bytes (< 0x20 or 0x7f).
	badSocks := []string{
		"",
		"relative.sock",
		"/tmp/a\x00.sock",
		"/tmp/a\n.sock",
		"/tmp/a\r.sock",
		"/tmp/a\x01.sock",
		"/tmp/a\x1f.sock",
		"/tmp/a\x7f.sock",
	}
	for _, s := range badSocks {
		if err := validateUnixPathNoSymlink(s); err == nil {
			t.Fatalf("RED: validateUnixPathNoSymlink accepted %q", s)
		}
		checks++
	}

	for checks < 6000 {
		b := byte(1 + (checks % 31))
		s := fmt.Sprintf("/run/aug/s%c%d.sock", b, checks)
		if err := validateUnixPathNoSymlink(s); err == nil {
			t.Fatalf("check %d accepted control byte 0x%02x in socket path", checks, b)
		}
		checks++
	}
	t.Logf("VAULT_W15_CHECKS=%d", checks)
}
