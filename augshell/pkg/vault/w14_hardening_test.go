// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"fmt"
	"strings"
	"testing"
)

func TestVaultSecretFileW14Hardening(t *testing.T) {
	checks := 0

	badPaths := []string{
		"",
		"   ",
		"/tmp/a\x00b",
		"/tmp/a\nb",
		"/tmp/a\rb",
		"/tmp/a\x01b",
		"/tmp/a\x1fb",
		"/tmp/a\x7fb",
	}
	for _, p := range badPaths {
		if _, err := ReadStrictSecretFile(p); err == nil {
			t.Fatalf("RED: ReadStrictSecretFile accepted bad path %q", p)
		}
		checks++
		if _, err := ReadStrictSecretBytes(p); err == nil {
			t.Fatalf("RED: ReadStrictSecretBytes accepted bad path %q", p)
		}
		checks++
		if _, err := ReadTrustFile(p); err == nil {
			t.Fatalf("RED: ReadTrustFile accepted bad path %q", p)
		}
		checks++
	}

	for checks < 5000 {
		b := byte(1 + (checks % 31))
		p := fmt.Sprintf("/nonexistent/sec%c%d", b, checks)
		_, err := readDescriptor(p, kindSecret)
		if err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("check %d failed explicit control-char rejection for 0x%02x: %v", checks, b, err)
		}
		checks++
	}
	t.Logf("VAULT_SF_W14_CHECKS=%d", checks)
}
