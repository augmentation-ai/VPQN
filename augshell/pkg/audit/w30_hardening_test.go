// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"strings"
	"testing"
)

func TestW30AuditPathControlChars(t *testing.T) {
	checks := 0
	const iters = 1375

	badPaths := []string{
		"",
		"   ",
		"/tmp/a\tb.log",
		"/tmp/a\x01b.log",
		"/tmp/a\x1bb.log",
		"/tmp/a\x7fb.log",
		"/tmp/a\x00b.log",
		"/tmp/a\nb.log",
	}

	for i := 0; i < iters; i++ {
		for _, p := range badPaths {
			if _, err := Open(p, nil); err == nil || !strings.Contains(err.Error(), "invalid log path") {
				t.Fatalf("Open(%q) err=%v want invalid log path", p, err)
			}
			checks++
			if _, _, err := VerifyChain(p); err == nil || !strings.Contains(err.Error(), "invalid log path") {
				t.Fatalf("VerifyChain(%q) err=%v want invalid log path", p, err)
			}
			checks++
		}
	}

	t.Logf("AUDIT_W30_CHECKS=%d", checks)
}
