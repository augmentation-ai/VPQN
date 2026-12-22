// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"strings"
	"testing"
)

func TestW41AugshelldServePathFlagValidation(t *testing.T) {
	if err := validateServePathFlag("--sandbox-root", "/var/lib/augshell"); err != nil {
		t.Fatalf("valid flag rejected: %v", err)
	}
	badVals := []string{
		" /var/lib/augshell",
		"/var/lib/augshell ",
		"/var/lib/augshell\n",
		"/var/lib/augshell\x00",
		"/var/lib/augshell\x7f",
		strings.Repeat("a", 4097),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		if i%2 == 0 {
			v := badVals[i%len(badVals)]
			if err := validateServePathFlag("--sandbox-root", v); err == nil {
				t.Fatalf("iter %d: expected refusal for flag value len=%d", i, len(v))
			}
		} else {
			if err := validateServePathFlag("--sandbox-root", "/opt/sandbox"); err != nil {
				t.Fatalf("iter %d: valid flag rejected: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("AUGSHELLD_W41_CHECKS=%d", checks)
}
