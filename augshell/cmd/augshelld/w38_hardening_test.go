// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"strings"
	"testing"
)

func TestW38AugshelldADBTargetDigitsOnly(t *testing.T) {
	bad := []string{
		"127.0.0.1:+5037",
		"127.0.0.1:-0",
		"[::1]:+5037",
	}
	checks := 0
	for i := 0; i < 20000; i++ {
		if i%4 == 0 {
			if err := validateLoopbackADBTarget("127.0.0.1:5037\t"); err == nil || !strings.Contains(err.Error(), "control character") {
				t.Fatalf("iter %d tab err=%v want control character", i, err)
			}
		} else {
			a := bad[i%len(bad)]
			if err := validateLoopbackADBTarget(a); err == nil {
				t.Fatalf("iter %d validateLoopbackADBTarget accepted %q", i, a)
			}
		}
		checks++
	}
	if err := validateLoopbackADBTarget("127.0.0.1:5037"); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("AUGSHELLD_W38_CHECKS=%d", checks)
}
