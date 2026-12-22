// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"testing"
)

func TestW38AugshValidateLoopbackListenStrict(t *testing.T) {
	bad := []string{
		"127.0.0.1:+5037",
		"127.0.0.1:-0",
		" 127.0.0.1:0",
		"127.0.0.1:0 ",
	}
	checks := 0
	for i := 0; i < 20000; i++ {
		addr := bad[i%len(bad)]
		if err := validateLoopbackListen(addr); err == nil {
			t.Fatalf("iter %d validateLoopbackListen accepted %q", i, addr)
		}
		checks++
	}
	if err := validateLoopbackListen("127.0.0.1:0"); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("AUGSH_LISTEN_W38_CHECKS=%d", checks)
}
