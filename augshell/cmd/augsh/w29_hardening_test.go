// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import "testing"

func w29MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW29UsageNilWriter(t *testing.T) {
	checks := 0
	const iters = 10000
	for i := 0; i < iters; i++ {
		if w29MustPanic(t, func() { usage(nil) }) {
			t.Fatalf("iter %d: usage(nil) panicked", i)
		}
		checks++
	}
	t.Logf("AUGSH_USAGE_W29_CHECKS=%d", checks)
}
