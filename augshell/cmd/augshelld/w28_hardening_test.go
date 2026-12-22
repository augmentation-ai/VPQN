// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import "testing"

func w28MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW28AugshelldRunWithStopNilWriters(t *testing.T) {
	checks := 0
	const iters = 5000
	for i := 0; i < iters; i++ {
		if w28MustPanic(t, func() { _ = runWithStop([]string{"version"}, nil, nil, nil) }) {
			t.Fatalf("iter %d: runWithStop(version, nil, nil) panicked", i)
		}
		checks++
		rc := 0
		if w28MustPanic(t, func() { rc = runWithStop([]string{"check-listen"}, nil, nil, nil) }) {
			t.Fatalf("iter %d: runWithStop(check-listen, nil, nil) panicked", i)
		}
		if rc == 0 {
			t.Fatalf("iter %d: runWithStop(check-listen) missing arg returned 0", i)
		}
		checks++
	}
	t.Logf("AUGSHELLD_W28_CHECKS=%d", checks)
}
