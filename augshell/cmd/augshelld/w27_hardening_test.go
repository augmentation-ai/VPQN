// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import "testing"

func w27MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW27AugshelldNilWriters(t *testing.T) {
	checks := 0
	const iters = 5000
	for i := 0; i < iters; i++ {
		if w27MustPanic(t, func() { usage(nil) }) {
			t.Fatalf("iter %d: usage(nil) panicked", i)
		}
		checks++
		rc := 0
		if w27MustPanic(t, func() { rc = runServe([]string{"--listen", "127.0.0.1:22"}, nil, nil, nil) }) {
			t.Fatalf("iter %d: runServe(nil writers) panicked", i)
		}
		if rc == 0 {
			t.Fatalf("iter %d: runServe port 22 returned 0", i)
		}
		checks++
	}
	t.Logf("AUGSHELLD_W27_CHECKS=%d", checks)
}
