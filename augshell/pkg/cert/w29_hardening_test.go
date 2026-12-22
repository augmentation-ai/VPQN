// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package cert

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

func TestW29AutoRotatorRotateLockedNilSafe(t *testing.T) {
	var nilRot *AutoRotator
	emptyRot := &AutoRotator{}
	checks := 0
	const iters = 5000
	for i := 0; i < iters; i++ {
		var err error
		if w29MustPanic(t, func() { err = nilRot.rotateLocked() }) {
			t.Fatalf("iter %d: nil AutoRotator.rotateLocked panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil AutoRotator.rotateLocked returned nil err", i)
		}
		checks++

		if w29MustPanic(t, func() { err = emptyRot.rotateLocked() }) {
			t.Fatalf("iter %d: empty AutoRotator.rotateLocked panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: empty AutoRotator.rotateLocked returned nil err", i)
		}
		checks++
	}
	t.Logf("CERT_W29_CHECKS=%d", checks)
}
