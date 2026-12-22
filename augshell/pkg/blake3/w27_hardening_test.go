// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package blake3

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

func TestW27HasherStackBounds(t *testing.T) {
	checks := 0
	const iters = 2500
	var zero [8]uint32
	for i := 0; i < iters; i++ {
		h := New()
		if w27MustPanic(t, func() { _ = h.popStack() }) {
			t.Fatalf("iter %d: popStack on empty stack panicked", i)
		}
		checks++

		if h.cvStackLen != 0 {
			t.Fatalf("iter %d: popStack wrapped cvStackLen to %d", i, h.cvStackLen)
		}
		checks++

		h.cvStackLen = uint8(len(h.cvStack))
		if w27MustPanic(t, func() { h.pushStack(zero) }) {
			t.Fatalf("iter %d: pushStack on full stack panicked", i)
		}
		checks++

		if int(h.cvStackLen) != len(h.cvStack) {
			t.Fatalf("iter %d: pushStack overflowed cvStackLen to %d", i, h.cvStackLen)
		}
		checks++
	}
	t.Logf("BLAKE3_W27_CHECKS=%d", checks)
}
