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

func TestW27RndBounds(t *testing.T) {
	checks := 0
	const iters = 5000
	for i := 0; i < iters; i++ {
		var err error
		if w27MustPanic(t, func() { _, err = rnd(-1) }) {
			t.Fatalf("iter %d: rnd(-1) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: rnd(-1) returned nil error", i)
		}
		checks++

		if _, err := rnd(0); err == nil {
			t.Fatalf("iter %d: rnd(0) returned nil error", i)
		}
		checks++
	}
	t.Logf("LINKLAB_W27_CHECKS=%d", checks)
}
