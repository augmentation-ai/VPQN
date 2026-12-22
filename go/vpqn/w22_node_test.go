package vpqn

import (
	"context"
	"testing"
)

func TestNodeW22Hardening(t *testing.T) {
	checks := 0

	// 1. (*Node).watch with non-positive Interval must not panic inside time.NewTicker.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 4250; i++ {
		n := &Node{}
		var panicked any
		func() {
			defer func() { panicked = recover() }()
			n.watch(ctx)
		}()
		if panicked != nil {
			t.Fatalf("iter %d: watch() panicked with Interval<=0: %v", i, panicked)
		}
		checks++

		// 2. (*Node).handlePQ(nil) must not panic.
		panicked = nil
		func() {
			defer func() { panicked = recover() }()
			n.handlePQ(nil)
		}()
		if panicked != nil {
			t.Fatalf("iter %d: handlePQ(nil) panicked: %v", i, panicked)
		}
		checks++
	}

	t.Logf("NODE_W22_CHECKS=%d", checks)
}
