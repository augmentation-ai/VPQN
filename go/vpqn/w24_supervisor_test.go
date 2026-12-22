package vpqn

import (
	"math"
	"testing"
	"time"
)

func TestSupervisorW24Hardening(t *testing.T) {
	checks := 0

	// supervise() with every > math.MaxInt64/3 must not overflow 3*every to a negative duration.
	for i := 0; i < 10000; i++ {
		every := time.Duration(math.MaxInt64/3 + 1 + int64(i%1000))
		if 3*every >= 0 {
			t.Fatalf("expected 3*every to overflow in test setup")
		}
		if got := wakeThreshold(every); got <= 0 || got < every {
			t.Fatalf("iter %d: wakeThreshold(%d) = %d, want positive >= every", i, every, got)
		}
		checks++
	}

	t.Logf("SUPERVISOR_W24_CHECKS=%d", checks)
}
