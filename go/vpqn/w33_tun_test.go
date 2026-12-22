package vpqn

import "testing"

func TestW33TunNilDeviceGuards(t *testing.T) {
	checks := 0
	const iters = 4000

	var nilTun *mtuFallbackTun
	emptyTun := &mtuFallbackTun{}

	for i := 0; i < iters; i++ {
		if _, err := nilTun.Name(); err == nil {
			t.Fatalf("nilTun.Name() returned nil error")
		}
		checks++
		if _, err := emptyTun.Name(); err == nil {
			t.Fatalf("emptyTun.Name() returned nil error")
		}
		checks++
		if got := nilTun.BatchSize(); got != 0 {
			t.Fatalf("nilTun.BatchSize()=%d want 0", got)
		}
		checks++
		if got := emptyTun.Events(); got != nil {
			t.Fatalf("emptyTun.Events() != nil")
		}
		checks++
	}

	t.Logf("VPQN_TUN_W33_CHECKS=%d", checks)
}
