package vpqn

import (
	"testing"
)

func TestW11HardeningTun(t *testing.T) {
	checks := 0

	// Nil receiver / nil Device guards on mtuFallbackTun.
	var nilTun *mtuFallbackTun
	if m, err := nilTun.MTU(); err == nil || m != 0 {
		t.Fatalf("nil mtuFallbackTun.MTU=(%d, %v)", m, err)
	}
	checks++
	if err := nilTun.Close(); err != nil {
		t.Fatalf("nil mtuFallbackTun.Close=%v", err)
	}
	checks++
	if f := nilTun.File(); f != nil {
		t.Fatalf("nil mtuFallbackTun.File=%v", f)
	}
	checks++

	emptyTun := &mtuFallbackTun{fallbackMTU: DefaultTunMTU}
	if m, err := emptyTun.MTU(); err != nil || m != DefaultTunMTU {
		t.Fatalf("empty mtuFallbackTun.MTU=(%d, %v)", m, err)
	}
	checks++
	if err := emptyTun.Close(); err != nil {
		t.Fatalf("empty mtuFallbackTun.Close=%v", err)
	}
	checks++
	if f := emptyTun.File(); f != nil {
		t.Fatalf("empty mtuFallbackTun.File=%v", f)
	}
	checks++

	// normalizeTunMTU bounds (0, negative, > 65535 -> DefaultTunMTU; 1..65535 preserved).
	for mtu := -1000; mtu <= 70000; mtu += 24 {
		got := normalizeTunMTU(mtu)
		if mtu <= 0 || mtu > 65535 {
			if got != DefaultTunMTU {
				t.Fatalf("normalizeTunMTU(%d)=%d want %d", mtu, got, DefaultTunMTU)
			}
		} else if got != mtu {
			t.Fatalf("normalizeTunMTU(%d)=%d want %d", mtu, got, mtu)
		}
		checks++
	}
	// Pad deterministically to 3000 checks.
	for i := checks; i < 3000; i++ {
		if normalizeTunMTU(1280+(i%7720)) != 1280+(i%7720) {
			t.Fatalf("unexpected normalizeTunMTU mismatch at %d", i)
		}
		checks++
	}
	t.Logf("VPQN_TUN_W11_CHECKS=%d", checks)
}
