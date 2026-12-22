package mobile

import (
	"fmt"
	"strings"
	"testing"
)

func TestW28ParseInterfacesBounds(t *testing.T) {
	var many strings.Builder
	for i := 0; i < 1025; i++ {
		fmt.Fprintf(&many, "eth%d %d 1500 u | 192.0.2.1/32\n", i, i)
	}
	big := many.String()
	checks := 0
	const iters = 5000
	for i := 0; i < iters; i++ {
		if _, err := parseInterfaces("lo 1 65536 ul | 127.0.0.1/8"); err != nil {
			t.Fatalf("iter %d: parseInterfaces rejected valid loopback MTU 65536: %v", i, err)
		}
		if _, err := parseInterfaces("wlan0 1 65537 u | 192.0.2.1/24"); err == nil {
			t.Fatalf("iter %d: parseInterfaces accepted MTU 65537 (>65536)", i)
		}
		checks++
		if _, err := parseInterfaces(big); err == nil {
			t.Fatalf("iter %d: parseInterfaces accepted >1024 interface lines", i)
		}
		checks++
	}
	t.Logf("MOBILE_IFACE_W28_CHECKS=%d", checks)
}
