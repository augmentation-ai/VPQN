package mobile

import (
	"strings"
	"testing"
)

func TestW32MobileParseBootstrapDNSRawLenCap(t *testing.T) {
	checks := 0
	const iters = 15000

	huge := strings.Repeat("192.0.2.1,", 1024) // 10240 bytes > maxBootstrapDNSRawLen (4096)

	for i := 0; i < iters; i++ {
		got := parseBootstrapDNS(huge)
		if len(got) != 0 {
			t.Fatalf("parseBootstrapDNS processed oversized input (%d bytes): returned %d entries", len(huge), len(got))
		}
		checks++
	}

	t.Logf("MOBILE_PROTECT_W32_CHECKS=%d", checks)
}
