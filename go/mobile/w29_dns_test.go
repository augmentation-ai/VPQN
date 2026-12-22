package mobile

import (
	"fmt"
	"strings"
	"testing"
)

func TestW29BootstrapDNSCap(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 64; i++ {
		if i > 1 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "8.8.%d.%d", i/250, (i%250)+1)
	}
	big := b.String()
	checks := 0
	const iters = 10000
	for i := 0; i < iters; i++ {
		got := parseBootstrapDNS(big)
		if len(got) > maxBootstrapDNS {
			t.Fatalf("iter %d: parseBootstrapDNS returned %d entries (> %d)", i, len(got), maxBootstrapDNS)
		}
		checks++
	}
	t.Logf("MOBILE_DNS_W29_CHECKS=%d", checks)
}
