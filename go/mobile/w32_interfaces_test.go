package mobile

import (
	"strings"
	"testing"
)

func TestW32MobileParseInterfacesAddrsCap(t *testing.T) {
	checks := 0
	const iters = 15000

	many := make([]string, 128)
	for i := range many {
		many[i] = "192.0.2.1/32"
	}
	line := "wlan0 1 1500 u | " + strings.Join(many, " ")

	for i := 0; i < iters; i++ {
		if _, err := parseInterfaces(line); err == nil || !strings.Contains(err.Error(), "too many addresses") {
			t.Fatalf("parseInterfaces accepted 128 addresses on single line (err=%v)", err)
		}
		checks++
	}

	t.Logf("MOBILE_IFACE_W32_CHECKS=%d", checks)
}
