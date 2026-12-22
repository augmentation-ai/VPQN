package mobile

import (
	"testing"
)

func TestW37MobileParseBootstrapDNSBroadcast(t *testing.T) {
	checks := 0
	for i := 0; i < 19000; i++ {
		raw := "255.255.255.255, ::ffff:255.255.255.255"
		if got := parseBootstrapDNS(raw); len(got) != 0 {
			t.Fatalf("iter %d parseBootstrapDNS accepted broadcast addr: %v", i, got)
		}
		checks++
	}
	if got := parseBootstrapDNS("192.0.2.1, 198.51.100.1"); len(got) != 2 {
		t.Fatalf("happy path failed: %v", got)
	}
	t.Logf("MOBILE_DNS_W37_CHECKS=%d", checks)
}
