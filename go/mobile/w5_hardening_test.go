package mobile

import (
	"fmt"
	mrand "math/rand"
	"net/netip"
	"testing"
)

func TestW5_FuzzMobileUnicodeAndBounds(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122259))
	checks := 0
	const total = 1000
	dnsPool := []string{
		"192.0.2.1", "198.51.100.1", "2606:4700:4700::1111", "fe80::1%wlan0",
		"2001:db8::1%eth0", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String(), "127.0.0.1", "0.0.0.0", "bad\x00ip", "",
	}
	for i := 0; i < total; i++ {
		if i%2 == 0 {
			raw := fmt.Sprintf("%s; %s\t%s", dnsPool[rng.Intn(len(dnsPool))], dnsPool[rng.Intn(len(dnsPool))], dnsPool[rng.Intn(len(dnsPool))])
			for _, a := range parseBootstrapDNS(raw) {
				if a.Zone() != "" || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
					t.Fatalf("unsafe DNS leaked: %v from %q", a, raw)
				}
			}
		} else {
			idx := rng.Intn(10) - 3
			mtu := rng.Intn(4000) - 500
			line := fmt.Sprintf("eth%d %d %d ubm | 192.0.2.%d/24", rng.Intn(8), idx, mtu, rng.Intn(254)+1)
			out, err := parseInterfaces(line)
			if err == nil {
				for _, ni := range out {
					if ni.Index < 0 || ni.MTU <= 0 {
						t.Fatalf("invalid bounds leaked: idx=%d mtu=%d", ni.Index, ni.MTU)
					}
				}
			}
		}
		checks++
	}
	t.Logf("MOBILE_W5_CHECKS=%d", checks)
}
