package mobile

import (
	"net/netip"
	"strings"
	"testing"
)

func TestW42MobileOuterWhitespaceAndLengthCaps(t *testing.T) {
	badAddrs := []string{
		" " + netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443",
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443 ",
		strings.Repeat("1", 262),
	}
	for _, a := range badAddrs {
		if _, err := PQCheckJSON(a); err == nil {
			t.Fatalf("expected PQCheckJSON refusal for len=%d", len(a))
		}
	}
	badPaths := []string{
		" /nonexistent/node",
		"/nonexistent/node ",
		strings.Repeat("d", 4097),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		p := badPaths[i%len(badPaths)]
		switch i % 3 {
		case 0:
			if err := Start(p, "https://coord.example", "", "dev", ""); err == nil {
				t.Fatalf("iter %d: expected Start refusal for dir len=%d", i, len(p))
			}
		case 1:
			if err := CrashLog(p); err == nil {
				t.Fatalf("iter %d: expected CrashLog refusal for path len=%d", i, len(p))
			}
		case 2:
			if err := Forget(p); err == nil {
				t.Fatalf("iter %d: expected Forget refusal for dir len=%d", i, len(p))
			}
		}
		checks++
	}
	t.Logf("MOBILE_W42_CHECKS=%d", checks)
}
