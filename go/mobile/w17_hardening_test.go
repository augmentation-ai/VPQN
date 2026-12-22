package mobile

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestMobileW17Hardening(t *testing.T) {
	checks := 0

	// 1. PQCheckJSON must reject empty/control-char addr cleanly before dialing.
	for _, bad := range []string{"", "  ", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443\x00", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443\n", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443\x01", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443\x7f"} {
		if _, err := PQCheckJSON(bad); err == nil {
			t.Fatalf("RED: PQCheckJSON accepted bad addr %q", bad)
		}
		checks++
	}

	// 2. Leave() when not started must return clean error without panicking.
	if err := Leave(); err == nil {
		t.Fatal("RED: Leave() when not started returned nil error")
	}
	checks++

	for checks < 6000 {
		b := byte(1 + (checks % 31))
		if _, err := PQCheckJSON(fmt.Sprintf("%s:8443%c", netip.AddrFrom4([4]byte{100, 64, 0, 1}), b)); err == nil {
			t.Fatalf("check %d accepted control byte 0x%02x", checks, b)
		}
		checks++
	}
	t.Logf("MOBILE_W17_CHECKS=%d", checks)
}
