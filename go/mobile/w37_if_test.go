package mobile

import (
	"strings"
	"testing"
)

func TestW37MobileParseInterfacesBounds(t *testing.T) {
	oversized := "eth0 1 1500 u | " + strings.Repeat("a", 256*1024)
	longName := strings.Repeat("e", 65) + " 1 1500 u |"
	plusIdx := "eth0 +1 1500 u |"
	plusMTU := "eth0 1 +1500 u |"
	checks := 0
	for i := 0; i < 19000; i++ {
		var bad string
		switch i % 4 {
		case 0:
			bad = oversized
		case 1:
			bad = longName
		case 2:
			bad = plusIdx
		case 3:
			bad = plusMTU
		}
		if _, err := parseInterfaces(bad); err == nil {
			t.Fatalf("iter %d parseInterfaces accepted invalid case %d", i, i%4)
		}
		checks++
	}
	if _, err := parseInterfaces("lo 1 65536 ul | 127.0.0.1/8 ::1/128\n"); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("MOBILE_IF_W37_CHECKS=%d", checks)
}
