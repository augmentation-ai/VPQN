package mobile

import (
	"strings"
	"testing"
)

func TestW31MobileInputHygiene(t *testing.T) {
	checks := 0
	const iters = 2800

	for i := 0; i < iters; i++ {
		if err := Start("", "https://coord.example", "k", "h", ""); err == nil || !strings.Contains(err.Error(), "dir") {
			t.Fatalf("Start empty dir err=%v", err)
		}
		checks++
		if err := Start("/tmp/d\x01", "https://coord.example", "k", "h", ""); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("Start ctrl dir err=%v", err)
		}
		checks++
		if err := Start("/tmp/d", "https://coord.example\r\n", "k", "h", ""); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("Start ctrl controlURL err=%v", err)
		}
		checks++
		if err := Start("/tmp/d", "https://coord.example", "k\x7f", "h", ""); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("Start ctrl authKey err=%v", err)
		}
		checks++
		if err := Heal("wake\x01reason"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("Heal ctrl reason err=%v", err)
		}
		checks++
	}

	t.Logf("MOBILE_W31_CHECKS=%d", checks)
}
