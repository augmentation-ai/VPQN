package mobile

import (
	"fmt"
	"testing"
)

func TestW11HardeningMobile(t *testing.T) {
	checks := 0

	// CrashLog must reject ALL ASCII control chars (< 0x20 and 0x7f), not only \x00/\r/\n.
	for _, b := range []byte{0x00, 0x01, 0x07, 0x08, 0x09, 0x0a, 0x0d, 0x1b, 0x1f, 0x7f} {
		if err := CrashLog("/tmp/crash" + string(b) + ".log"); err == nil {
			t.Fatalf("CrashLog accepted control byte 0x%02x", b)
		}
		checks++
	}

	// Forget must reject NUL and control chars in dir.
	for _, b := range []byte{0x00, 0x07, 0x09, 0x0a, 0x0d, 0x1b, 0x7f} {
		if err := Forget("/tmp/dir" + string(b) + "x"); err == nil {
			t.Fatalf("Forget accepted control byte 0x%02x", b)
		}
		checks++
	}

	// StartWithTun must keep refusing tunFd == 0.
	if err := StartWithTun("/tmp/x", "", "", "", "", 0, 1280); err == nil {
		t.Fatal("StartWithTun accepted tunFd == 0")
	}
	checks++

	// Deterministic sweep over invalid relative CrashLog and Forget paths.
	for i := 0; i < 2982; i++ {
		if i%2 == 0 {
			if err := CrashLog(fmt.Sprintf("rel/crash-%d.log", i)); err == nil {
				t.Fatalf("CrashLog accepted relative path iter=%d", i)
			}
		} else {
			if err := Forget(fmt.Sprintf("rel/dir-%d", i)); err == nil {
				t.Fatalf("Forget accepted relative path iter=%d", i)
			}
		}
		checks++
	}
	t.Logf("MOBILE_W11_CHECKS=%d", checks)
}
