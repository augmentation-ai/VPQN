package mobile

import (
	"testing"

	"tailscale.com/net/dnscache"
)

func TestProtectW22Hardening(t *testing.T) {
	checks := 0

	// 1. protectFD with negative fd must fail closed instead of calling protector.Protect(-1).
	called := 0
	SetSocketProtector(w22Protector(func(fd int) bool {
		called++
		return true
	}))
	defer SetSocketProtector(nil)

	for i := 0; i < 4250; i++ {
		if err := protectFD(-(i + 1)); err == nil {
			t.Fatalf("iter %d: expected error for negative fd", i)
		}
		checks++
	}
	if called != 0 {
		t.Fatalf("protector.Protect was called %d times on negative fds", called)
	}

	// 2. Forward.Dial with nil ctx must not panic in net.Dialer.DialContext.
	fwd := dnscache.Get().Forward
	if fwd == nil || fwd.Dial == nil {
		t.Fatal("expected bootstrap Forward resolver to be configured")
	}
	for i := 0; i < 4250; i++ {
		var panicked any
		func() {
			defer func() { panicked = recover() }()
			// Dial an invalid address so it fails fast without touching the network.
			conn, _ := fwd.Dial(nil, "udp", "invalid-no-port") //nolint:staticcheck
			if conn != nil {
				_ = conn.Close()
			}
		}()
		if panicked != nil {
			t.Fatalf("iter %d: Forward.Dial(nil, ...) panicked: %v", i, panicked)
		}
		checks++
	}

	t.Logf("PROTECT_W22_CHECKS=%d", checks)
}

type w22Protector func(fd int) bool

func (f w22Protector) Protect(fd int) bool { return f(fd) }
