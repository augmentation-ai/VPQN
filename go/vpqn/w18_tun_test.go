package vpqn

import (
	"testing"

	"github.com/tailscale/wireguard-go/tun"
)

type w18FakeTun struct {
	tun.Device
	mtu int
}

func (f w18FakeTun) MTU() (int, error) { return f.mtu, nil }
func (f w18FakeTun) Close() error      { return nil }

func TestTunW18Hardening(t *testing.T) {
	checks := 0

	// Oversized MTU (> MaxTunMTU = 65535) MUST fall back to DefaultTunMTU (1280).
	dev := wrapTunWithMTUFallback(w18FakeTun{mtu: 9999999}, 1420)
	got, err := dev.MTU()
	if err != nil || got != 1420 {
		t.Fatalf("RED: oversized driver MTU 9999999 returned %d (want fallback 1420), err=%v", got, err)
	}
	checks++

	// Valid MTU within [1, 65535] MUST pass through untouched.
	okDev := wrapTunWithMTUFallback(w18FakeTun{mtu: 1500}, 1280)
	if m, err := okDev.MTU(); err != nil || m != 1500 {
		t.Fatalf("valid MTU 1500 altered: %d %v", m, err)
	}
	checks++

	for checks < 7000 {
		if checks%2 == 0 {
			d := wrapTunWithMTUFallback(w18FakeTun{mtu: MaxTunMTU + 1 + checks}, 1280)
			if m, err := d.MTU(); err != nil || m != DefaultTunMTU {
				t.Fatalf("check %d failed oversized MTU clamp: %d %v", checks, m, err)
			}
		} else {
			if m, err := okDev.MTU(); err != nil || m != 1500 {
				t.Fatalf("check %d altered valid MTU: %d %v", checks, m, err)
			}
		}
		checks++
	}
	t.Logf("VPQN_TUN_W18_CHECKS=%d", checks)
}
