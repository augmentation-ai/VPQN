// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"net/netip"
	"testing"
)

func TestW37ADBPortsDigitsOnly(t *testing.T) {
	reg := NewDeviceRegistry()
	badBind := []string{"127.0.0.1:+5037", "127.0.0.1:-0", "[::1]:+8443"}
	badEP := []string{netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":+8443", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":+5555", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":-0"}
	checks := 0
	for i := 0; i < 19000; i++ {
		if i%2 == 0 {
			addr := badBind[(i/2)%len(badBind)]
			if err := ValidateLoopbackBind(addr); err == nil {
				t.Fatalf("iter %d ValidateLoopbackBind accepted %q", i, addr)
			}
		} else {
			ep := badEP[(i/2)%len(badEP)]
			if err := reg.Register("phone-a", "node-a", ep); err == nil {
				t.Fatalf("iter %d Register accepted %q", i, ep)
			}
		}
		checks++
	}
	if err := ValidateLoopbackBind("127.0.0.1:0"); err != nil {
		t.Fatalf("happy path bind failed: %v", err)
	}
	if err := reg.Register("phone-a", "node-a", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443"); err != nil {
		t.Fatalf("happy path register failed: %v", err)
	}
	t.Logf("ADB_W37_CHECKS=%d", checks)
}
