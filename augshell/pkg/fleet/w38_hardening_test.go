// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"net/netip"
	"strings"
	"testing"
)

func TestW38FleetValidatePeerAddrStrictPortAndWhitespace(t *testing.T) {
	bad := []string{
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":+8443",
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":-0",
		" " + netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443",
		netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443 ",
	}
	checks := 0
	for i := 0; i < 20000; i++ {
		if i%5 == 0 {
			if err := ValidatePeerAddr(netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443\t"); err == nil || !strings.Contains(err.Error(), "control char") {
				t.Fatalf("iter %d tab err=%v want control char", i, err)
			}
		} else {
			a := bad[i%len(bad)]
			if err := ValidatePeerAddr(a); err == nil {
				t.Fatalf("iter %d ValidatePeerAddr accepted %q", i, a)
			}
		}
		checks++
	}
	if err := ValidatePeerAddr(netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + ":8443"); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("FLEET_W38_CHECKS=%d", checks)
}
